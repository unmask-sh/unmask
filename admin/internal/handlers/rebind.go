// Silent roaming rebind: re-bind a solved client's _bv to its new IP without a
// challenge.
//
// _bv entries are IP-bound (replay defense), so a mobile client whose address
// changes at every cell handoff re-challenges once per network -- the multi-IP
// "~"-list absorbs a stable wifi/office/home set but not a 5G address churn.
// The _bvj companion cookie (package cookies) carries a host-bound, signed
// proof of the original solve plus the solve-time JA4/UA fingerprints and ASN;
// when its holder lands on the challenge route from a new IP, the daemon
// re-issues a fresh _bv entry and has the browser ask again, gated by:
//
//   - _bvj signature + solve window (host-bound)
//   - JA4 + UA fingerprint match (same client stack that solved)
//   - ASN veto when an ASN db is loaded (same carrier/network as the solve;
//     kills datacenter replay of a residential solve)
//   - a per-lineage cap in the DB (lifetime + hourly, atomic; the only bound
//     left when no ASN db is present), counted once per change of address
//     (moves.go)
//
// Anubis dropped IP binding entirely after it broke roaming clients (their PR
// #365), trading replay resistance for UX.  This keeps the binding and narrows
// the re-challenge to genuinely new clients instead.
//
// The answer is a 307 to the URL that was asked for, with the re-bound cookie:
// the browser repeats the request -- a form's body and all -- and the visitor
// sees nothing but what they asked for.  It is the answer to everything the
// browser asks: a page (tryRebind), a form or a fetch that carries a body, a
// picture, a script (rebindInPlace).
//
// A page used to be handed over by a page of the daemon's own, whose script
// opened the one asked for.  A redirect does what that script could not:
// the browser keeps the page the visitor came from as the Referer (a site's
// statistics named the site itself), carries the part of the address after "#"
// along, and stays where it was when the address turns out to be a download
// (an empty page was left behind).  The page (serveBounce) is left for an
// address too long to name in a header, or one the daemon cannot name.
package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// rebindWindowSeconds: the widest window any _bvj can be valid for on site --
// the larger of the two _bv solve windows.  validBVJ parses with it, then holds
// each credential to the window of the solve it records (bvjWindowSeconds).
func (h *Handler) rebindWindowSeconds(site string) int {
	ch := h.cfg().Challenge.Resolve(site)
	p, c := ch.PowCookieValidSecondsResolved(), ch.CaptchaCookieValidSecondsResolved()
	if p > c {
		return p
	}
	return c
}

// bvjWindowSeconds: how long a _bvj of grade vouches for the solve it records
// -- that solve's own window.  A lineage that has cleared a CAPTCHA gets the
// CAPTCHA window; every other grade (the proof-of-work, and the math
// fallback's downgraded pass) the proof-of-work one.  Every credential used to
// get the larger of the two, so a proof-of-work solve kept re-binding for the
// CAPTCHA window: on the default settings, fourteen days instead of seven.
func (h *Handler) bvjWindowSeconds(site, grade string) int {
	ch := h.cfg().Challenge.Resolve(site)
	if grade == "captcha" {
		return ch.CaptchaCookieValidSecondsResolved()
	}
	return ch.PowCookieValidSecondsResolved()
}

// reboundIssuedAt: the issue time a re-bound entry carries so that entryWindow
// counted from it ends at solveEnds.  Never later than now -- a future-dated
// entry fails both verifiers -- so when the solve's window is the longer one,
// the entry simply lives entryWindow from now.
func reboundIssuedAt(now, solveEnds int64, entryWindow int) int64 {
	if t := solveEnds - int64(entryWindow); t < now {
		return t
	}
	return now
}

// validBVJ returns the claims of the first _bvj cookie on r that verifies for
// host and is still inside its solve's window; ok=false when none do.  Iterates
// duplicates the same way pickValidBV does for _bv (a stale cookie at another
// path/domain can shadow the fresh one).
func (h *Handler) validBVJ(r *http.Request, host, site string) (cookies.JClaims, bool) {
	window := h.rebindWindowSeconds(site)
	now := time.Now().Unix()
	for _, c := range r.Cookies() {
		if c.Name != "_bvj" || c.Value == "" || len(c.Value) > 160 {
			continue
		}
		cl, ok := cookies.ParseJValue(c.Value, h.cfg().Secret.BVSecret, host, window)
		if !ok || now-cl.Issued > int64(h.bvjWindowSeconds(site, cl.Kind)) {
			continue
		}
		return cl, true
	}
	return cookies.JClaims{}, false
}

// maxBVJJA4Hashes caps how many fingerprint hashes one _bvj accumulates.  A
// device needs at most two for the h2/h3 transport pair; the small headroom
// covers a mid-life browser update, while the tight cap denies a stolen-cookie
// attacker an open-ended set of TLS stacks.
const maxBVJJA4Hashes = 3

// writeBVJ signs and sets the _bvj cookie.  ja4Set is the "~"-joined fingerprint
// set (see cookies.JClaims); a single hash is the common case.  issued is the
// time of the solve the credential records, which its window counts from.
func (h *Handler) writeBVJ(w http.ResponseWriter, r *http.Request, host, ja4Set, uaHash, lineage string, asn uint, grade string, issued int64) {
	// grade records HOW the solve that owns this lineage was earned.  It used
	// to be hardcoded "captcha" for every path, including a transparent
	// proof-of-work -- so the credential could not say what it had actually
	// proven, and a policy that wants "a CAPTCHA or nothing" had nothing to
	// read.  Nothing consumes it yet; stamping it truthfully is what makes
	// such a policy possible without re-challenging everyone first.
	if grade == "" {
		grade = "captcha"
	}
	val := cookies.IssueJValueAtH(h.sigHash(), h.cfg().Secret.BVSecret, ja4Set, uaHash, lineage, asn, host, grade, issued)
	http.SetCookie(w, &http.Cookie{
		Name:   "_bvj",
		Value:  val,
		Path:   "/",
		MaxAge: h.cfg().Challenge.Default.CookieMaxAgeSeconds(),
		Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		// Unlike _bv (which challenge.js must read/write), no JS ever touches
		// _bvj -- keep it out of XSS reach.
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// mintBVJ issues the _bvj of a solve to the solving client and sets it on w.
// Solve paths only (VerifyJSON, and IssueBVJ's first-time path).  The lineage
// is the solve's own (cookies.LineageOf, from passID, the identity of the
// pass the solve earned): a lineage is a rebind budget, and one solve has
// one, however many times a credential is minted for it.  The stored JA4 set
// starts as the single fingerprint seen at this solve; a re-solve under a
// new transport extends it via remintBVJAppend (keeping the lineage).
// Dated now: the VerifyJSON paths call it in the same breath as they issue the
// _bv it records.
func (h *Handler) mintBVJ(w http.ResponseWriter, r *http.Request, ip, host, grade, passID string) {
	h.mintBVJAt(w, r, ip, host, grade, time.Now().Unix(), passID)
}

// mintBVJAt is mintBVJ dated at issued, the time of the solve it records.
func (h *Handler) mintBVJAt(w http.ResponseWriter, r *http.Request, ip, host, grade string, issued int64, passID string) {
	lineage := cookies.LineageOf(h.cfg().Secret.BVSecret, host, passID)
	if lineage == "" {
		return // a pass without an identity; the solve itself already passed, just skip the rebind credential
	}
	var asn uint
	if h.IPGeo != nil {
		asn = h.IPGeo.LookupInfo(ip).ASN
	}
	ja4 := safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4")))
	h.writeBVJ(w, r, host, cookies.FingerprintHash(ja4),
		cookies.FingerprintHash(r.Header.Get("User-Agent")), lineage, asn, grade, issued)
}

// remintBVJAppend re-issues the _bvj of prior's lineage, adding this
// connection's JA4 to the stored set (capped) and refreshing the UA hash and the
// network.  Used on the IssueBVJ re-solve path so a device that re-solves under a
// new transport (h2 vs h3 produce different JA4s) keeps every fingerprint it has
// proven AND its existing rebind budget, instead of spawning a fresh lineage
// each time its JA4 changes.  issued is the time of the solve behind this
// re-issue; the credential keeps the later of it and its own, the newest solve
// it records.  (Where the new solve takes the credential over, prior has been
// given that solve's lineage first.)
func (h *Handler) remintBVJAppend(w http.ResponseWriter, r *http.Request, ip, host string, prior cookies.JClaims, grade string, issued int64) {
	var asn uint
	if h.IPGeo != nil {
		asn = h.IPGeo.LookupInfo(ip).ASN
	}
	ja4 := safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4")))
	set := cookies.AppendJA4Hash(prior.JA4Hash, cookies.FingerprintHash(ja4), maxBVJJA4Hashes)
	h.writeBVJ(w, r, host, set,
		cookies.FingerprintHash(r.Header.Get("User-Agent")), prior.Lineage, asn,
		strongerGrade(prior.Kind, grade), max(prior.Issued, issued))
}

// strongerGrade keeps the best thing a lineage has ever proven.  A device that
// solved the proof-of-work and later cleared a CAPTCHA has proven more, and a
// re-solve must not quietly demote it; a CAPTCHA holder re-solving the
// transparent challenge on a new transport must not be demoted either.
func strongerGrade(a, b string) string {
	if a == "captcha" || b == "captcha" {
		return "captcha"
	}
	if b != "" {
		return b
	}
	return a
}

// IssueBVJ: POST {base}/api/bvj
//
// Companion endpoint for the JS PoW path, which mints its _bv client-side and
// never passes through VerifyJSON: after setting _bv, challenge.js calls here
// once so the solve also yields a _bvj.  Gated on a _bv that verifies for the
// host and the CURRENT bind key, or for the neighbour of it the page went to
// (pageWentTo), and on that entry being a real solve.  A kind="rebind" entry
// must not seed a lineage, or every rebound hop would have a budget of its own
// and the cap would never accumulate; nor the over-block breaker's
// ("passthrough"), for which nobody solved anything: it is good at the address
// it was handed to, and the credential would carry it to others.
//
// The lineage it hands out is the presented pass's (mintBVJ), so asking
// again -- with the _bvj or without -- does not add to what one solve can be
// carried to.
//
// The bind key is the one the plugin verifies with (bindKeyFor: a relay's
// range, or the relay as a whole, for a client inside one; the address for
// everyone else).  Checked against the address instead, every pass issued
// inside a relay failed here, and its holder had no _bvj to rebind with when
// the relay moved it to another range or the visitor left the relay.
func (h *Handler) IssueBVJ(w http.ResponseWriter, r *http.Request) {
	if !pagePOST(w, r) {
		return
	}
	cfg := h.cfg()
	// With the credential switched off the page calls here all the same,
	// and its call is still a trace of the pass: the automatic bans' pass
	// rules are told of it (notePass), and that is all that is done.
	rebind := cfg.Rebind.RebindEnabled()
	if !rebind && !h.AutoBan.Running(autoban.PassNoPageID) && !h.AutoBan.Running(autoban.PassRateID) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": 0, "skip": "disabled"})
		return
	}
	ip := clientIP(r) // the _bvj's solve-time ASN is the address's
	key := bindKeyFor(r)
	host := requestHost(r)
	site := siteFromRequest(r)
	ch := cfg.Challenge.Resolve(site)
	asked := bvjAskOf(r)
	solvedAt, earned := h.pageWentTo(r, key, host, asked.Seed)
	// home: the address the solve is put down to, for the automatic bans, the
	// pass budget and the row in the log.  Put down to the caller's, a client
	// with two of them would solve at the one and ask from the other, and be
	// over no limit at either.
	home := ip
	if earned != "" {
		home = solvedAt
	}
	entry, kind, passID, issued, ok := "", "", "", int64(0), false
	for _, c := range r.Cookies() {
		if c.Name != "_bv" || c.Value == "" || len(c.Value) > 1024 {
			continue
		}
		passes := c.Value
		if earned != "" {
			passes = earned
		}
		if e, k, pid, at, m := cookies.MatchingEntryID(passes, cfg.Secret.BVSecret, solvedAt, host,
			ch.PowCookieValidSecondsResolved(),
			ch.CaptchaCookieValidSecondsResolved(),
			ch.ResolvedPowDifficulty()); m {
			entry, kind, passID, issued, ok = e, k, pid, at, true
			break
		}
	}
	// A fresh entry only: an old pass re-posting here is no solve of this
	// page.
	fresh := false
	if ok && kind != "rebind" {
		age := time.Now().Unix() - issued
		fresh = age <= int64(passTraceFresh/time.Second) && age >= -60
	}
	if fresh {
		// What a browser puts on a page's script's POST and a program leaves
		// off (passSigns, pageMark).
		h.notePass(passByBVJ, autoban.Client{IP: home, JA4: safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4"))),
			Site: site, UA: r.Header.Get("User-Agent")}, passID, kind, pageMark(r))
	}
	if !rebind {
		writeJSON(w, http.StatusOK, map[string]any{"ok": 0, "skip": "disabled"})
		return
	}
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": 0, "error": "no_valid_bv"})
		return
	}
	if kind == "rebind" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": 0, "skip": "rebound_entry"})
		return
	}
	if kind == "passthrough" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": 0, "skip": "not_solved"})
		return
	}
	// The solve's record, should the page's own beacon not arrive
	// (pass_trace.go).
	if fresh {
		h.recordBVJPass(r, site, home, solvedAt+"|"+entry, kind, passID)
	}
	if claims, has := h.validBVJ(r, host, site); has {
		ja4 := safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4")))
		if own := cookies.LineageOf(cfg.Secret.BVSecret, host, passID); asked.Refused == 1 && fresh && own != "" {
			// The credential in the browser got this visitor nowhere: its
			// budget is used up, or it was earned on another network or with
			// another browser.  It stayed all the same, for as long as its own
			// solve was good, and every change of address was a challenge.
			// What they have solved for it takes its place, with a budget of
			// its own; the fingerprints stay.  A CAPTCHA the old one stood for
			// does not: a proof of work is not to buy that another budget, and
			// what asks for a CAPTCHA next asks once more.
			//
			// The page says so, and its word is enough: a client that leaves
			// the _bvj out is given the same (below).
			claims.Lineage, claims.Kind, claims.Issued = own, normalizeBVKind(kind), issued
		} else if claims.JA4Matches(cookies.FingerprintHash(ja4)) &&
			cookies.FingerprintHash(r.Header.Get("User-Agent")) == claims.UAHash {
			// Re-POSTing with a still-valid _bvj is normally a no-op, so the endpoint
			// can't be looped to farm fresh lineages off one solve.  But "valid"
			// (signature + host + window) does NOT mean "usable for rebind": tryRebind
			// also matches JA4 + UA, so a credential whose stored set lacks THIS
			// connection's fingerprint (a new transport, or an older match rule)
			// verifies here yet is rejected on every roam.  Skip only when the
			// fingerprint is already in the set AND the UA still matches; otherwise
			// extend the SAME lineage with the new JA4 (keeping the rebind budget)
			// so the device rebinds silently on this transport too.
			writeJSON(w, http.StatusOK, map[string]any{"ok": 0, "skip": "present"})
			return
		}
		h.remintBVJAppend(w, r, ip, host, claims, normalizeBVKind(kind), issued)
		writeJSON(w, http.StatusOK, map[string]any{"ok": 1})
		return
	}
	// Dated by the pass this POST presents, not by the POST: the credential
	// must end with that solve.  Dated now, re-posting an old pass (a changed
	// User-Agent is enough to force the re-issue above) restarted the window.
	// And of that pass's lineage: asked again without the _bvj, the client is
	// handed the same budget, not another.
	h.mintBVJAt(w, r, ip, host, normalizeBVKind(kind), issued, passID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": 1})
}

// bvjAsk is what challenge.js says in its call for the credential.
type bvjAsk struct {
	Seed string `json:"seed"` // the seed the page has solved for
	// Refused: 1 when the page was served although the browser had a
	// credential (bvjRefusedPlaceholder).
	Refused int `json:"refused"`
}

func bvjAskOf(r *http.Request) (a bvjAsk) {
	if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&a) != nil {
		return bvjAsk{}
	}
	return a
}

// pageWentTo is the address the page that calls was served to, by the seed it
// has solved for: key, the caller's own, or a neighbour of it.  key as well when
// the page names no seed, or one that says nothing here.
//
// A web filter with a pool of addresses, as schools and companies have, gives
// each connection one of its own.  The page goes to one address, its call here
// comes from a second, and the page is asked for again from a third.  The pass
// is good at the first alone, so without the credential the challenge came back
// every time: solved once a second, for as long as the visitor looked on, until
// two connections happened to leave by the same exit.  With it, the page asked
// for from the third is handed over (rebind).  And the call may come by an exit
// used before, where an old pass is good, or a re-bound one: what the page has
// solved is another.
//
// Neighbours are the /24 (cookies.SeedAddress).  What comes from more networks
// than that is mostly a crawler's proxy; the visitors this is for stay in one.
//
// earned, for a neighbour, is the pass the page has solved for that seed, and
// the only one of the cookie that is looked at there: the seed says where this
// one was earned, and nothing about an older one behind it.
//
// The credential is tied to the caller's fingerprint, browser and network as
// any other, and its budget is the solve's: who calls from the first address,
// and carries the credential to the second, has the same.
func (h *Handler) pageWentTo(r *http.Request, key, host, seed string) (at, earned string) {
	now := time.Now().Unix()
	for _, c := range r.Cookies() {
		if seed == "" || c.Name != "_bv" {
			continue
		}
		// The page puts the pass it has just earned first, dated as its seed.
		first, _, _ := strings.Cut(c.Value, "~")
		issued, err := strconv.ParseInt(first[:max(strings.IndexByte(first, '.'), 0)], 10, 64)
		if err != nil || now-issued > int64(passTraceFresh/time.Second) || now-issued < -60 {
			continue
		}
		at = cookies.SeedAddress(h.sigHash(), h.cfg().Secret.BVSecret, seed, key, host, issued)
		if at != "" && at != key {
			return at, first
		}
		break // one search a call
	}
	return key, ""
}

// rebind runs the silent rebind's gates for the request; when they pass it
// sets the re-bound _bv entry, records the bv_rebind event (once per change of
// address, moves.go) and returns true, leaving the answer to the caller
// (tryRebind, rebindInPlace).  The caller must skip it for every forced path
// (ja4_bot / honeypot / banned / protected / rate-limit / test): those are
// deliberate challenges, not roaming.
//
// part: the request is for a part of an open page.  A refusal is not recorded
// then -- a page's parts are refused by the dozen, each for the reason the next
// page asked for has a row of its own about -- and it is counted against a
// budget of the parts' own (partShare).
func (h *Handler) rebind(w http.ResponseWriter, r *http.Request, site, bt string, part bool) bool {
	cfg := h.cfg()
	if !cfg.Rebind.RebindEnabled() {
		return false
	}
	ip := clientIP(r)
	host := requestHost(r)
	if ip == "" {
		return false
	}
	// Extract JA4 up front so a reject logged before the _bvj check (no_bvj /
	// bvj_invalid) still records the fingerprint -- the request carries
	// X-Client-JA4 regardless of whether a valid _bvj accompanied it.
	ja4 := safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4")))
	refuse := func(reason, lineage string, solveASN, curASN uint) bool {
		if !part {
			h.logRebindReject(r, site, ip, ja4, reason, lineage, bt, solveASN, curASN)
		}
		return false
	}
	claims, ok := h.validBVJ(r, host, site)
	if !ok {
		// A roaming visitor still carries a (now stale) _bv; a first-time visitor
		// carries neither.  Only the former is a rebind miss worth recording -- and
		// split "sent a _bvj that didn't verify" from "sent no _bvj at all" so the
		// operator can tell a broken/expired/blocked credential from one that never
		// got stored on the client (the latter points at the issuance path).
		if bvc, _ := r.Cookie("_bv"); bvc != nil && bvc.Value != "" {
			reason := "no_bvj"
			if jc, _ := r.Cookie("_bvj"); jc != nil && jc.Value != "" {
				reason = "bvj_invalid"
			}
			return refuse(reason, "", 0, 0)
		}
		return false
	}
	if h.handedOverInVain(r, host, site) {
		return refuse("not_taken", claims.Lineage, claims.ASN, 0)
	}
	if ja4 == "" && !cfg.Rebind.AllowNoJA4 {
		// No JA4 reaches this deployment (a front that does not forward
		// X-Client-JA4): the fingerprint gate would degenerate to
		// empty==empty, so refuse unless the operator opted in.
		return refuse("no_ja4", claims.Lineage, claims.ASN, 0)
	}
	verdict := h.resolvedVerdictName(ja4) // unmask-derived (not the X-JA4-Verdict header)
	// Match the JA4 against the SET the _bvj accumulated.  A device legitimately
	// presents several -- HTTP/2 over TCP and HTTP/3 over QUIC differ in every
	// JA4 field -- and the _bvj remembers each transport it has solved under.  A
	// fingerprint outside the set is usually a transport the device hasn't
	// re-solved under yet, so veto only when it looks bot-like (a foreign TLS
	// stack replaying the cookie); a clean fingerprint is let through -- still
	// gated by UA + ASN + per-lineage cap + the _bvj HMAC -- and flagged so the
	// operator keeps visibility into JA4-drift passes.
	ja4Relaxed := false
	if !claims.JA4Matches(cookies.FingerprintHash(ja4)) {
		if h.verdictIsBot(verdict) {
			return refuse("ja4_mismatch", claims.Lineage, claims.ASN, 0)
		}
		ja4Relaxed = true
	}
	if cookies.FingerprintHash(r.Header.Get("User-Agent")) != claims.UAHash {
		return refuse("ua_mismatch", claims.Lineage, claims.ASN, 0)
	}
	// A rule that ends in a CAPTCHA is not satisfied by silently carrying a
	// proof-of-work solve onto another address.  Without this the gate and the
	// re-bind disagree: the gate refuses the roamed credential, the challenge
	// route re-binds it again, and the client loops between them forever --
	// so the two halves of this policy only make sense together.
	//
	// Where nginx says that it asks for one (gateNeedsCaptchaGrade), or a tier
	// that judges the browser does (tierNeedsCaptcha), nobody is re-bound: the
	// gate takes a CAPTCHA solved at this address and nothing else
	// ($bv_pass_ok), a re-bound entry of whichever lineage included.  One born
	// of a CAPTCHA used to be handed over here all the same, and refused, and
	// handed over again: a visitor who had solved the CAPTCHA and changed
	// address was sent round until the hour's budget was gone, and solved it
	// once more after that.
	//
	// The site's posture (postureNeedsCaptchaGrade) and the UA's rule, as the
	// daemon reads them, ask the same.  They stand in for a gate that has not
	// said so -- an nginx that runs with the settings of before -- and there a
	// lineage born of a CAPTCHA is worth trying.  The posture asks only where it
	// is what decides (postureDecides).
	//
	// So does the rule on herds from a cloud (cloud_herd.go), of which the gate
	// knows nothing: a proof of work solved at one of a herd's addresses, or
	// before it was found, would open the others, one after another.
	if ua := r.Header.Get("User-Agent"); h.gateNeedsCaptchaGrade(r) || tierNeedsCaptcha(r, *cfg) ||
		!gradeSatisfies(claims.Kind) && (uaRequiresCaptchaGrade(ua, *cfg) ||
			postureNeedsCaptchaGrade(ua, *cfg) && h.postureDecides(r, site) || h.cloudHerd(r, site, false)) {
		return refuse("grade", claims.Lineage, claims.ASN, 0)
	}
	asnVeto := cfg.Rebind.ASNVetoResolved() == "auto" && h.IPGeo != nil && h.IPGeo.ASNLoaded()
	var curASN uint
	if asnVeto {
		curASN = h.IPGeo.LookupInfo(ip).ASN
		// An unmappable side (private range, db gap, pre-ASN-db solve) fails
		// closed: "unknown" must not read as "same network".
		if curASN == 0 || claims.ASN == 0 || curASN != claims.ASN {
			// Surface the genuine cross-AS block (both sides known, differ) so the
			// operator can SEE the asn gate refusing a _bv replayed from another
			// carrier.  An unmappable side is a data gap, not a block, so it stays
			// quiet to keep the signal high-value.
			if curASN != 0 && claims.ASN != 0 {
				return refuse("asn_mismatch", claims.Lineage, claims.ASN, curASN)
			}
			return false
		}
	}
	// The new entry is bound to this request's key (the address, or a relay's
	// range) and of kind "rebind", NOT "captcha": IssueBVJ refuses to seed a
	// fresh lineage off a re-bound entry, and a gate that asks for a CAPTCHA
	// does not take one.
	//
	// It ends where the solve it stands for ends.  Both verifiers honour a
	// re-bound entry for the CAPTCHA window counted from the time it carries
	// (cookies.kindWindow) -- a plugin from before 0.1.58 with the default
	// window it was rendered with, the plugin since and this daemon with the
	// site's -- so it carries the time that puts the
	// end of the longer of the two at the end of the solve's own window.
	// Dated now, every roam gave a proof-of-work pass a fresh CAPTCHA window:
	// on the default settings, seven days became up to four weeks.
	entryWindow := cfg.Challenge.Default.CaptchaCookieValidSecondsResolved()
	if sw := cfg.Challenge.Resolve(site).CaptchaCookieValidSecondsResolved(); sw > entryWindow {
		entryWindow = sw
	}
	solveEnds := claims.Issued + int64(h.bvjWindowSeconds(site, claims.Kind))
	bindKey := bindKeyFor(r)
	budget, most, mostPerHour := claims.Lineage, cfg.Rebind.MaxRebindsResolved(), cfg.Rebind.MaxRebindsPerHourResolved()
	if part {
		budget, most, mostPerHour = budget+db.LineageParts, most/partShare, mostPerHour/partShare
	}
	entry, answer, err := h.moves.hand(r.Context(), moveAsk{
		solve: claims.Lineage, addr: cookies.BindToken(bindKey), url: r.Method + " " + visitorOrigURI(r, h.basePath()),
		page: isHTMLNavigation(r), part: part,
	}, func() (string, error) {
		// Not under the request's own end: the other requests of this
		// change of address wait for the answer, and the visitor may have
		// given up on this one alone.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), moveCountTimeout)
		defer cancel()
		now := time.Now().Unix()
		allowed, err := db.RebindAllow(ctx, h.DB, budget, host, most, mostPerHour, now)
		if err != nil || !allowed {
			return "", err
		}
		return cookies.IssueValueAtH(h.sigHash(), cfg.Secret.BVSecret, bindKey, host, "rebind",
			reboundIssuedAt(now, solveEnds, entryWindow)), nil
	})
	switch {
	case answer == moveInVain:
		return refuse("not_taken", claims.Lineage, claims.ASN, curASN)
	case err != nil:
		return false // a fault of the database, or a visitor who left: no decision to record
	case answer == moveRefused:
		return refuse("cap", claims.Lineage, claims.ASN, curASN) // the per-lineage cap, lifetime or hourly
	}
	h.setBVCookie(w, r, entry)
	if answer == moveKnown {
		return true // counted and recorded with the first request of this change of address
	}

	origPath := truncateAt(visitorOrigPath(r, h.basePath()), 200)
	if !isLocalURL(origPath) {
		origPath = "" // client-supplied; never bounce off-site
	}

	if pkt := events.PackIP(ip); pkt != nil {
		// reason records HOW this rebind passed so the hunt log can render
		// bv_rebind(<reason>) the way it shows bv_rebind_reject(<reason>):
		//   ja4_relaxed = JA4 not in the _bvj set but non-bot, let through (A)
		//   asn         = JA4 matched the set AND the ASN veto confirmed the carrier
		//   match       = JA4 matched the set; no ASN db, so the cap is the only extra gate
		reason := "match"
		if ja4Relaxed {
			reason = "ja4_relaxed"
		} else if asnVeto {
			reason = "asn"
		}
		payload := map[string]any{
			"lineage":   claims.Lineage,
			"solve_asn": claims.ASN,
			"cur_asn":   curASN,
			"asn_veto":  asnVeto,
			"orig_path": origPath,
			"reason":    reason,
			"method":    r.Method,
			// Same session token the serve would have used.  A successful
			// rebind serves no challenge page, so this row is a session of
			// one -- carried anyway so every row this request writes is
			// attributable to the same request.
			"bt": bt,
		}
		// referer: a serve records where the visitor came from, and this row
		// stands where the serve would have been -- the request was let through
		// instead of challenged.  Being a session of one, it is also the only
		// row that can ever say it.  Display-only; often empty.
		if refr := refererForEvent(r); refr != "" {
			payload["referer"] = refr
		}
		events.InsertAsync(h.DB, &events.Event{
			Site:         site,
			Host:         h.HostID,
			Scheme:       schemeFromRequest(r),
			Port:         portFromRequest(r),
			IPPacked:     pkt,
			UserAgent:    r.Header.Get("User-Agent"),
			JA4:          ja4,
			JA4Verdict:   verdict,
			JA4VerdictID: h.VerdictNameToID(verdict),
			Phase:        string(events.PhaseBVRebind),
			CookieBV:     readCookieMax(r, "_bv", 1024),
			Payload:      payload,
		})
	}

	return true
}

// handedOverInVain reports whether nginx sent the request here although it
// brings a re-bound entry that is good for this address.  Handing over another
// changes nothing then: nginx has just refused the like.  It runs with other
// settings than this daemon (a secret changed and not reloaded), or a tier of
// its own takes nothing but a CAPTCHA solved at this address -- a stale
// browser's, the header check's -- and the browser would be sent back and
// forth.  What gets the visitor on is the challenge.
//
// Only for a request nginx routed here from a page.  Who opened the challenge
// at its own address was refused nothing.
func (h *Handler) handedOverInVain(r *http.Request, host, site string) bool {
	_, asSent := visitorOrig(r, h.basePath())
	return asSent && h.bringsPass(r, host, site, "rebind")
}

// bringsPass reports whether the request brings a _bv entry of this kind that
// is good for this address: of those the daemon hands out by itself, a re-bound
// one ("rebind") or one of the breaker's ("passthrough").
func (h *Handler) bringsPass(r *http.Request, host, site, kind string) bool {
	cfg := h.cfg()
	ch := cfg.Challenge.Resolve(site)
	budget := maxBVValues
	for _, c := range r.Cookies() {
		if c.Name != "_bv" {
			continue
		}
		if budget--; budget < 0 {
			break
		}
		if c.Value == "" || len(c.Value) > 1024 {
			continue
		}
		var ofKind []string
		for _, e := range strings.Split(c.Value, "~") {
			if strings.HasSuffix(e, "."+kind) {
				ofKind = append(ofKind, e)
			}
		}
		if cookies.Verify(strings.Join(ofKind, "~"), cfg.Secret.BVSecret, bindKeyFor(r), host,
			ch.PowCookieValidSecondsResolved(), ch.CaptchaCookieValidSecondsResolved(), ch.ResolvedPowDifficulty()) {
			return true
		}
	}
	return false
}

// passThroughTries: how many of the breaker's passes a visitor is handed
// within a minute.  With a few exits to leave by, one of them is soon come
// back to, and its pass is good there.  With hundreds none is, and a browser
// gives up after twenty redirects.
const passThroughTries = 8

// passThroughInVain reports whether another of the breaker's passes would get
// this visitor nowhere.  Either the request brings one that is good for its
// address: nginx has just refused it, being on another key than this daemon,
// and would refuse the next.  Or it brings passThroughTries of the last minute
// (as many as the cookie keeps, where that is fewer), each for another
// address: behind a web filter with a pool of exits every connection leaves by
// one of its own.  The page lets that visitor in: what they solve on it earns
// the credential the next address is re-bound by.  (The passes are counted as
// they stand.  Who makes them up has the page instead of a pass for it.)
func (h *Handler) passThroughInVain(r *http.Request, host, site string) bool {
	if h.bringsPass(r, host, site, "passthrough") {
		return true
	}
	aMinuteAgo, recent := time.Now().Unix()-60, 0
	for _, c := range r.Cookies() {
		if c.Name != "_bv" || len(c.Value) > 1024 {
			continue
		}
		for _, e := range strings.Split(c.Value, "~") {
			at, rest, _ := strings.Cut(e, ".")
			if issued, err := strconv.ParseInt(at, 10, 64); err == nil && issued > aMinuteAgo && strings.HasSuffix(rest, ".passthrough") {
				recent++
			}
		}
	}
	return recent >= min(passThroughTries, h.cfg().Rebind.MaxEntriesResolved())
}

// tryRebind: the silent rebind for a page asked for.  Returns true when it
// handled the response: the cookie, and the way back to the page.
func (h *Handler) tryRebind(w http.ResponseWriter, r *http.Request, site, bt string) bool {
	if !h.rebind(w, r, site, bt, false) {
		return false
	}
	page := h.askedPage(r)
	if len(page) <= locationMax && isLocalURL(page) {
		sendAgain(w, page)
		return true
	}
	h.serveRebindRedirect(w, rebindBounceTarget(page))
	return true
}

// sendAgain answers a re-bound request with a 307 to page, an address of this
// site (the caller has checked it: isLocalURL, locationMax).  The browser
// asks for it with the method, the body and the Referer of the request it had
// sent, now with the re-bound cookie.
func sendAgain(w http.ResponseWriter, page string) {
	w.Header().Set("Location", page)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Unmask-Mode", "rebind")
	w.WriteHeader(http.StatusTemporaryRedirect)
}

// rebindOrigMax: the longest _orig the bounce names as its target.  nginx
// takes a request line of 8 KiB as shipped; past that the bounce names
// none, and the page asks again for the address the browser is at.
const rebindOrigMax = 8192

// locationMax: the longest address the daemon names in a Location header.
// The address is the client's, the page it asked for, and nginx takes a
// request line of 8 KiB as shipped; the daemon's whole response header has to
// fit the 4096 bytes nginx reads it into (proxy_buffer_size as shipped),
// beside the pass cookies the same answer sets.  A response header that does
// not fit is a 502 of nginx's, and the rendered fail-open replayed the
// request past the challenge on it.  Past this, the answer is the one for a
// request with no such address to name.  (cmd/unmask's withResponseGuard
// holds the whole header to the buffer whatever a handler puts in it; this
// keeps the redirects out of its way, and working.)
const locationMax = 2048

// rebindBounceTarget: where the bounce after a rebind sends the visitor --
// the page that was asked for, whole.  It was the event's copy of that URL,
// cut to 200 bytes for the log: a visitor whose address changed while on a
// page with a longer query (a search, a link with tracking parameters) was
// sent to the first 200 bytes of it -- another page, or, cut inside a
// percent escape, nginx's 400.  "" where there is none to trust: the value
// is the client's, and the bounce never leaves this site.
func rebindBounceTarget(orig string) string {
	if len(orig) > rebindOrigMax || !isLocalURL(orig) {
		return ""
	}
	return orig
}

// partMayRoam reports whether a request no page is shown for can be handed
// over at all: it brings the credential, and follows a redirect.  A WebSocket
// handshake follows none, and the browser drops the cookies of a refused one:
// a page that connects again by itself would spend the hour's budget on
// answers that change nothing.
func partMayRoam(r *http.Request) bool {
	if r.Header.Get("Sec-WebSocket-Key") != "" || r.Header.Get("Sec-Fetch-Mode") == "websocket" {
		return false
	}
	c, err := r.Cookie("_bvj")
	return err == nil && c.Value != ""
}

// rebindInPlaceEligible reports whether a request that is not a page asked for
// may be re-bound: the plain path only, as the page's rebind is.  Mirrors
// the reasons the head of ServeChallenge names before it tries the page's
// rebind -- a JA4 bot verdict, a trap, a ban, a protected path (the header,
// or the rule resolved from the original URI), a community-list hit, the rate
// path, the reuse cap, a test or preview: each of those is a challenge meant
// for this visitor, not roaming.
//
// A custom rule is none of them, as it is none for a page.  It was, here.
// Under a rule that asks for the proof of work alone, the visitor whose address
// had changed was sent on to the next page without a word, and what the open
// page asked for was refused.  And a form that met the challenge under any rule
// got a page that led on to the form's address, and not back to the form
// (withFormBack).  Where the rule ends in a CAPTCHA nginx says that nothing else
// will do, and rebind goes by that for a page and for the rest.
func (h *Handler) rebindInPlaceEligible(r *http.Request, site string) bool {
	if strings.Contains(r.URL.Path, "/_rl/") || strings.Contains(r.URL.Path, "/admin/test/") {
		return false
	}
	q := pageQuery(r)
	if strings.TrimSpace(q.Get("_force")) != "" || q.Get("_test_ja4") == "1" || previewAsked(r) {
		return false
	}
	if r.Header.Get("X-Honeypot-Hit") == "1" || r.Header.Get("X-Banned") == "1" {
		return false
	}
	switch strings.TrimSpace(r.Header.Get("X-Protected-Mode")) {
	case nginxconf.ProtectedModePoW, nginxconf.ProtectedModeCaptcha, nginxconf.ProtectedModePoWThenCaptcha:
		return false
	}
	cfg := h.cfg()
	ja4 := strings.TrimSpace(r.Header.Get("X-Client-JA4"))
	action := strings.TrimSpace(r.Header.Get("X-JA4-Action"))
	if action == "" && ja4 != "" {
		if _, a := matchJA4(ja4, cfg.Nginx); a != "" {
			action = a
		}
	}
	if action == "bot" {
		return false
	}
	if protectedModeForOrig(cfg.Nginx, site, visitorOrigURI(r, h.basePath())) != "" {
		return false
	}
	if h.CommunityBans != nil && cfg.CommunityBans.ApplyActive() {
		if _, ok := h.CommunityBans.Matcher().Hit(clientIP(r), ja4); ok {
			return false
		}
	}
	return !reuseCapped(r)
}

// rebindInPlace answers a request that is not a page asked for -- one carrying
// a body, or a page's part -- whose pass cookie is bound to another address.
// When the roaming gates pass, the cookie is re-bound and the same request is
// sent again (sendAgain).  false when the gates refused or there is no local
// URL to send the request back to -- none, or one longer than a Location may
// be (locationMax; the bounce page is no answer here: it comes back as a GET,
// the body gone with it, and nothing but a page runs its script).  Tested
// before the gates run: a rebind that cannot be answered spends nothing of the
// lineage's budget and sets no cookie.  bt is the session token of the rows
// this request writes, a refusal's among them.  refused: the gates were asked,
// and said no.
func (h *Handler) rebindInPlace(w http.ResponseWriter, r *http.Request, site, bt string) (sent, refused bool) {
	orig := visitorOrigURI(r, h.basePath())
	if len(orig) > locationMax || !isLocalURL(orig) {
		return false, false
	}
	part := r.Method == http.MethodGet || r.Method == http.MethodHead
	if !h.rebind(w, r, site, bt, part) {
		return false, true
	}
	sendAgain(w, orig)
	return true, false
}

// sentFromThisHost reports whether the Referer names a page of the requested
// host, other than the challenge's own: the page a form was sent from, one
// entry back in the browser's history.  page is its path and query, for a
// visitor who cannot go back to it (challenge.js returnToForm); "" for one
// that is no address of this host to open, or longer than a Location may be.
func sentFromThisHost(r *http.Request, basePath string) (page string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(r.Header.Get("Referer")))
	// url.Hostname has an IPv6 literal without its brackets; requestHost
	// keeps them, as nginx's $host does.
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		strings.ToLower(u.Hostname()) != strings.TrimSuffix(strings.TrimPrefix(requestHost(r), "["), "]") {
		return "", false
	}
	p := u.EscapedPath()
	if strings.HasPrefix(p, basePath+"/challenge") || strings.HasPrefix(p, basePath+"/_rl/") {
		return "", false
	}
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	if len(p) > locationMax || !isLocalURL(p) {
		p = ""
	}
	return p, true
}

// formBackKey marks a form the roaming gates refused, sent from a page of
// this host, for the challenge page it is answered with: a pass leads back to
// the form (formBackPlaceholder).  Its value is a formBack.
//
// Only a form of this host.  Another site's -- a single sign-on's answer, a
// payment service's way back -- mostly sends itself as its page loads: a step
// back there would send it once more, and the pass stays behind on a form
// that comes from another site.
type formBackKey struct{}

// formBack: what the challenge page of such a form needs.  token is the
// session token the refusal was recorded under, so that the serve joins it in
// the hunt log; page is the form's own page (sentFromThisHost); refused, whether
// the gates were asked (rebindInPlace).
type formBack struct {
	token, page string
	refused     bool
}

func withFormBack(r *http.Request, fb formBack) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), formBackKey{}, fb))
}

// formBackOf: the value of withFormBack, and whether the request has one.
func formBackOf(r *http.Request) (fb formBack, ok bool) {
	fb, ok = r.Context().Value(formBackKey{}).(formBack)
	return fb, ok
}

// logRebindReject records a silent rebind refusal under PhaseBVRebindReject with a
// reason so the operator can see WHY a roaming client fell through to a real
// challenge instead of being re-bound -- otherwise every miss is invisible and
// indistinguishable from a fresh visitor.  reason is one of: asn_mismatch (new
// IP's ASN != solve ASN), bvj_invalid (_bvj sent but failed to verify), no_bvj
// (carries a stale _bv but no _bvj at all), ja4_mismatch, ua_mismatch, cap
// (per-lineage rebind budget exhausted), grade (the rule in force takes a
// CAPTCHA solved at this address, which a re-bound pass is not), not_taken (a
// pass was handed over for this address already and did not get the client
// through: nginx refuses it, or the client does not keep it).  Kept off
// PhaseBVRebind so it never inflates the "successfully re-bound" count.
// Best-effort: an unpackable IP skips the row (the refusal already happened at
// the call site).
func (h *Handler) logRebindReject(r *http.Request, site, ip, ja4, reason, lineage, bt string, solveASN, curASN uint) {
	pkt := events.PackIP(ip)
	if pkt == nil {
		return
	}
	// Record the original URL too (the _orig that protect.inc's challenge rewrite
	// carries) so the hunt log shows WHERE the
	// roaming client was headed when the rebind was refused -- otherwise the path
	// column is blank for every reject row.
	origPath := truncateAt(visitorOrigPath(r, h.basePath()), 200)
	if !isLocalURL(origPath) {
		origPath = ""
	}
	verdict := h.resolvedVerdictName(ja4) // unmask-derived (not the X-JA4-Verdict header)
	events.InsertAsync(h.DB, &events.Event{
		Site:         site,
		Host:         h.HostID,
		Scheme:       schemeFromRequest(r),
		Port:         portFromRequest(r),
		IPPacked:     pkt,
		UserAgent:    r.Header.Get("User-Agent"),
		JA4:          ja4,
		JA4Verdict:   verdict,
		JA4VerdictID: h.VerdictNameToID(verdict),
		Phase:        string(events.PhaseBVRebindReject),
		CookieBV:     readCookieMax(r, "_bv", 1024),
		Payload: map[string]any{
			"lineage":   lineage,
			"solve_asn": solveASN,
			"cur_asn":   curASN,
			"reason":    reason,
			"orig_path": origPath,
			"method":    r.Method,
			// Same session token as the serve this refusal falls through to
			// (both happen in one request), so the hunt log shows them as one
			// chain: "bv_rebind_reject(no_bvj) -> serve -> ...".  Read on its
			// own, a reject row cannot say whether the client then solved.
			"bt": bt,
		},
	})
}

// serveRebindRedirect hands the just-rebound client over by a page, where a
// 307 cannot name the page asked for (sendAgain): its address is longer than
// a Location may be, or there is none to trust.  Without one (origPath "") the
// script asks again for the browser's own location -- and for "/" when the
// browser really is parked on a challenge/test URL (direct access), which
// would otherwise re-enter this handler in a loop.  Mirrors challenge.js
// passAndRedirect; same two-tier meta-refresh + location.replace shape as the
// observe-only bounce.  The script navigates to an absolute URL on this
// origin: the browser's own path can begin with "//" (a page asked for as
// https://site//other.example/x), and a path handed to location.replace on
// its own is a link to another host.
func (h *Handler) serveRebindRedirect(w http.ResponseWriter, origPath string) {
	h.serveBounce(w, origPath, "rebind")
}

// serveBounce is the page behind serveRebindRedirect, for any answer that
// sends the visitor on with a cookie just set: the target is in the page's
// body, so its length is not the response header's (rebindOrigMax is the
// only limit, the request line's own).  mode is the X-Unmask-Mode it goes
// out under.
//
// The part of the address after "#" -- a section of the page, a single-page
// app's route -- never reaches the server: a redirect header would have the
// browser carry it over, and a script has to do it.  An address that differs
// from this page's only in that part is a move within this page, which loads
// nothing, so the entry first takes one that differs in its query as well (a
// bare "?" or a trailing "&", which no request is made for); an entry that
// will not take it goes on without the fragment.  challenge.js withHash is
// the same.
func (h *Handler) serveBounce(w http.ResponseWriter, origPath, mode string) {
	base := h.basePath()
	origJSON, _ := json.Marshal(origPath)
	baseJSON, _ := json.Marshal(base)
	meta := `<meta http-equiv="refresh" content="0">` // no orig: reload in place (native rewrite)
	if origPath != "" {
		meta = `<meta http-equiv="refresh" content="0; url=` + htmlEscape(origPath) + `">`
	}
	body := []byte(`<!doctype html><meta charset=utf-8>` +
		`<title>unmask: rebind</title>` + meta +
		`<script>(function(){var o=` + string(origJSON) + `,b=` + string(baseJSON) + `,h=location.hash,t;` +
		`if(o){t=location.origin+o}` +
		`else if(location.pathname.indexOf(b+"/challenge")===0||` +
		`location.pathname.indexOf(b+"/test/")===0||` +
		`location.pathname.indexOf(b+"/admin/test/")===0){t="/";h=""}` +
		`else{t=location.origin+location.pathname+location.search}` +
		`if(h){try{history.replaceState(history.state,"",t+(t.indexOf("?")<0?"?":"&"));t+=h}catch(e){}}` +
		`try{location.replace(t)}catch(e){}})()</script>` +
		`<noscript>redirecting...</noscript>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Unmask-Mode", mode)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
