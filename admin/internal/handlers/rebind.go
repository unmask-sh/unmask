// Silent roaming rebind: re-bind a solved client's _bv to its new IP without a
// challenge.
//
// _bv entries are IP-bound (replay defense), so a mobile client whose address
// changes at every cell handoff re-challenges once per network -- the multi-IP
// "~"-list absorbs a stable wifi/office/home set but not a 5G address churn.
// The _bvj companion cookie (package cookies) carries a host-bound, signed
// proof of the original solve plus the solve-time JA4/UA fingerprints and ASN;
// when its holder lands on the challenge route from a new IP, tryRebind
// re-issues a fresh _bv entry and bounces straight back, gated by:
//
//   - _bvj signature + solve window (host-bound)
//   - JA4 + UA fingerprint match (same client stack that solved)
//   - ASN veto when an ASN db is loaded (same carrier/network as the solve;
//     kills datacenter replay of a residential solve)
//   - a per-lineage cap in the DB (lifetime + hourly, atomic; the only bound
//     left when no ASN db is present)
//
// Anubis dropped IP binding entirely after it broke roaming clients (their PR
// #365), trading replay resistance for UX.  This keeps the binding and narrows
// the re-challenge to genuinely new clients instead.
//
// A request that carries a body (a form posted, a fetch) cannot take the
// bounce page: the bounce comes back as a GET and the body is gone with it.
// rebindBody runs the same gates and answers with a 307 to the original URL
// instead, so the browser repeats the request -- body and all -- with the
// re-bound cookie (the case of a proxy that sends one visitor's requests from
// several addresses: the page from one, its form post from another).
package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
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

// remintBVJAppend re-issues the _bvj for the SAME lineage as prior, adding this
// connection's JA4 to the stored set (capped) and refreshing the UA hash.  Used
// on the IssueBVJ re-solve path so a device that re-solves under a new transport
// (h2 vs h3 produce different JA4s) keeps every fingerprint it has proven AND
// its existing rebind budget, instead of spawning a fresh lineage each time its
// JA4 changes.  issued is the time of the solve behind this re-issue; the
// credential keeps the later of it and its own, the newest solve it records.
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
// CURRENT bind key + host (only a client that is passed right now can obtain
// one) and on that entry being a real solve: a kind="rebind" entry must not
// seed a lineage, or every rebound hop would have a budget of its own and
// the cap would never accumulate.  The lineage it hands out is the presented
// pass's (mintBVJ), so asking again -- with the _bvj or without -- does not
// add to what one solve can be carried to.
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
	entry, kind, passID, issued, ok := "", "", "", int64(0), false
	for _, c := range r.Cookies() {
		if c.Name != "_bv" || c.Value == "" || len(c.Value) > 1024 {
			continue
		}
		if e, k, pid, at, m := cookies.MatchingEntryID(c.Value, cfg.Secret.BVSecret, key, host,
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
		h.notePass(passByBVJ, autoban.Client{IP: ip, JA4: safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4"))),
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
	// The solve's record, should the page's own beacon not arrive
	// (pass_trace.go).
	if fresh {
		h.recordBVJPass(r, site, key+"|"+entry, kind, passID)
	}
	if claims, has := h.validBVJ(r, host, site); has {
		// Re-POSTing with a still-valid _bvj is normally a no-op, so the endpoint
		// can't be looped to farm fresh lineages off one solve.  But "valid"
		// (signature + host + window) does NOT mean "usable for rebind": tryRebind
		// also matches JA4 + UA, so a credential whose stored set lacks THIS
		// connection's fingerprint (a new transport, or an older match rule)
		// verifies here yet is rejected on every roam.  Skip only when the
		// fingerprint is already in the set AND the UA still matches; otherwise
		// extend the SAME lineage with the new JA4 (keeping the rebind budget)
		// so the device rebinds silently on this transport too.
		ja4 := safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4")))
		if claims.JA4Matches(cookies.FingerprintHash(ja4)) &&
			cookies.FingerprintHash(r.Header.Get("User-Agent")) == claims.UAHash {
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

// rebind runs the silent rebind's gates for the request; when they pass it
// issues the re-bound _bv entry, records the bv_rebind event and returns true,
// leaving the answer to the caller: the bounce page for a page (tryRebind),
// a 307 for a request carrying a body (rebindBody).  The caller must skip it
// for every forced path (ja4_bot / honeypot / banned / protected / rate-limit
// / test): those are deliberate challenges, not roaming.
func (h *Handler) rebind(w http.ResponseWriter, r *http.Request, site, bt string) bool {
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
			h.logRebindReject(r, site, ip, ja4, reason, "", bt, 0, 0)
		}
		return false
	}
	if ja4 == "" && !cfg.Rebind.AllowNoJA4 {
		// No JA4 reaches this deployment (a front that does not forward
		// X-Client-JA4): the fingerprint gate would degenerate to
		// empty==empty, so refuse unless the operator opted in.
		h.logRebindReject(r, site, ip, ja4, "no_ja4", claims.Lineage, bt, claims.ASN, 0)
		return false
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
			h.logRebindReject(r, site, ip, ja4, "ja4_mismatch", claims.Lineage, bt, claims.ASN, 0)
			return false
		}
		ja4Relaxed = true
	}
	if cookies.FingerprintHash(r.Header.Get("User-Agent")) != claims.UAHash {
		h.logRebindReject(r, site, ip, ja4, "ua_mismatch", claims.Lineage, bt, claims.ASN, 0)
		return false
	}
	// A rule that ends in a CAPTCHA is not satisfied by silently carrying a
	// proof-of-work solve onto another address.  Without this the gate and the
	// re-bind disagree: the gate refuses the roamed credential, the challenge
	// route re-binds it again, and the client loops between them forever --
	// so the two halves of this policy only make sense together.
	//
	// A lineage born of a real CAPTCHA still roams silently, which is the
	// point: the person who solved it keeps their pass across a network
	// change, and the fleet that solved a proof-of-work does not.
	//
	// The site's posture asks the same where it ends in a CAPTCHA
	// (postureNeedsCaptchaGrade): this path runs only for a request no
	// stronger axis claimed, which is exactly where the posture decides.
	// And so does nginx's gate when it says so itself (gateNeedsCaptchaGrade):
	// a country or network default that ends in a CAPTCHA falls on addresses
	// the daemon's lookups place under no rule, and the gate refuses a
	// re-bound proof-of-work pass there all the same.
	if ua := r.Header.Get("User-Agent"); (gateNeedsCaptchaGrade(r) || uaRequiresCaptchaGrade(ua, *cfg) || postureNeedsCaptchaGrade(ua, *cfg)) &&
		!gradeSatisfies(claims.Kind) {
		h.logRebindReject(r, site, ip, ja4, "grade", claims.Lineage, bt, claims.ASN, 0)
		return false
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
				h.logRebindReject(r, site, ip, ja4, "asn_mismatch", claims.Lineage, bt, claims.ASN, curASN)
			}
			return false
		}
	}
	allowed, err := db.RebindAllow(r.Context(), h.DB, claims.Lineage, host,
		cfg.Rebind.MaxRebindsResolved(), cfg.Rebind.MaxRebindsPerHourResolved(), time.Now().Unix())
	if err != nil || !allowed {
		// nil err + !allowed is the per-lineage cap (lifetime or hourly); a non-nil
		// err is a DB fault, not a policy decision, so don't log it as a reject.
		if err == nil {
			h.logRebindReject(r, site, ip, ja4, "cap", claims.Lineage, bt, claims.ASN, curASN)
		}
		return false
	}

	// Mint the new entry (bound to this request's key: the address, or a
	// relay's range) as kind "rebind", NOT "captcha".  Both verify identically
	// everywhere (the kind segment is free-form and HMAC-bound; the C plugin
	// recomputes it verbatim), but IssueBVJ refuses to seed a fresh lineage off
	// a rebound entry.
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
	h.setBVCookie(w, r, cookies.IssueValueAtH(h.sigHash(), cfg.Secret.BVSecret, bindKeyFor(r), host, "rebind",
		reboundIssuedAt(time.Now().Unix(), solveEnds, entryWindow)))

	origPath := truncateAt(visitorOrigPath(r, h.basePath()), 200)
	if !isLocalRedirect(origPath) {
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

// tryRebind: the silent rebind on the challenge route.  Returns true when it
// handled the response (cookie + bounce page written).
func (h *Handler) tryRebind(w http.ResponseWriter, r *http.Request, site, bt string) bool {
	if !h.rebind(w, r, site, bt) {
		return false
	}
	h.serveRebindRedirect(w, rebindBounceTarget(visitorOrigURI(r, h.basePath())))
	return true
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
	if len(orig) > rebindOrigMax || !isLocalRedirect(orig) {
		return ""
	}
	return orig
}

// bodyRebindEligible reports whether a request carrying a body may be
// re-bound in place: the plain path only, as the page's rebind is.  Mirrors
// the reasons the head of ServeChallenge names before it tries the page's
// rebind -- a JA4 bot verdict, a trap, a ban, a protected path (the header,
// or the rule resolved from the original URI), a community-list hit, the rate
// path, the reuse cap, a test or preview -- and, on top, a custom rule nginx
// named for the request: each of those is a challenge meant for this visitor,
// not roaming.
func (h *Handler) bodyRebindEligible(r *http.Request, site string) bool {
	if strings.Contains(r.URL.Path, "/_rl/") || strings.Contains(r.URL.Path, "/admin/test/") {
		return false
	}
	q := r.URL.Query()
	if strings.TrimSpace(q.Get("_force")) != "" || q.Get("_test_ja4") == "1" || strings.TrimSpace(q.Get("_preview")) == "1" {
		return false
	}
	if r.Header.Get("X-Honeypot-Hit") == "1" || r.Header.Get("X-Banned") == "1" {
		return false
	}
	switch strings.TrimSpace(r.Header.Get("X-Protected-Mode")) {
	case nginxconf.ProtectedModePoW, nginxconf.ProtectedModeCaptcha, nginxconf.ProtectedModePoWThenCaptcha:
		return false
	}
	if strings.TrimSpace(r.Header.Get("X-Unmask-Rule")) != "" {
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

// rebindBody answers a request carrying a body whose pass cookie is bound to
// another address.  When the roaming gates pass, the cookie is re-bound and
// the answer is a 307 to the original URL: the browser repeats the same
// request, body and all, now with the re-bound cookie, and the visitor sees
// nothing but the page they asked for.  false when the gates refused or there
// is no local URL to send the request back to -- none, or one longer than a
// Location may be (locationMax; a body has no bounce page to carry it
// instead).  Tested before the gates run: a rebind that cannot be answered
// spends nothing of the lineage's budget and sets no cookie.  bt is the
// session token of the rows this request writes, a refusal's among them.
func (h *Handler) rebindBody(w http.ResponseWriter, r *http.Request, site, bt string) bool {
	orig := visitorOrigURI(r, h.basePath())
	if len(orig) > locationMax || !isLocalRedirect(orig) {
		return false
	}
	if !h.rebind(w, r, site, bt) {
		return false
	}
	w.Header().Set("Location", orig)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Unmask-Mode", "rebind")
	w.WriteHeader(http.StatusTemporaryRedirect)
	return true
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
	if len(p) > locationMax || !isLocalRedirect(p) {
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
// the hunt log; page is the form's own page (sentFromThisHost).
type formBack struct{ token, page string }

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
// (per-lineage rebind budget exhausted), grade (the UA's rule requires a
// CAPTCHA and this lineage was born of a lesser solve).  Kept off PhaseBVRebind so it never
// inflates the "successfully re-bound" count.  Best-effort: an unpackable IP
// skips the row (the refusal already happened at the call site).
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
	if !isLocalRedirect(origPath) {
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

// serveRebindRedirect bounces the just-rebound client back to its original
// page.  An arrival that carries ?_orig= (the browser sits on the
// challenge URL) goes there; native arrivals carry nothing (the plugin rewrote the
// request internally, the browser still shows the original URL), so the script
// falls back to re-requesting the browser's own location -- and to "/" when
// the browser really is parked on a challenge/test URL (direct access), which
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
