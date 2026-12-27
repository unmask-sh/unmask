// Package cookies: issue and verify the _bv cookie.
//
// Format:
//
//	"<issued_unix>.<sig>.<kind>"        // kind is one of the words the daemon signs (issuedKinds)
//	sig = the first hex digits of HMAC("<issued_unix>:<remote_ip>:<host>:<kind>", BV_SECRET):
//	      16 of HMAC-SHA1 or HMAC-SHA256, or 32 of HMAC-SHA256 (SigHash)
//
// The first segment is the issuance unix timestamp in seconds (= second
// granularity).  Previously this was floor(unix/86400) (= day buckets), but
// per-second resolution lets the admin set arbitrary validity windows (= 5
// minutes, 12 hours, 8 days, ...) instead of being rounded up to whole days.
//
// To keep the client's wall clock out of the loop (= clock skew used to be
// absorbed by the 1-day bucket), the issuance time is always SERVER-side:
// the challenge HTML injects window.UNMASK.issued_at = server.Now().Unix(),
// and challenge.js uses that as the cookie's first segment + the PoW seed.
// The admin's /verify endpoint uses time.Now().Unix() at issuance time for
// the CAPTCHA path.  No code path uses the client's Date.now().
//
// JA4 is NOT in the HMAC input.  Behind an L7 LB / proxy, the JA4 that the
// issuer (admin) sees (= the real client JA4 forwarded via header) and the
// JA4 the verifier (nginx plugin) sees (= the LB <-> nginx handshake JA4)
// will differ, so verification would always fail.  Replay protection is
// handled by the remote_ip binding (= once realip module has run, both
// sides see the real client IP).
//
// The PoW path (= cookie issued by challenge.js) is the 4-segment SHA-256 form:
//
//	"<issued_unix>.pow2.<nonce_b36>.<flags_b36>"  (parts[1]="pow2" marker)
//
// We compute SHA-256 of seed = PowSeed(bvSecret, remoteIP, issued) + ":" + nonce
// and verify that leading-zero-bits >= difficulty.  difficulty is
// settings.Challenge.ResolvedPowDifficulty().
package cookies

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// bindIP folds a client IP into the token used in the _bv HMAC seed.  IPv6
// privacy extensions (default on iOS / Android / Windows / macOS) rotate a
// client's address within its /64, so binding to the full /128 re-challenges on
// every rotation; binding IPv6 to the /64 -- the first 8 bytes as 16 lowercase
// hex chars -- lets all of a client's addresses share one signature (the
// roaming list then holds one entry per network, not per address).  IPv4 and
// IPv4-mapped pass through unchanged, so existing IPv4 cookies stay byte-
// identical.  MUST stay identical to the C plugin's unmask_bind_ip_token; a
// /64 is typically one device / subscriber, so widening replay to it is an
// accepted trade for the far smaller IPv6 re-challenge rate.
//
// The argument may also be a bind KEY rather than an address: nginx hands the
// daemon $unmask_bind_key (a relay's published egress range, e.g.
// "140.248.33.0/24") for a client inside one, and the plugin verifies with the
// same string.  A key never parses as an address, so it passes through here
// unchanged -- as it does in the plugin, which uses the variable verbatim.
func bindIP(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip // unparseable -> as-is (defensive; matches C)
	}
	if parsed.To4() != nil {
		return ip // IPv4 or IPv4-mapped -> unchanged
	}
	b := parsed.To16()
	if b == nil {
		return ip
	}
	return hex.EncodeToString(b[:8]) // IPv6 /64 prefix
}

// BindToken is the part of a bind key that a pass bound to it names: the /64
// of an IPv6 address, any other key as it is.  Two addresses with the same
// token share one pass.
func BindToken(key string) string { return bindIP(key) }

// futureSkewToleranceSeconds: a cookie whose issued_unix is up to this many
// seconds in the future is still accepted.  Server clocks (admin + nginx +
// PoW seed) are normally within ms of each other, but NTP slewing or a small
// drift between the admin host and an external nginx box could put issuance
// a few seconds ahead of verification.  60 s is plenty.
const futureSkewToleranceSeconds = 60

// nowUnix returns time.Now().Unix() (= isolated for tests via build tag if
// ever needed, for now plain).
func nowUnix() int64 { return time.Now().Unix() }

// IssueValue computes the cookie value for `Set-Cookie: _bv=<value>`.  Uses
// the server's current unix time as the issuance timestamp.
//
// host binds the cookie to the requested host: the HMAC input includes it, so a
// cookie minted while solving site A's challenge fails verification on site B
// (different host -> different signature).  Without it one solve passed every
// vhost of the install.  Pass the lowercased request host; "" leaves an empty
// host segment (= effectively unbound, for a no-Host request).  MUST stay
// byte-identical to the C plugin's CAPTCHA HMAC input.
func IssueValue(bvSecret, remoteIP, host, kind string) string {
	return issueValueAtH(DefaultSigHash, bvSecret, remoteIP, host, kind, nowUnix())
}

// IssueValueH is IssueValue signing with h (settings.secret.sig_hash); the
// verifier accepts every SigHash, so the choice is the issuer's alone.
func IssueValueH(h SigHash, bvSecret, remoteIP, host, kind string) string {
	return issueValueAtH(h, bvSecret, remoteIP, host, kind, nowUnix())
}

// IssueValueAt is IssueValue carrying the given issue time instead of now.  A
// 3-segment entry is honoured for its kind's window counted from the time it
// carries (kindWindow) -- here and in the C plugin alike -- so the time is
// how its issuer decides when it stops being honoured: the re-bound entry,
// held to the CAPTCHA window, uses it to end where the solve it stands for
// ends.
func IssueValueAt(bvSecret, remoteIP, host, kind string, issued int64) string {
	return issueValueAtH(DefaultSigHash, bvSecret, remoteIP, host, kind, issued)
}

// IssueValueAtH is IssueValueAt signing with h.
func IssueValueAtH(h SigHash, bvSecret, remoteIP, host, kind string, issued int64) string {
	return issueValueAtH(h, bvSecret, remoteIP, host, kind, issued)
}

// issueValueAt / issueJValueAt: the DefaultSigHash forms, the tests' spelling.
func issueValueAt(bvSecret, remoteIP, host, kind string, issued int64) string {
	return issueValueAtH(DefaultSigHash, bvSecret, remoteIP, host, kind, issued)
}

func issueJValueAt(bvSecret, ja4Hash, uaHash, lineage string, asn uint, host, kind string, issued int64) string {
	return issueJValueAtH(DefaultSigHash, bvSecret, ja4Hash, uaHash, lineage, asn, host, kind, issued)
}

func issueValueAtH(h SigHash, bvSecret, remoteIP, host, kind string, issued int64) string {
	if kind == "" {
		kind = "captcha"
	}
	remoteIP = bindIP(remoteIP) // IPv6 -> /64 so privacy-address rotation doesn't re-challenge
	msg := strconv.FormatInt(issued, 10) + ":" + remoteIP + ":" + host + ":" + kind
	sig := h.mac(bvSecret, msg)[:h.sigHexLen()]
	return strconv.FormatInt(issued, 10) + "." + sig + "." + kind
}

// DefaultBVMaxEntries is the default roaming cap -- how many per-IP signatures
// one _bv accumulates (= how many networks a roaming client stays verified on at
// once) when the operator hasn't configured one.  The cap is configurable via
// settings (Rebind.MaxEntries) and clamped to [1, maxVerifyEntries]; the issuer
// (CAPTCHA path here, PoW path in challenge.js) prepends the newest and drops the
// oldest past the cap.  challenge.js reads the same cap from window.UNMASK.
const DefaultBVMaxEntries = 16

// maxVerifyEntries bounds how many ~-joined entries the verifier inspects, so an
// oversized hostile cookie can't force unbounded HMAC/SHA-256 hashing.  It is
// also the hard ceiling for the configurable issuer cap: raising the cap past it
// would also need the native C plugin's matching `n < 16` loop bumped (an atomic
// issuer+plugin redeploy), so AppendEntry and settings both clamp to it.
const maxVerifyEntries = 16

// Verify returns true iff ANY entry in the "~"-delimited _bv list verifies for
// remoteIP within its kind-specific window.  A single-entry value (no "~") is a
// one-element list, so this stays backward compatible.  The any-match lets a
// roaming client hold one signature per IP it verified on (5G / wifi / office),
// so switching networks doesn't re-challenge; the issuer caps the list at the
// configured roaming cap, and a botnet rotating thousands of IPs gains nothing
// because it rarely revisits the same IP (each still costs a fresh solve).
func Verify(value, bvSecret, remoteIP, host string, powValidSeconds, captchaValidSeconds, powDifficulty int) bool {
	if value == "" {
		return false
	}
	for i, entry := range strings.Split(value, "~") {
		if i >= maxVerifyEntries {
			break
		}
		if verifyOne(entry, bvSecret, remoteIP, host, powValidSeconds, captchaValidSeconds, powDifficulty) {
			return true
		}
	}
	return false
}

// MatchingEntryKind returns the kind of the first entry in the "~"-delimited
// _bv list that verifies for remoteIP -- the 3rd segment for the server-issued
// form ("captcha", "rebind", ...), "pow2" for the JS PoW form -- and ok=false
// when none do.  /api/bvj uses the kind to refuse seeding a fresh rebind
// budget off an entry that was itself minted by a rebind (kind "rebind"):
// without that check, every rebound node could mint a fresh lineage at its new
// IP and the per-lineage cap would never accumulate.
func MatchingEntryKind(value, bvSecret, remoteIP, host string, powValidSeconds, captchaValidSeconds, powDifficulty int) (string, bool) {
	_, kind, _, ok := MatchingEntry(value, bvSecret, remoteIP, host, powValidSeconds, captchaValidSeconds, powDifficulty)
	return kind, ok
}

// MatchingEntry is MatchingEntryKind with the entry itself and its issue time
// (unix seconds; the server-supplied issued_at the entry carries, so the
// client's clock has no say in it).  The daemon keeps one record per pass,
// and the entry is what names one: a client that solves the proof-of-work
// again writes a new entry each time, a page that reports the same pass twice
// sends the same one.
func MatchingEntry(value, bvSecret, remoteIP, host string, powValidSeconds, captchaValidSeconds, powDifficulty int) (entry, kind string, issued int64, ok bool) {
	entry, kind, _, issued, ok = MatchingEntryID(value, bvSecret, remoteIP, host, powValidSeconds, captchaValidSeconds, powDifficulty)
	return entry, kind, issued, ok
}

// MatchingEntryID is MatchingEntry with the pass's identity as well: what the
// plugin's $unmask_bv_id names for the entry (PassIDLen hex digits -- the
// first of a 3-segment entry's signature, or of the seed a proof-of-work
// entry answered), the key of the per-pass reuse cap.  The first digits of a
// 32-digit signature too: the identity has one width whatever the form, and
// one value for a pass presented in both (the 16-digit HMAC-SHA256 signature
// is the head of the 32-digit one).
func MatchingEntryID(value, bvSecret, remoteIP, host string, powValidSeconds, captchaValidSeconds, powDifficulty int) (entry, kind, id string, issued int64, ok bool) {
	if value == "" {
		return "", "", "", 0, false
	}
	for i, e := range strings.Split(value, "~") {
		if i >= maxVerifyEntries {
			break
		}
		parts := strings.Split(e, ".")
		if len(parts) == 4 && parts[1] == "pow2" {
			seed, ok := verifyPowSHA256(parts, bvSecret, remoteIP, host, powValidSeconds, powDifficulty)
			if !ok {
				continue
			}
			issued, _ = strconv.ParseInt(parts[0], 10, 64) // verified, so it parses
			return e, "pow2", seed[:PassIDLen], issued, true
		}
		if !verifyOne(e, bvSecret, remoteIP, host, powValidSeconds, captchaValidSeconds, powDifficulty) {
			continue
		}
		issued, _ = strconv.ParseInt(parts[0], 10, 64)
		return e, parts[2], parts[1][:PassIDLen], issued, true // verified: 16 or 32 digits
	}
	return "", "", "", 0, false
}

// MaxEntryLen is the longest a single _bv entry can be and still verify: the
// module holds an entry to 80 bytes before it looks at it (bv_parse_entry),
// and the longest either form reaches is 76.
const MaxEntryLen = 80

// AppendEntry prepends entry to the "~"-delimited _bv list, keeping at most
// `max` entries (newest first, oldest dropped); blank entries and an exact dup of
// the just-added entry are skipped.  `max` is clamped to [1, maxVerifyEntries] so
// a bad config can't push the list past what the verifier inspects.  Used by the
// CAPTCHA issuer (Go) and mirrored by challenge.js for the PoW path so a roaming
// client accumulates one signature per IP instead of overwriting the previous
// network's.
//
// An entry of `existing` longer than MaxEntryLen is dropped as well.
// `existing` is the cookie the client sent, and what is kept of it goes back
// in a Set-Cookie: copied whole, a cookie of a few KB with no "~" in it came
// back as one entry of that size, in a response header nginx's 4096-byte
// buffer could not hold.  No verifier accepts such an entry, so nothing a
// client holds is lost; the list this returns is at most 16 entries of 80
// bytes.
func AppendEntry(existing, entry string, max int) string {
	if max < 1 {
		max = 1
	} else if max > maxVerifyEntries {
		max = maxVerifyEntries
	}
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return existing
	}
	out := []string{entry}
	for _, e := range strings.Split(existing, "~") {
		if len(out) >= max {
			break
		}
		if e = strings.TrimSpace(e); e == "" || e == entry || len(e) > MaxEntryLen {
			continue
		}
		out = append(out, e)
	}
	return strings.Join(out, "~")
}

// verifyOne returns true iff `value` is a valid single-entry signature signed
// within the kind-specific validity window for remoteIP.
//
// Two formats are accepted:
//  1. CAPTCHA path  : "<issued_unix>.<HMAC 16 or 32 hex>.<kind>"      (3 segments. issued by server; the forms of SigHash)
//  2. SHA-256 PoW   : "<issued_unix>.pow2.<nonce_b36>.<flags_b36>"    (4 segments. issued by challenge.js)
//
// In the PoW path the client computes the hash in JS and issues the cookie
// itself, but the SEED is server-supplied: window.UNMASK.pow_seed =
// PowSeed(bvSecret, remoteIP, issued).  Binding the seed to the secret + IP is
// what makes the PoW unforgeable (no offline precompute) and non-transferable
// (no cross-IP reuse).  The issued_unix is also server-supplied
// (= window.UNMASK.issued_at), so the client's wall clock has no effect on the
// seed or the validity window.
//
// powValidSeconds / captchaValidSeconds let the server tune the two paths
// independently down to the second.  Browser-side cookie Max-Age is
// decoupled (= fixed at 1 year) so a settings change here takes effect on
// the next request instead of waiting for in-flight cookies to expire.
//
// powDifficulty is the SHA-256 PoW target leading-zero-bits
// (= settings.Challenge.ResolvedPowDifficulty()).
func verifyOne(value, bvSecret, remoteIP, host string, powValidSeconds, captchaValidSeconds, powDifficulty int) bool {
	if value == "" {
		return false
	}
	parts := strings.Split(value, ".")
	// PoW format: 4 segments with parts[1]="pow2" marker.
	if len(parts) == 4 && parts[1] == "pow2" {
		_, ok := verifyPowSHA256(parts, bvSecret, remoteIP, host, powValidSeconds, powDifficulty)
		return ok
	}
	// CAPTCHA format: 3 segments.  Verify via HMAC.
	if len(parts) != 3 {
		return false
	}
	issued, ok := parseIssued(parts[0])
	if !ok {
		return false
	}
	kind := parts[2]
	if !issuedKinds[kind] {
		return false
	}
	if !withinWindow(issued, kindWindow(kind, powValidSeconds, captchaValidSeconds)) {
		return false
	}
	// host is folded into the HMAC input, so re-issuing for the CURRENT host
	// reproduces the signature only if the cookie was minted for this same host.
	// Every form of the signature's width is tried: a cookie signed before an
	// install moved its issuing stays good for its window (formsOfWidth, the
	// module's rule too), and a width no form has matches nothing.
	for _, h := range formsOfWidth(len(parts[1])) {
		expected := issueValueAtH(h, bvSecret, remoteIP, host, kind, issued)
		if hmac.Equal([]byte(expected), []byte(value)) {
			return true
		}
	}
	return false
}

// issuedKinds are the words the admin actually signs into the kind segment of
// a 3-segment entry.  The verifier accepts no other word there, and the reason
// is not tidiness: the kind is the tail of the HMAC input, and one other
// message this secret signs has the same shape.  The PoW seed is
// HMAC(secret, "<issued>:<ip>:<host>:pow_seed") -- the string the challenge
// page hands every visitor in the clear -- so its first 16 hex digits WERE a
// valid signature of kind "pow_seed", and a client could present
// "<issued>.<seed[:16]>.pow_seed" as a pass without hashing once, for the
// CAPTCHA window rather than the PoW one.  (The seed is 40 digits, so it
// spells the 32-digit signature of that kind as well.)  Listing the kinds closes that
// without changing the seed derivation, which the C plugin would have to
// change in the same breath (a daemon upgraded ahead of an nginx reload would
// otherwise mint seeds the running plugin cannot verify).  MUST stay in step
// with the plugin's kind switch in ngx_unmask_bv_verify_one, which refuses an
// unknown kind for the same reason; add a kind in both places or nowhere.
var issuedKinds = map[string]bool{
	"captcha":     true,
	"rebind":      true,
	"passthrough": true,
	"pow":         true, // the math fallback's downgraded pass (handlers.VerifyJSON)
}

// kindWindow: how long a 3-segment entry of this kind is honoured, counted
// from the time it carries -- the window of what it is a pass of.  A solved
// CAPTCHA, and the re-bound entry that stands for a solve (dated so that
// this window ends where the solve's own does, handlers.reboundIssuedAt),
// are held to the CAPTCHA window.  The math fallback's downgraded "pow" is a
// proof-of-work-grade pass, and "passthrough" one nobody proved anything
// for: both are held to the proof-of-work window, which is what a pass of
// that grade earned any other way is held to.  Every 3-segment entry used to
// get the CAPTCHA window -- on the defaults, fourteen days for a pass graded
// for seven.  MUST match the module (ngx_unmask_bv_verify_one).
func kindWindow(kind string, powValidSeconds, captchaValidSeconds int) int {
	switch kind {
	case "pow", "passthrough":
		return powValidSeconds
	}
	return captchaValidSeconds
}

// withinWindow: true iff issued is no further in the future than the small
// skew tolerance AND not older than validSeconds.
func withinWindow(issued int64, validSeconds int) bool {
	now := nowUnix()
	if issued > now+futureSkewToleranceSeconds {
		return false
	}
	if now-issued > int64(validSeconds) {
		return false
	}
	return true
}

// verifyPowSHA256: verify the SHA-256 PoW cookie issued by challenge.js.
//
// challenge.js generation logic (= matches sha256() + the solve loop in challenge.js):
//
//	issued = window.UNMASK.issued_at  (= server-supplied unix seconds)
//	seed   = window.UNMASK.pow_seed   (= server-supplied; see PowSeed)
//	Iterate nonce 0..N and pick the first nonce where the leading zero bits
//	of SHA-256(seed + ":" + nonce) >= pow_difficulty.
//	cookie = issued + ".pow2." + nonce.toString(36) + "." + flags.toString(36)
//
// The server recomputes the seed via PowSeed(bvSecret, remoteIP, issued) and
// re-runs SHA-256, accepting if leading-zero-bits >= powDifficulty.  Because the
// seed binds the BV secret + client IP, the cookie cannot be precomputed offline
// nor reused from another IP.  Falls back to default difficulty 18 if invalid.
// PowSeed derives the server-bound PoW seed for an issuance time + client IP.
// challenge.js receives it (window.UNMASK.pow_seed) and brute-forces a nonce
// over SHA-256(seed + ":" + nonce); the verifier (here, and the C plugin in
// native mode) recomputes the same seed.  Binding the seed to the BV secret
// makes the PoW impossible to precompute offline (an attacker can't derive the
// seed without the secret -- it must fetch the challenge), and binding it to
// the client IP makes a solved cookie non-transferable to other IPs (= a botnet
// can't share one solve, and one solve no longer passes for the whole internet
// for the validity window).  The HMAC mirrors the CAPTCHA path so the C plugin
// reuses the same primitive; MUST stay byte-identical to ngx_unmask_pow_seed().
func PowSeed(bvSecret, remoteIP, host string, issued int64) string {
	return PowSeedH(DefaultSigHash, bvSecret, remoteIP, host, issued)
}

// PowSeedH is PowSeed derived with h's MAC.  Whatever h, the seed is 40 hex
// digits (SHA-256's MAC is cut to 160 bits), so the challenge page,
// challenge.js and the module's buffers see one shape -- SigSHA256 and
// SigSHA256Wide derive the same seed, a signature's width being no part of
// it; the verifier derives it with each MAC of SigHashes, so a cookie solved
// against either seed verifies.
func PowSeedH(h SigHash, bvSecret, remoteIP, host string, issued int64) string {
	remoteIP = bindIP(remoteIP) // IPv6 -> /64 (see bindIP); same token as the C verifier
	return h.mac(bvSecret, powSeedMessage(remoteIP, host, issued))[:powSeedHexLen]
}

const powSeedHexLen = 40

func powSeedMessage(remoteIP, host string, issued int64) string {
	return strconv.FormatInt(issued, 10) + ":" + remoteIP + ":" + host + ":pow_seed"
}

// SeedAddress is the address seed was handed out to (PowSeedH, with h's MAC,
// for host at issued): ip, or another one of its /24.  "" when it is neither.
// An ip that is no IPv4 address -- an IPv6 one, a relay's key -- has no
// neighbours.
//
// The seed is a MAC over the address, so the one found is the one the page
// went to and no other.  A proof of work alone, tried on each of them, would
// fit one in a thousand made up.
func SeedAddress(h SigHash, bvSecret, seed, ip, host string, issued int64) string {
	if hmac.Equal([]byte(PowSeedH(h, bvSecret, ip, host, issued)), []byte(seed)) {
		return ip
	}
	addr, err := netip.ParseAddr(ip)
	want, bad := hex.DecodeString(seed)
	if err != nil || !addr.Is4() || bad != nil || len(seed) != powSeedHexLen {
		return ""
	}
	m := h.newMAC(bvSecret) // one for all: setting up the key is most of the work
	var sum [sha256.Size]byte
	near := addr.As4()
	for i := 0; i < 256; i++ {
		near[3] = byte(i)
		a := netip.AddrFrom4(near).String()
		m.Reset()
		m.Write([]byte(powSeedMessage(a, host, issued)))
		if hmac.Equal(m.Sum(sum[:0])[:len(want)], want) {
			return a
		}
	}
	return ""
}

// CaptchaLegHost is the host the seed of a page is derived for whose proof of
// work is only the first leg, a CAPTCHA behind it, and must not do as a pass:
// PowSeed's message then names a host no request can be for, so neither the
// module nor Verify takes the proof, and the verify of that CAPTCHA, which
// asks for it, does (powProofFor).  nginx refuses a Host with a slash in it.
func CaptchaLegHost(host string) string { return host + "/captcha" }

// verifyPowSHA256 reports whether the entry solves the proof-of-work for one
// of the seeds this address and host could have been handed (PowSeedH, with
// each MAC of SigHashes), and that seed: the pass's identity is derived from
// it (passIDOf).
func verifyPowSHA256(parts []string, bvSecret, remoteIP, host string, validSeconds, powDifficulty int) (seed string, ok bool) {
	if powDifficulty < 8 || powDifficulty > 24 {
		powDifficulty = 18
	}
	issuedStr, nonceB36 := parts[0], parts[2]
	// parts[3] = flags (not verified).  parts[1] = "pow2" already detected.
	issued, ok := parseIssued(issuedStr)
	if !ok {
		return "", false
	}
	if !withinWindow(issued, validSeconds) {
		return "", false
	}
	nonce, ok := parseNonce(nonceB36)
	if !ok {
		return "", false
	}
	for _, h := range SigHashes {
		seed := PowSeedH(h, bvSecret, remoteIP, host, issued)
		sum := sha256.Sum256([]byte(seed + ":" + strconv.FormatInt(nonce, 10)))
		if leadingZeroBits(sum[:]) >= powDifficulty {
			return seed, true
		}
	}
	return "", false
}

// parseIssued and parseNonce read an entry's issue time and a proof-of-work's
// nonce the way the module does (bv_atoll, bv_base36): digits alone, of a
// bounded length -- decimal up to 18, base 36 up to 13 -- with no sign and
// nothing else.  strconv.ParseInt takes a leading '+' or '-', so the daemon
// verified "+<issued>.pow2..." and "<issued>.pow2.+<nonce>...", spellings the
// module refuses: the two have to agree on what a pass is.
func parseIssued(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 18 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

func parseNonce(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 13 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 36, 64)
	return v, err == nil
}

// leadingZeroBits: count the number of leading zero bits from the MSB end of
// the byte slice.  Matches the same-name function in challenge.js
// (= big-endian, counts from the MSB of byte 0).
func leadingZeroBits(b []byte) int {
	bits := 0
	for _, v := range b {
		if v == 0 {
			bits += 8
			continue
		}
		// leading-zero count within the non-zero byte
		for mask := byte(0x80); mask != 0; mask >>= 1 {
			if v&mask != 0 {
				return bits
			}
			bits++
		}
		return bits
	}
	return bits
}

// --------------------------------------------------------------------
// _bvj: the roaming-rebind companion cookie
// --------------------------------------------------------------------
//
// _bvj rides alongside _bv but is read ONLY by the admin -- the nginx C plugin
// parses _bv and ignores _bvj entirely.  Its job: when a roaming client whose
// IP changed (a 5G cell handoff hops to a new CGNAT address) lands on the
// challenge route because its _bv no longer verifies for the new IP, the admin
// re-binds a fresh _bv entry for that IP INSTEAD of issuing a PoW, provided the
// request still looks like the same client that solved earlier.
//
// Format (7 dot-separated segments):
//
//	"<issued_unix>.<ja4h>.<uah>.<lineage>.<asn>.<kind>.<sig>"
//	sig = the first 16 or 32 hex digits (SigHash, as for _bv) of HMAC(
//	        "<issued>:<ja4h>:<uah>:<lineage>:<asn>:<kind>:<host>:bvj", BV_SECRET)
//
// Segments:
//   - ja4h / uah : short hashes of the JA4 + User-Agent the admin saw at solve
//     time (X-Client-JA4 + UA header).  Recomputed from the same headers at
//     rebind time; a mismatch (a stolen cookie replayed by a client with a
//     different TLS stack / UA) refuses rebind.  Both issuer and verifier are
//     the admin reading the SAME headers, so unlike _bv (whose JA4 differs
//     across an L7 LB and is therefore left out of its HMAC) these compare
//     consistently in every deployment.
//   - lineage : random id keying the server-side rebind cap (db.RebindLineage)
//     -- bounds how many times / how fast one solve is re-bound, enforced
//     fleet-wide on a shared DB and across daemon restarts.
//   - asn : autonomous-system number of the IP at solve time (0 = unknown / no
//     ASN db).  Compared to the new IP's ASN at rebind time as a veto: a
//     datacenter replaying a residential solve mismatches and is refused.  With
//     no ASN db loaded the veto is skipped and the cap alone bounds replay
//     (see settings.RebindConfig).
//   - The "bvj" suffix domain-separates this HMAC from the _bv CAPTCHA HMAC
//     even though both key off BV_SECRET.
//
// The host binding mirrors _bv: a _bvj minted on site A can't drive a rebind on
// site B (different host -> different signature).

// JClaims is the validated payload of a _bvj cookie.
//
// JA4Hash is a "~"-joined SET of fingerprint hashes, not a single value: a
// modern browser legitimately presents several JA4s for one identity (HTTP/2
// over TCP and HTTP/3 over QUIC produce entirely different handshakes), so the
// _bvj accumulates the fingerprints it has solved under and a rebind passes on
// any of them.  A single-hash value (no "~") is the degenerate case and stays
// wire-identical to the pre-multi format, so older _bvj cookies keep verifying.
type JClaims struct {
	Issued  int64
	JA4Hash string
	UAHash  string
	Lineage string
	ASN     uint
	Kind    string
}

// JA4Matches reports whether h is one of the "~"-joined fingerprint hashes this
// _bvj was minted under.  Used by the rebind JA4 gate so a device rebinds
// silently on any transport (h2/h3) it has previously solved under.
func (c JClaims) JA4Matches(h string) bool {
	if c.JA4Hash == h { // fast path: single-hash _bvj (the common case)
		return true
	}
	for _, p := range strings.Split(c.JA4Hash, "~") {
		if p == h {
			return true
		}
	}
	return false
}

// FingerprintHash returns a short, stable, NON-secret hash of s (a JA4 string
// or a User-Agent) for embedding in _bvj.  It is a length reduction, not a
// security primitive: an attacker who can reproduce the victim's JA4 / UA
// reproduces this hash too.  _bvj's replay resistance comes from the signature,
// the ASN veto and the server-side cap -- never from this hash being secret.
func FingerprintHash(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// AppendJA4Hash adds h to the "~"-joined fingerprint set in existing, returning
// the new joined value.  Already-present hashes are a no-op (the set stays as
// is); when adding would exceed max entries the oldest (front) is evicted, so a
// device accumulates its current transports without the set growing unbounded
// from a stolen-cookie attacker re-solving under many stacks.  max <= 0 means no
// cap.  An empty h returns existing unchanged.
func AppendJA4Hash(existing, h string, max int) string {
	if h == "" {
		return existing
	}
	var parts []string
	if existing != "" {
		parts = strings.Split(existing, "~")
	}
	for _, p := range parts {
		if p == h {
			return existing // already known; nothing to add
		}
	}
	parts = append(parts, h)
	if max > 0 && len(parts) > max {
		parts = parts[len(parts)-max:] // drop oldest
	}
	return strings.Join(parts, "~")
}

// LineageOf is the lineage id of the solve behind a pass (24 hex chars): a
// MAC, under the BV secret, of the pass's identity (MatchingEntryID's id,
// IssuedPassID) and the host it was earned on.
//
// A lineage is a rebind budget, and a budget belongs to a solve.  The id
// used to be drawn at random each time one was minted, so a client that
// asked /api/bvj again without sending its _bvj back was handed another
// lineage, and another budget, for the same solve: the cap on how far one
// solve can be carried counted the requests, not the solve.  Derived from
// the pass, every credential minted for one solve names the same lineage,
// whichever endpoint minted it and however often.  ("" for a pass without an
// identity: there is no solve to name.)
func LineageOf(bvSecret, host, passID string) string {
	if passID == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(bvSecret))
	mac.Write([]byte("lineage:" + host + ":" + passID))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}

// IssuedPassID is the identity of a pass the daemon has just issued
// (IssueValue's "<issued>.<signature>.<kind>"): what MatchingEntryID returns
// for the same entry once it comes back in a cookie.  "" for anything else.
func IssuedPassID(value string) string {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || len(parts[1]) < PassIDLen {
		return ""
	}
	return parts[1][:PassIDLen]
}

// IssueJValue builds the _bvj cookie value.  asn is the solve-time ASN (0 if
// unknown / no ASN db).  Mirrors IssueValue's host binding.
func IssueJValue(bvSecret, ja4Hash, uaHash, lineage string, asn uint, host, kind string) string {
	return issueJValueAtH(DefaultSigHash, bvSecret, ja4Hash, uaHash, lineage, asn, host, kind, nowUnix())
}

// IssueJValueAt is IssueJValue dated at issued: the time of the solve the
// credential records, so its window is that solve's window.
func IssueJValueAt(bvSecret, ja4Hash, uaHash, lineage string, asn uint, host, kind string, issued int64) string {
	return issueJValueAtH(DefaultSigHash, bvSecret, ja4Hash, uaHash, lineage, asn, host, kind, issued)
}

// IssueJValueAtH is IssueJValueAt signing with h.
func IssueJValueAtH(h SigHash, bvSecret, ja4Hash, uaHash, lineage string, asn uint, host, kind string, issued int64) string {
	return issueJValueAtH(h, bvSecret, ja4Hash, uaHash, lineage, asn, host, kind, issued)
}

func issueJValueAtH(h SigHash, bvSecret, ja4Hash, uaHash, lineage string, asn uint, host, kind string, issued int64) string {
	if kind == "" {
		kind = "captcha"
	}
	asnS := strconv.FormatUint(uint64(asn), 10)
	issuedS := strconv.FormatInt(issued, 10)
	msg := issuedS + ":" + ja4Hash + ":" + uaHash + ":" + lineage + ":" + asnS + ":" + kind + ":" + host + ":bvj"
	sig := h.mac(bvSecret, msg)[:h.sigHexLen()]
	return issuedS + "." + ja4Hash + "." + uaHash + "." + lineage + "." + asnS + "." + kind + "." + sig
}

// ParseJValue validates a _bvj cookie's signature, host binding and age window,
// returning the claims iff valid.  validSeconds should track the _bv solve
// window so a _bvj never outlives the solve it represents.
func ParseJValue(value, bvSecret, host string, validSeconds int) (JClaims, bool) {
	var zero JClaims
	if value == "" {
		return zero, false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 7 {
		return zero, false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return zero, false
	}
	if !withinWindow(issued, validSeconds) {
		return zero, false
	}
	ja4h, uah, lineage, asnS, kind := parts[1], parts[2], parts[3], parts[4], parts[5]
	asn64, err := strconv.ParseUint(asnS, 10, 32)
	if err != nil {
		return zero, false
	}
	for _, h := range formsOfWidth(len(parts[6])) {
		expected := issueJValueAtH(h, bvSecret, ja4h, uah, lineage, uint(asn64), host, kind, issued)
		if hmac.Equal([]byte(expected), []byte(value)) {
			return JClaims{Issued: issued, JA4Hash: ja4h, UAHash: uah, Lineage: lineage, ASN: uint(asn64), Kind: kind}, true
		}
	}
	return zero, false
}
