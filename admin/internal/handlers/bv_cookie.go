// The pass cookie (_bv) as a request presents it: which value verifies for
// this address and host, and the kind of the entry that did.

package handlers

import (
	"net/http"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// maxBVValues: how many `_bv` values of one request are verified.
// MatchingEntryKind caps the entries inside one value
// (cookies.maxVerifyEntries), but a client can send any number of `_bv=`
// pairs, and each one costs an HMAC and a SHA-256 per entry; the native plugin
// bounds the same work with one per-request budget.  Four values is more than
// a browser carrying a stale cookie beside the fresh one ever presents.
const maxBVValues = 4

// pickValidBV returns the first `_bv` cookie value on the request that
// verifies against the configured secret / validity windows; "" if none do.
//
// Why iterate: r.Cookie("_bv") only returns the first match, and browsers
// can carry duplicate `_bv` entries (= stale cookie at a different path /
// domain shadowing the freshly-set one).  Stopping at the first match
// would lock a legitimate visitor into a permanent challenge loop after
// the stale cookie sorts ahead of the new one in the Cookie header.  The
// matching nginx C plugin does the same iteration in
// ngx_unmask_bv_kind_compute.
// pickValidBV returns the first _bv that verifies for this ip+host, together
// with the kind of the ENTRY that actually verified -- "captcha", "rebind" or
// "pow".
//
// The kind has to come from the matching entry, not from the cookie as a
// whole.  A _bv carries one signed entry per address the client has been seen
// on, joined by "~", so counting dots across the whole value answers a
// different question: a real cookie observed in production reads
// "<3-seg>.rebind~<4-seg>.pow2" -- five dots, neither form -- and the caller
// used to read that as a CAPTCHA pass no matter which half let the request
// through.  MatchingEntryKind runs the same any-match the gate does and
// reports the entry that won.
func pickValidBV(r *http.Request, cfg settings.Settings, ip, site string) (string, string) {
	ch := cfg.Challenge.Resolve(site)
	host := requestHost(r) // must match the host the cookie was issued for
	budget := maxBVValues
	for _, c := range r.Cookies() {
		if c.Name != "_bv" {
			continue
		}
		if budget == 0 {
			break
		}
		budget--
		// Upper bound generous enough for a full 16-entry "~"-list of per-IP
		// signatures (~35 bytes each); MatchingEntryKind any-matches the entries.
		if c.Value == "" || len(c.Value) > 1024 {
			continue
		}
		if kind, ok := cookies.MatchingEntryKind(c.Value, cfg.Secret.BVSecret, ip, host,
			ch.PowCookieValidSecondsResolved(),
			ch.CaptchaCookieValidSecondsResolved(),
			ch.ResolvedPowDifficulty()); ok {
			return c.Value, normalizeBVKind(kind)
		}
	}
	return "", ""
}

// normalizeBVKind maps the cookie package's wire words onto the counter names
// the dashboard aggregates on: the 4-segment form signs itself "pow2" (the
// marker that distinguishes it from a retired scheme) but has always been
// counted as "pow".  An unrecognized kind passes through rather than being
// flattened -- a newer admin minting a kind this build has not heard of should
// show up as itself in the counters, not as a wrong one.
func normalizeBVKind(kind string) string {
	if kind == "pow2" {
		return "pow"
	}
	return kind
}
