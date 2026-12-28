package events

import (
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// Visitors stuck at the challenge: what the over-block circuit breaker reads.
//
// A visitor who cannot get past the challenge leaves one of two marks, the
// first of them the shape of the 2026-06-08 production loop:
//
//   - the pass is not honoured: the visitor passes, and the same page on the
//     same site is challenged again moments later (a _bv nginx rejects -- the
//     daemon and the plugin on different secrets, or a stale challenge script
//     solving the old proof-of-work);
//   - the pass never comes: the answer to a CAPTCHA fails verification.
//
// Both are counted per address, against the addresses that ran the challenge
// at all, and both from what the daemon itself saw.  The beacon handler
// writes four marks for this, and drops a page's claim to any of them:
//
//   - pass_verified: the pass beacon's own request carries a fresh _bv entry
//     that verifies -- a pass the daemon vouches for;
//   - pass_refused: that request carries a _bv and no entry of it verifies --
//     a pass the page reports and the daemon would not honour itself (a proxy
//     in front whose addresses the web server was not told to look through,
//     a script solving for other settings than the daemon holds);
//   - verify_refused: on a verify_ng beacon, when the same address's
//     /api/verify was refused under the same beacon token;
//   - herd: the visitor is one of a herd from a cloud
//     (settings.AsnConfig.CloudHerdDisabled).
//
// The first loop reads a pass the daemon vouched for or refused, the second
// a refused answer; Passed counts vouched passes only.  The page's word
// alone used to be enough -- a beacon that said "verify_ng", a pass beacon
// no cookie stood behind -- and a few addresses that each sent one such
// beacon opened the breaker.  Left unseen on purpose: a browser that presents
// no cookie at all on its pass beacon.  The daemon cannot tell it from a
// crawler that keeps none, which is anyone's to send.
//
// An IPv6 address counts as its /64, the least one client is given, here as
// in every per-address budget: one machine holds a whole /64 of addresses.
// What remains open is in the comment on
// settings.OverBlockConfig.AutoPassthrough.
//
// Not every refused answer is a visitor stuck.  The built-in CAPTCHA goes on
// to an arithmetic problem where the box alone is not enough: that answer is
// refused, the next one passes, and the visitor is in.  Refusals the daemon
// vouched for a pass of the same page after are left out -- of that page: where
// one path asks for a CAPTCHA that lets nobody in, its visitors pass elsewhere
// on the site.  And a herd from a cloud is a crawler, asked for a CAPTCHA to
// stay outside.  It counts on neither side, or it would open the breaker that
// lets it in.
//
// The breaker used to divide challenge serves by addresses instead, and one
// scanner hammering a site with a browser's user-agent lifted that average
// over the threshold while every person in the window passed: two false
// alarms on one install in an afternoon (2026-10-07).  An address that
// ran the challenge and was then shown it again, or failed it, is a visitor
// the product is failing; one that never ran it is not.
//
// Individual addresses get stuck every day -- a browser that drops cookies, a
// crawler that keeps no cookie jar but runs the script -- a handful in ten
// minutes on a busy site, a few percent of those that ran the challenge.  A
// loop that over-blocks the site makes nearly all of them stuck.

// loopGap: the same page on the same site and address, challenged again
// within this long of a pass, is the pass not being honoured.  The loops seen
// reload within a second or two; a person behind a shared address who meets
// the challenge for themselves is mostly on another page, or later.
const loopGap = 30 * time.Second

// passPhases are the events a pass records: the _bv cookie issued after the
// proof-of-work, the CAPTCHA, or both.
var passPhases = []string{"bv_pow_only", "bv_captcha_only", "bv_pow_then_captcha"}

// stuckExamples: how many stuck addresses a report names.
const stuckExamples = 5

// StuckReport is one window's reading.
type StuckReport struct {
	Minutes int
	// Loaders: distinct addresses that ran the challenge (a load event),
	// an IPv6 address counted as its /64; without a herd from a cloud.
	Loaders int
	// Stuck: distinct addresses (an IPv6 one as its /64) either re-challenged
	// on the same page right after a pass the daemon vouched for
	// (Rechallenged) or refused by the daemon's verify and not let in on that
	// page since (VerifyFailed).
	Stuck        int
	Rechallenged int
	VerifyFailed int
	// ProofLoaders / ProofStuck: Loaders and Stuck where the challenge was the
	// proof of work alone (AtProof).
	ProofLoaders, ProofStuck int
	// Passed: distinct addresses (an IPv6 one as its /64) with a pass the
	// daemon vouched for.
	Passed int
	// Serves / ServeIPs / Loads: the window's challenge volume, for the
	// report's reader (set only when asked for: counting every serve of a
	// long window costs a scan the decision does not need).
	Serves, ServeIPs, Loads int
	// Examples: the stuck addresses with the most marks, most first.
	Examples []StuckExample
}

// StuckExample is one stuck address: IP is the address, or for IPv6 the /64
// it was counted as.
type StuckExample struct {
	IP, Site, Path string
	// Rechallenged: times it was shown the challenge again within loopGap of
	// passing; VerifyFailed: answers that failed verification.
	Rechallenged, VerifyFailed int
}

// StuckShare is Stuck over the addresses that ran the challenge, in percent.
// An address can be stuck without a load in the window (it loaded just before
// it), so the stuck addresses are counted among those that ran it.
func (r StuckReport) StuckShare() int {
	den := r.Loaders
	if r.Stuck > den {
		den = r.Stuck
	}
	if den == 0 {
		return 0
	}
	return r.Stuck * 100 / den
}

// AtProof is the report on the pages whose challenge is the proof of work
// alone, the ones the breaker's pass-through opens
// (settings.OverBlockConfig.AutoPassthrough).  Who is stuck at them was shown
// the page again after a pass: an answer the verify refuses is a CAPTCHA's.
func (r StuckReport) AtProof() StuckReport {
	return StuckReport{Minutes: r.Minutes, Loaders: r.ProofLoaders, Stuck: r.ProofStuck, Rechallenged: r.ProofStuck}
}

// proofOnly is the chain of a page that asks for the proof of work and nothing
// after it (settings.RateChallengePoWOnly).
const proofOnly = "pow_only"

// StuckVisitors reads the last `minutes` of the event log.  withVolume also
// counts every challenge served (StuckReport.Serves / ServeIPs / Loads).
func StuckVisitors(ctx context.Context, d *db.DB, minutes int, withVolume bool) (StuckReport, error) {
	r := StuckReport{Minutes: minutes}
	since := d.NowMinusMinutes(minutes)
	passIn := "'" + strings.Join(passPhases, "','") + "'"

	// The window's counts.  Serves are the bulk of the log; they are counted
	// only when the reader asked for the volume.
	phases := "'load'," + passIn
	if withVolume {
		phases = "'serve'," + phases
	}
	// Passes are counted below, where their payload is read (pass_verified).
	herd := "COALESCE(" + d.JSONExtract("payload_json", "$.herd") + ", 0)"
	err := d.QueryRowContext(ctx, `SELECT
	           COALESCE(SUM(CASE WHEN phase = 'serve' THEN 1 ELSE 0 END), 0),
	           COUNT(DISTINCT CASE WHEN phase = 'serve' THEN ip_address END),
	           COALESCE(SUM(CASE WHEN phase = 'load' THEN 1 ELSE 0 END), 0),
	           COUNT(DISTINCT CASE WHEN phase = 'load' AND `+herd+` = 0 THEN `+visitorSQL+` END),
	           COUNT(DISTINCT CASE WHEN phase = 'load' AND `+herd+` = 0 AND `+d.JSONExtract("payload_json", "$.chmode")+` = '`+proofOnly+`' THEN `+visitorSQL+` END)
	         FROM unmask_event
	         WHERE phase IN (`+phases+`) AND date_created > `+since).
		Scan(&r.Serves, &r.ServeIPs, &r.Loads, &r.Loaders, &r.ProofLoaders)
	if err != nil {
		return r, err
	}

	marks := map[string]*StuckExample{} // by visitor (visitorKey)
	mark := func(ipb []byte, site, path string) *StuckExample {
		k := visitorKey(ipb)
		e := marks[k]
		if e == nil {
			e = &StuckExample{IP: visitorName(ipb), Site: site, Path: path}
			marks[k] = e
		}
		return e
	}

	// Answers the daemon's verify refused.  A verify_ng beacon without the
	// daemon's mark is the page's word only: anyone holding a beacon token
	// can send one, from as many addresses as they have.
	type page struct{ visitor, site, path string }
	type refusal struct {
		ipb []byte
		on  page
		at  time.Time
	}
	var refused []refusal
	rows, err := d.QueryContext(ctx, `SELECT ip_address, site, payload_json, date_created FROM unmask_event
	         WHERE phase = 'verify_ng' AND date_created > `+since)
	if err != nil {
		return r, err
	}
	for rows.Next() {
		var ipb []byte
		var site, payload *string
		var at any
		if err := rows.Scan(&ipb, &site, &payload, &at); err != nil {
			rows.Close()
			return r, err
		}
		m := readPayloadMarks(payload)
		if !m.VerifyRefused || m.Herd {
			continue
		}
		t, _ := eventTime(at)
		refused = append(refused, refusal{ipb, page{visitorKey(ipb), deref(site), m.Path}, t})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return r, err
	}

	// Passes, then the challenges served to the same addresses: a serve of the
	// passed page within loopGap is the pass not honoured.  A pass counts only
	// as the daemon vouched for it (the request's own cookie, or a pass the
	// daemon recorded itself) or refused it (the request's cookie verifies
	// for nothing): a pass beacon is otherwise the page's word, and a serve
	// after it is any client asking for the page twice.  Passed is the
	// vouched ones alone.
	type key struct{ ip, site, path string }
	passedAt := map[key][]time.Time{}
	var passIPs [][]byte
	seenIP := map[string]bool{}
	passed := map[string]bool{}     // by visitorKey
	vouched := map[page]time.Time{} // the last pass of a page the daemon vouched for
	rows, err = d.QueryContext(ctx, `SELECT ip_address, site, payload_json, date_created FROM unmask_event
	         WHERE phase IN (`+passIn+`) AND date_created > `+since)
	if err != nil {
		return r, err
	}
	for rows.Next() {
		var ipb []byte
		var site, payload *string
		var at any
		if err := rows.Scan(&ipb, &site, &payload, &at); err != nil {
			rows.Close()
			return r, err
		}
		m := readPayloadMarks(payload)
		if !m.PassVerified && !m.PassRefused {
			continue
		}
		if m.PassVerified {
			passed[visitorKey(ipb)] = true
		}
		t, ok := eventTime(at)
		if !ok {
			continue
		}
		if on := (page{visitorKey(ipb), deref(site), m.Path}); m.PassVerified && t.After(vouched[on]) {
			vouched[on] = t
		}
		k := key{string(ipb), deref(site), m.Path}
		passedAt[k] = append(passedAt[k], t)
		if !seenIP[string(ipb)] {
			seenIP[string(ipb)] = true
			passIPs = append(passIPs, ipb)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return r, err
	}
	r.Passed = len(passed)
	for _, no := range refused {
		// Let in by a later answer: the arithmetic problem behind the box.
		if in, ok := vouched[no.on]; ok && !in.Before(no.at) {
			continue
		}
		mark(no.ipb, no.on.site, no.on.path).VerifyFailed++
	}
	atProof := map[string]bool{} // by visitorKey
	for start := 0; start < len(passIPs); start += 200 {
		chunk := passIPs[start:min(start+200, len(passIPs))]
		args := make([]any, len(chunk))
		for i, b := range chunk {
			args[i] = b
		}
		rows, err := d.QueryContext(ctx, `SELECT ip_address, site, payload_json, date_created FROM unmask_event
		         WHERE phase = 'serve' AND date_created > `+since+`
		           AND ip_address IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return r, err
		}
		for rows.Next() {
			var ipb []byte
			var site, payload *string
			var at any
			if err := rows.Scan(&ipb, &site, &payload, &at); err != nil {
				rows.Close()
				return r, err
			}
			// A challenge served on purpose to a visitor who has passed --
			// the reuse cap, a rate rule -- is the product deciding, not a
			// pass that was lost.  Every rule is taken for one: a pass lost
			// at a page that only a rule asks for (a protected path, a
			// country's row) is not seen here.
			//
			// And one that names no page of the site is the challenge at its
			// own address, or a test page.  It is shown whatever pass its
			// visitor holds: three people who tried the test pages twice
			// raised the alert on a quiet site.
			m := readPayloadMarks(payload)
			if !m.unruled() || m.Path == "" {
				continue
			}
			t, ok := eventTime(at)
			if !ok {
				continue
			}
			for _, p := range passedAt[key{string(ipb), deref(site), m.Path}] {
				if gap := t.Sub(p); gap >= 0 && gap <= loopGap {
					mark(ipb, deref(site), m.Path).Rechallenged++
					if m.Chain == proofOnly {
						atProof[visitorKey(ipb)] = true
					}
					break
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return r, err
		}
	}

	all := make([]StuckExample, 0, len(marks))
	for _, e := range marks {
		all = append(all, *e)
		if e.Rechallenged > 0 {
			r.Rechallenged++
		}
		if e.VerifyFailed > 0 {
			r.VerifyFailed++
		}
	}
	r.Stuck, r.ProofStuck = len(all), len(atProof)
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i].Rechallenged+all[i].VerifyFailed, all[j].Rechallenged+all[j].VerifyFailed
		if a != b {
			return a > b
		}
		return all[i].IP < all[j].IP
	})
	if len(all) > stuckExamples {
		all = all[:stuckExamples]
	}
	r.Examples = all
	return r, nil
}

// payloadMarks is what the breaker reads of an event's payload: the page and
// the reason, the chain a serve names, and the daemon's own marks on a beacon
// (the beacon handler drops a page's claim to any before it writes the row).
type payloadMarks struct {
	Path, Reason  string
	Chain         string // ch_mode: what the page served asks for
	ByDefault     bool   // force_default: the reason is a tab's default action, no rule
	PassVerified  bool   // pass_verified: the daemon vouched for the pass
	PassRefused   bool   // pass_refused: the pass's own cookie verified for nothing
	VerifyRefused bool   // verify_refused: the daemon's verify refused this client
	Herd          bool   // herd: the visitor is one of a herd from a cloud
}

func readPayloadMarks(payload *string) payloadMarks {
	if payload == nil || *payload == "" {
		return payloadMarks{}
	}
	var p struct {
		OrigPath      string `json:"orig_path"`
		ForceReason   string `json:"force_reason"`
		ChMode        string `json:"ch_mode"`
		ForceDefault  any    `json:"force_default"`
		PassVerified  any    `json:"pass_verified"`
		PassRefused   any    `json:"pass_refused"`
		VerifyRefused any    `json:"verify_refused"`
		Herd          any    `json:"herd"`
	}
	_ = json.Unmarshal([]byte(*payload), &p)
	return payloadMarks{Path: p.OrigPath, Reason: p.ForceReason, Chain: p.ChMode, ByDefault: p.ForceDefault == float64(1),
		PassVerified: p.PassVerified == float64(1), PassRefused: p.PassRefused == float64(1),
		VerifyRefused: p.VerifyRefused == float64(1), Herd: p.Herd == float64(1)}
}

// unruled: the challenge is for everyone whom no rule names -- the site's
// default posture, or the default action of the country tab or the ASN tab.
// With one of those two in force a pass that is not honoured shows in nothing
// but its challenges.
func (m payloadMarks) unruled() bool {
	return m.Reason == "" || m.Reason == "none" || m.ByDefault
}

// visitorSQL is visitorKey in SQL, for a COUNT(DISTINCT ...): the packed
// address, or the first eight bytes (the /64) of an IPv6 one.  A four-byte
// IPv4 address and an eight-byte prefix never compare equal.
const visitorSQL = "CASE WHEN LENGTH(ip_address) = 16 THEN SUBSTR(ip_address, 1, 8) ELSE ip_address END"

// visitorKey is the visitor a packed address counts as: an IPv4 address is
// itself, an IPv6 one its /64.
func visitorKey(ipb []byte) string {
	if len(ipb) == 16 {
		return string(ipb[:8])
	}
	return string(ipb)
}

// visitorName names the visitor visitorKey counts: the address, or the /64.
func visitorName(ipb []byte) string {
	if len(ipb) == 16 {
		if a, ok := netip.AddrFromSlice(ipb); ok {
			return netip.PrefixFrom(a, 64).Masked().String()
		}
	}
	return unpackIP(ipb)
}

// eventTime reads date_created, which arrives as text on SQLite and as a time
// on MariaDB.
func eventTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, true
	case []byte:
		return parseEventTime(string(t))
	case string:
		return parseEventTime(t)
	}
	return time.Time{}, false
}

func parseEventTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
