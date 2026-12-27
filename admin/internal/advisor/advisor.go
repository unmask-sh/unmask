// Package advisor extracts BAN candidates from the recent event window.
//
// Phase 1 of doc (private) DESIGN-ai-advisor.md: a DETERMINISTIC engine — no
// LLM anywhere — that codifies the checks an operator (or their assistant)
// runs by hand over the hunt log: who hammers challenges without ever running
// the JavaScript, who rakes scanner paths, which fingerprint fans out over
// many addresses, and whether the source is a hosting network wearing a
// browser User-Agent.
//
// Everything here is advisory.  The engine proposes; a human applies a ban
// through the ordinary /admin/bans/save path (or dismisses the row).  Nothing
// in this package writes.
package advisor

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Signal is one reason a target became a candidate.  IDs are stable
// machine-readable names (the UI translates them; a future LLM layer and the
// MCP surface can reference them verbatim).
type Signal struct {
	ID     string `json:"id"`
	Detail string `json:"detail"` // English, for the model bundle and the digest
	Weight int    `json:"weight"`
	// A, B, C, S: the detail's parameters, so the page can render it in the
	// operator's language (advisor.sig.<id> in i18n).
	A int    `json:"a,omitempty"`
	B int    `json:"b,omitempty"`
	C int    `json:"c,omitempty"`
	S string `json:"s,omitempty"`
}

// Candidate is one proposed ban target with the evidence that produced it.
type Candidate struct {
	Type         string   `json:"type"`   // "ip" | "ja4"
	Target       string   `json:"target"` // the address or the fingerprint
	Scope        string   `json:"scope"`  // suggested ban scope (ip_only / ja4_only)
	JA4          string   `json:"ja4,omitempty"`
	UA           string   `json:"ua,omitempty"`
	Signals      []Signal `json:"signals"`
	Score        int      `json:"score"`
	Requests     int      `json:"requests"`
	Serves       int      `json:"serves"`                 // challenge pages served
	Refused      int      `json:"refused,omitempty"`      // refusal pages sent: a rule said no, no challenge on them (refusalCond)
	Loads        int      `json:"js_loaded"`              // the challenge JavaScript ran
	PowPassed    int      `json:"pow_passed"`             // proof-of-work solved (multi-step chain)
	CaptchaShown int      `json:"captcha_shown"`          // behavioural CAPTCHA reached
	Passes       int      `json:"passes"`                 // completed: a pass cookie was issued
	PassPow      int      `json:"pass_pow,omitempty"`     // ... by solving the proof-of-work alone (bv_pow_only)
	PassCaptcha  int      `json:"pass_captcha,omitempty"` // ... by the CAPTCHA alone (bv_captcha_only)
	PassBoth     int      `json:"pass_both,omitempty"`    // ... proof-of-work then CAPTCHA (bv_pow_then_captcha)
	// How often each chain was presented -- the load beacon's chmode, the
	// chain the challenge JavaScript ran with.  A pass is a chain completed
	// (PassPow / PassCaptcha / PassBoth); presented minus passed is the
	// chain holding.
	ShownPow     int `json:"shown_pow_only,omitempty"`
	ShownCaptcha int `json:"shown_captcha_only,omitempty"`
	ShownBoth    int `json:"shown_pow_then_captcha,omitempty"`
	// The serves and the refusals by the rule behind them (ReasonCount).
	Reasons []ReasonCount `json:"escalation_reasons,omitempty"`
	// The most frequent user agents (topUAs of them) and how many the
	// client used in all; UA is the most frequent one.
	TopUAs       []UACount `json:"top_user_agents,omitempty"`
	DistinctUAs  int       `json:"distinct_user_agents,omitempty"`
	DistinctJA4s int       `json:"distinct_fingerprints,omitempty"` // addresses: how many TLS stacks answered from it
	// The most requested paths (topPaths of them) with their hits, and how
	// many different ones there were; SamplePaths is their paths alone, for
	// the model.
	Paths         []PathCount `json:"top_paths,omitempty"`
	DistinctPaths int         `json:"distinct_paths,omitempty"`
	ScannerHits   int         `json:"scanner_hits,omitempty"`
	DistinctIPs   int         `json:"distinct_ips,omitempty"`
	FirstSeen     string      `json:"first_seen"` // "2006-01-02 15:04" UTC (trimmed for the model and as the no-JS fallback)
	LastSeen      string      `json:"last_seen"`
	FirstTs       int64       `json:"first_ts,omitempty"` // unix seconds; the page formats them in the operator's tz
	LastTs        int64       `json:"last_ts,omitempty"`
	ASN           uint        `json:"asn,omitempty"`
	ASNOrg        string      `json:"asn_org,omitempty"`
	Country       string      `json:"country,omitempty"`
	RDNS          string      `json:"rdns,omitempty"`
	// Relay: the privacy relay the address belongs to (relay package), by
	// name -- many people leave from it, so it is never a ban candidate.
	Relay       string   `json:"relay,omitempty"`
	SamplePaths []string `json:"sample_paths,omitempty"`
	// Contained: the client never completed a challenge.  The challenge is
	// already doing its job, and a ban adds nothing to it: a banned client's
	// requests reach the daemon and the log all the same.  What deserves
	// attention is the opposite -- an actor that passes.
	Contained bool `json:"contained"`
	Dismissed bool `json:"dismissed,omitempty"` // shown only under the "show dismissed" filter
	// For fingerprint candidates, filled in before the model sees them: the
	// collateral of a ban (see JA4CaughtMany); nil when it was not measured.
	Caught  *Caught `json:"caught,omitempty"`
	Verdict string  `json:"ja4_verdict,omitempty"`
	// Nominated: proposed by the model from the wider pool rather than by a
	// signal (page only; the scheduled pass never asks the model).
	Nominated bool `json:"nominated,omitempty"`
}

// AttentionScore is the score from which a candidate is shown by default and
// sent to the model.  Below it sits one lone signal -- a three-hit scanner
// probe, a thirty-serve hammerer -- real, rarely worth a ban, and hidden
// behind the page's "show all" until its volume or a second signal lifts it;
// and, whatever its signals, a contained client short of the cost floor
// (settleScore).
const AttentionScore = 5

// Volume thresholds for the high_volume signal: from here the traffic itself
// is a cost, whatever the client is.  For a contained client -- one the
// challenge already answers, for the price of a small page per request --
// the signal fires ten times later, at the thousands of requests a window
// where the handling alone is a cost.  Operator's calibration (2026-09-09):
// "0 passes is effectively blocked; short of thousands of requests the load
// is nothing to notice".
const (
	VolumeServes            = 300
	VolumeRequests          = 1000
	ContainedVolumeServes   = VolumeServes * 10
	ContainedVolumeRequests = VolumeRequests * 10
)

// containmentRank answers "does the challenge hold this client" in the three
// steps the page reads: it gets through, it gets through a token few times,
// it never does.
func containmentRank(c Candidate) int {
	switch {
	case !c.ChallengeHolds():
		return 0
	case !c.Contained:
		return 1
	default:
		return 2
	}
}

// SortByAttention orders rows the way the page reads them: passing first,
// then the ones the challenge nearly holds, then the contained -- the
// distinction that decides whether a ban buys protection or merely quiet --
// then the score, then volume.  The page
// applies it again after merging the model's picks in, so a pick sits where
// its score puts it rather than at the end.
func SortByAttention(out []Candidate) {
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := containmentRank(a), containmentRank(b); ra != rb {
			return ra < rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.Serves+a.Requests > b.Serves+b.Requests
	})
}

// candidateFloor is the score from which a shape is listed at all (under
// "show all"): one weighty signal.  A hosting-network address that neither
// hammers nor scans is just a server, not a candidate on its own.
//
// containedCostScore is what a contained client scores once its volume is
// past the cost floor: two signals' worth -- the shape and the volume -- so
// it clears the default view and the default digest floor alike.
const (
	candidateFloor     = 3
	containedCostScore = 6
)

// Attention: shown by default and sent to the model -- scored at or above
// AttentionScore, or nominated by the model itself.
func (c Candidate) Attention() bool {
	return c.Nominated || c.Score >= AttentionScore
}

// Fingerprint names the evidence a review was written for: the score, the
// signals, and the counts.  Plan compares two fingerprints with
// evidenceChanged, which is exact on the score and the signals and
// tolerant on the counts: a live window's counts drift every minute, and
// re-sending a row for that made nearly every "ask again" a full run and a
// consultation took minutes (reported by an operator, 2026-09-14).  The window's
// timestamps are not evidence.
func (c Candidate) Fingerprint() string {
	ids := make([]string, 0, len(c.Signals))
	for _, s := range c.Signals {
		ids = append(ids, s.ID)
	}
	return fmt.Sprintf("%s|%s|s%d|%s|c%d/%d/%d/%d/%d/%d/%d/%d/%d/%d",
		c.Type, c.Target, c.Score, strings.Join(ids, ","),
		c.Requests, c.Serves, c.Loads, c.PowPassed, c.CaptchaShown, c.Passes,
		c.ShownPow, c.ShownCaptcha, c.ShownBoth, c.ScannerHits)
}

// evidenceChanged: whether a row's evidence (cur) has moved from what its
// review was written for (prev) enough to ask again.  The score and the
// signals must match exactly; each count may drift by a quarter -- a step
// re-sends: a count that went from zero (a first pass, a first scanner
// hit), or one that grew or fell by more than 25% and by at least five.
// A fingerprint in an older format is a change (re-sent once).
func evidenceChanged(prev, cur string) bool {
	if prev == cur {
		return false
	}
	pp, cc := strings.Split(prev, "|"), strings.Split(cur, "|")
	if len(pp) != 5 || len(cc) != 5 || pp[0] != cc[0] || pp[1] != cc[1] || pp[2] != cc[2] || pp[3] != cc[3] {
		return true
	}
	if !strings.HasPrefix(pp[4], "c") || !strings.HasPrefix(cc[4], "c") {
		return true
	}
	a, b := strings.Split(pp[4][1:], "/"), strings.Split(cc[4][1:], "/")
	if len(a) != len(b) {
		return true
	}
	for i := range a {
		x, errX := strconv.Atoi(a[i])
		y, errY := strconv.Atoi(b[i])
		if errX != nil || errY != nil || countStepped(x, y) {
			return true
		}
	}
	return false
}

// countStepped: zero to non-zero (or back) is always a step; otherwise a
// change of at least five that is more than a quarter of the smaller value.
func countStepped(x, y int) bool {
	if (x == 0) != (y == 0) {
		return true
	}
	lo, hi := x, y
	if lo > hi {
		lo, hi = hi, lo
	}
	if hi-lo < 5 {
		return false
	}
	return float64(hi) > float64(lo)*1.25
}

// RefusedOnly: every answer this client got here was a refusal page.  A rule
// of the operator's stops it, not the challenge.
func (c Candidate) RefusedOnly() bool {
	return c.Refused > 0 && c.Serves+c.Loads+c.Passes == 0
}

// HeldAtCaptcha: the client got past the proof-of-work (or reached the
// CAPTCHA directly) and never completed it.  Contained, and worth saying so:
// the second gate is what stopped it.
func (c Candidate) HeldAtCaptcha() bool {
	return c.Passes == 0 && (c.PowPassed > 0 || c.CaptchaShown > 0)
}

// The traffic cell reads the challenge by chain -- the unit the operator
// configures -- each as presented → passed · not completed, so every line
// closes (presented = passed + not completed) and the chains' passes add up
// to the row's pass count (operator's design, 2026-09-13: "pow or captcha
// 提示数と通過、不突破を表示", per chain, the two gates of pow_then_captcha
// each).  Presented is the load beacon's chmode: how often the challenge
// JavaScript ran with that chain.  A client that never ran the JavaScript
// is in JSNotRun only.  Every figure is an event count, and every
// difference is floored at zero: on a load-balanced fleet the page and its
// beacons can land on different nodes.

// JSNotRun: challenge pages served whose JavaScript never ran -- a client
// that fetched the page and left (no JS, HEAD, a scraper).  Not one that
// refuses cookies: the page reports itself before it tries one.
// Operator (2026-09-13): "JS は何も実行出来ず去った人が算出出来る".
func (c Candidate) JSNotRun() int { return floor0(c.Serves - c.Loads) }

// PowOnlyHeld: pow_only presented and not completed.
func (c Candidate) PowOnlyHeld() int { return floor0(c.ShownPow - c.PassPow) }

// CaptchaOnlyHeld: captcha_only presented and not completed.
func (c Candidate) CaptchaOnlyHeld() int { return floor0(c.ShownCaptcha - c.PassCaptcha) }

// ChainPowPassed: the pow_then_captcha chain's first gate cleared -- its
// pow_pass events.  PowPassed counts every solve (pow_pass + bv_pow_only)
// and PassPow the pow_only passes, so the difference is the chain's own.
func (c Candidate) ChainPowPassed() int { return floor0(c.PowPassed - c.PassPow) }

// ChainPowHeld: pow_then_captcha presented and stopped at the proof-of-work.
func (c Candidate) ChainPowHeld() int { return floor0(c.ShownBoth - c.ChainPowPassed()) }

// ChainCaptchaHeld: got past the chain's proof-of-work and stopped at its
// CAPTCHA -- each pow_pass shows the CAPTCHA, PassBoth completed it.
func (c Candidate) ChainCaptchaHeld() int { return floor0(c.ChainPowPassed() - c.PassBoth) }

// HasPowOnly / HasCaptchaOnly / HasChain: the chain was presented or
// completed in the window, so its line is on the row.  (Completed without
// a presentation is the load-balanced fleet: another node served the
// page.)
func (c Candidate) HasPowOnly() bool     { return c.ShownPow > 0 || c.PassPow > 0 }
func (c Candidate) HasCaptchaOnly() bool { return c.ShownCaptcha > 0 || c.PassCaptcha > 0 }
func (c Candidate) HasChain() bool {
	return c.ShownBoth > 0 || c.PassBoth > 0 || c.ChainPowPassed() > 0
}

func floor0(n int) int {
	if n > 0 {
		return n
	}
	return 0
}

// volumeIsCost: the traffic itself is worth acting on.  A passing client at
// a few hundred challenges a window; a contained one at ten times that.  What
// a rule refuses is no part of it: a ban would answer it the same way.
func (c Candidate) volumeIsCost() bool {
	serves, requests := VolumeServes, VolumeRequests
	if c.ChallengeHolds() {
		serves, requests = ContainedVolumeServes, ContainedVolumeRequests
	}
	return c.Serves >= serves || c.Requests-c.Refused >= requests
}

// NearPassMax bounds the absolute side of "barely gets through": however
// small the rate, a client that completed the challenge more than this many
// times in the window has a real number of sessions behind it, and the
// challenge is not holding it.
const NearPassMax = 100

// nearlyContained: the challenge is holding this client bar a token number
// of completions -- under one percent of the pages it was served, and no
// more than NearPassMax of them.  Before this the test was Passes == 0, a
// cliff: a fingerprint served thousands of challenges and completing a
// handful of them counted as "getting through", and outranked a herd that
// never completed one at all.  One stray completion -- a real visitor on a shared
// TLS stack, a beacon that landed on another node of the fleet -- should not
// move a row into the group a ban is meant for.  Operator's calibration
// (2026-09-14): "通過率が1%未満かつ100以下の場合はもっとスコア下げた方がいい
// かも 通過0は特に下げる".  Serves of zero (a pass whose challenge was
// recorded on another node) fails the test: an unseen denominator is not
// evidence of containment.
func nearlyContained(passes, serves int) bool {
	return passes > 0 && passes <= NearPassMax && passes*100 < serves
}

// NearlyContained on a row.
func (c Candidate) NearlyContained() bool { return nearlyContained(c.Passes, c.Serves) }

// ChallengeHolds: the challenge answers this client, whether it never
// completed one (Contained) or completed a token few (NearlyContained).
// A ban would buy as little either way, so the score and the ordering treat
// them alike, and only the ordering separates the two (SortByAttention:
// passing, then the token few, then never).
func (c Candidate) ChallengeHolds() bool { return c.Contained || c.NearlyContained() }

// HeldBelowCost: never passed, and short of the volume at which the
// handling alone is a cost.  The challenge already answers such a client;
// the engine lists it at candidateFloor, under every passing row and out of
// the default view (settleScore), and a nomination from the pool may not
// lift it back in (mergeResult, Merge, the advisor page) -- the pool is
// ranked by volume, so a herd that is served the page a thousand times and
// never passes is exactly what stands out there.  Operator's ask
// (2026-09-10): "AI picks keep surfacing zero-pass actors; few passes means
// not important".  requests is without the refused ones, as in volumeIsCost.
func HeldBelowCost(passes, serves, requests int) bool {
	held := passes == 0 || nearlyContained(passes, serves)
	return held && serves < ContainedVolumeServes && requests < ContainedVolumeRequests
}

// HeldBelowCost on a row: the same test on the row's own counts.
func (c Candidate) HeldBelowCost() bool {
	return HeldBelowCost(c.Passes, c.Serves, c.Requests-c.Refused)
}

// settleScore turns the signals into the score.  A passing client scores the
// sum of its evidence.  A contained one -- never passed, the challenge
// already stopping it -- scores what a ban would buy instead: its shape
// signals (hammering, scanner paths, a hosting network) keep it on the list
// and go no further than candidateFloor however many there are, and only
// volume past the cost floor lifts it, to containedCostScore.  So a contained
// row scores 3 or 6 once listed, sorts under every passing row, and stays out
// of the default view, the model's bundle and the digest until it is
// thousands of requests a window.  Operator's ask (2026-09-09): "0 passes is
// effectively blocked -- lower its priority".
func (c *Candidate) settleScore() {
	sum := 0
	for _, s := range c.Signals {
		sum += s.Weight
	}
	switch {
	case !c.ChallengeHolds():
		c.Score = sum
	case c.volumeIsCost():
		c.Score = containedCostScore
	case sum > candidateFloor:
		c.Score = candidateFloor
	default:
		c.Score = sum
	}
}

// Options tunes the extraction.  Zero values resolve to the defaults below —
// deliberately conservative: a candidate list that cries wolf gets ignored,
// and the operator can always widen the window.
type Options struct {
	WindowMinutes int // default 24h
	MinServes     int // default 30: challenge serves before an IP is "hammering"
	MinScanner    int // default 3: distinct-ish scanner-path hits
	MinPasses     int // default 5: passes before a hosting-network client is "getting through"
	HerdMinIPs    int // default 10: distinct IPs behind one JA4
}

// PageRows is how many of the rows worth attention the page lists, one run
// puts to the model, and one digest announces.
const PageRows = 20

// ReadIPs / ReadJA4s: how many addresses and fingerprints the extraction reads
// of those past its thresholds -- the addresses served most often, the
// fingerprints seen on most addresses.
const (
	ReadIPs  = 200
	ReadJA4s = 50
)

func (o Options) resolved() Options {
	if o.WindowMinutes <= 0 {
		o.WindowMinutes = 24 * 60
	}
	if o.MinServes <= 0 {
		o.MinServes = 30
	}
	if o.MinScanner <= 0 {
		o.MinScanner = 3
	}
	if o.MinPasses <= 0 {
		o.MinPasses = 5
	}
	if o.HerdMinIPs <= 0 {
		o.HerdMinIPs = 10
	}
	return o
}

// Phase groups.  A challenge flow runs serve -> load -> (pow_pass ->)
// (captcha ->) bv_*.  Counting every JS-side phase as a "pass" made one visit
// look like three and hid the case that matters: proof-of-work solved, CAPTCHA
// not.  Only a bv_* row means the client got through.
const (
	// loadPhaseList: the challenge JavaScript ran at all.
	loadPhaseList = "('load')"
	// powPhaseList: the proof-of-work solved.  pow_pass is the intermediate
	// step of a multi-step chain; in a proof-of-work-only chain the solve IS
	// the pass (bv_pow_only), and counts here too -- or a client that clears
	// pow_only five times would read as "PoW 0".
	powPhaseList = "('pow_pass','bv_pow_only')"
	// captchaPhaseList: the behavioural CAPTCHA was shown.
	captchaPhaseList = "('captcha')"
	// cookiePhaseList: the challenge completed and a pass cookie issued -- the
	// only phases that mean the client got through.
	cookiePhaseList = "('bv_pow_only','bv_captcha_only','bv_pow_then_captcha')"
)

// scannerLikes match request paths inside payload_json.  LIKE over the JSON
// text is deliberate: it is portable across sqlite/mariadb and a false
// positive merely surfaces a row for a human to glance at.
var scannerLikes = []string{
	"%.env%", "%wp-config%", "%wp-login%", "%xmlrpc.php%", "%.git/%",
	"%.aws/%", "%cgi-bin%", "%/etc/passwd%", "%phpmyadmin%", "%.php.save%",
	"%/actuator%", "%/.ssh/%",
}

// Exclusions carries the targets the engine must never propose: already
// banned, operator-dismissed, or infrastructure the install itself trusts.
type Exclusions struct {
	BannedIPs    map[string]bool
	BannedNets   []netip.Prefix // the bans on a prefix: a ban on an IPv6 client is on its /64
	BannedJA4s   map[string]bool
	DismissedIP  map[string]bool
	DismissedJA4 map[string]bool
	// Exempt reports whether the install lets the address through unjudged: a
	// bypass range, the operator's own monitoring.  A ban would hold for it
	// all the same (nginx reads the bans first).
	Exempt func(ip string) bool
}

// SkipsIP reports whether the address must not be proposed.
func (e Exclusions) SkipsIP(ip string) bool {
	return e.IPBanned(ip) || e.DismissedIP[ip] || (e.Exempt != nil && e.Exempt(ip))
}

// IPBanned reports whether a ban names the address or a prefix that holds it.
func (e Exclusions) IPBanned(ip string) bool {
	if e.BannedIPs[ip] {
		return true
	}
	if len(e.BannedNets) == 0 {
		return false
	}
	a, err := netip.ParseAddr(ip)
	return err == nil && slices.ContainsFunc(e.BannedNets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// refusalCond matches the serve row of a refusal page (payload deny:1): a ban,
// a country, a rate limit or another rule set to deny.  There is no challenge
// on that page, no JavaScript to run and nothing to pass, so thirty of them are
// not thirty challenges whose JavaScript never ran.  LIKE on the JSON text as
// for the scanner paths: events.Insert writes it with json.Marshal, which puts
// no space there and escapes a quote inside a value, so no address or name a
// client sends can match.
const (
	refusalCond = `COALESCE(payload_json, '') LIKE '%"deny":1%'`
	servesSum   = "SUM(CASE WHEN phase='serve' AND NOT (" + refusalCond + ") THEN 1 ELSE 0 END)"
	refusedSum  = "SUM(CASE WHEN phase='serve' AND " + refusalCond + " THEN 1 ELSE 0 END)"
)

// requestPhases is a stopped request's own row: the challenge served to it, or
// the 403 a page's own part got.  What the advisor calls requested (the paths,
// the probes among them) is read on both; what it calls served, on the serves.
const requestPhases = "('serve','part_refused')"

// scannerCond matches a stopped request for a scanner-signature path.
// Only the request's own row: the requested path rides along on the JS-side
// phases too (load, bv_*), which double-counted one probe, and the LIKE chain
// is the expensive part of the pass -- on those rows it runs over a third of
// the window instead of all of it.
func scannerCond() string {
	parts := make([]string, len(scannerLikes))
	for i, l := range scannerLikes {
		parts[i] = "payload_json LIKE '" + l + "'"
	}
	return "(phase IN " + requestPhases + " AND (" + strings.Join(parts, " OR ") + "))"
}

// Candidates runs the extraction: every candidate of the window, each with the
// paths, the reasons and the user agents its row lists.  full says that the
// extraction read as many addresses or fingerprints as it does (ReadIPs,
// ReadJA4s), so the window may hold more.  gip may be nil (origin columns stay
// empty).
func Candidates(ctx context.Context, conn *db.DB, gip *ipgeo.Reader, excl Exclusions, opt Options) (cands []Candidate, full bool, err error) {
	opt = opt.resolved()
	cands, full, err = extract(ctx, conn, gip, excl, opt)
	if err != nil {
		return nil, false, err
	}
	if err := FillPaths(ctx, conn, cands, opt); err != nil {
		// The paths are garnish; the candidates stand without them.
		log.Printf("advisor: paths: %v", err)
		return cands, full, nil
	}
	if err := FillFacets(ctx, conn, cands, opt); err != nil {
		// The reasons line and the user agents too: say so in the log, the
		// row stands without them.
		log.Printf("advisor: row facets: %v", err)
	}
	return cands, full, nil
}

// Top keeps n of the candidates, in the order they are in: those worth
// attention first, then as many of the others as still fit.  The order alone
// does not do for a cut: whatever gets through comes ahead of whatever is
// held, so on a site whose editors log in (a few requests for wp-login.php,
// score 3) such rows took every place, and a client held at a flood's volume
// (score 6) was not in the list at all.
func Top(cands []Candidate, n int) []Candidate {
	if len(cands) <= n {
		return cands
	}
	worth := 0
	for _, c := range cands {
		if c.Attention() {
			worth++
		}
	}
	worth = min(worth, n)
	others := n - worth
	out := make([]Candidate, 0, n)
	for _, c := range cands {
		left := &others
		if c.Attention() {
			left = &worth
		}
		if *left > 0 {
			*left--
			out = append(out, c)
		}
	}
	return out
}

// extract is the extraction itself: every candidate of the window, in the
// page's order, without what only a listed row needs; full as in Candidates.
func extract(ctx context.Context, conn *db.DB, gip *ipgeo.Reader, excl Exclusions, opt Options) (out []Candidate, full bool, err error) {
	// The two passes read the same window independently; run them side by
	// side (SQLite in WAL mode serves concurrent readers) so the page waits
	// for the slower one, not the sum.
	var ipCands, ja4Cands []Candidate
	var ipFull, ja4Full bool
	var ipErr, ja4Err error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ipCands, ipFull, ipErr = ipCandidates(ctx, conn, gip, excl, opt)
	}()
	go func() {
		defer wg.Done()
		ja4Cands, ja4Full, ja4Err = ja4Candidates(ctx, conn, excl, opt)
	}()
	wg.Wait()
	if ipErr != nil {
		return nil, false, fmt.Errorf("ip pass: %w", ipErr)
	}
	if ja4Err != nil {
		return nil, false, fmt.Errorf("ja4 pass: %w", ja4Err)
	}
	out = append(ipCands, ja4Cands...)
	SortByAttention(out)
	return out, ipFull || ja4Full, nil
}

func ipCandidates(ctx context.Context, conn *db.DB, gip *ipgeo.Reader, excl Exclusions, opt Options) (out []Candidate, full bool, err error) {
	// ja4 / user_agent / payload_json are nullable (a forward-auth check row
	// has no user agent, an old row no payload); MAX over an all-NULL group is NULL
	// and Scan into a string rejects it -- seen live on 2026-09-04.  COALESCE
	// keeps the scan simple and is portable across both drivers.
	// HAVING repeats the aggregate expressions instead of the aliases: sqlite
	// accepts aliases there, MariaDB in some modes does not.
	q := `SELECT ip_address,
	        COUNT(*) AS total,
	        ` + servesSum + ` AS serves,
	        ` + refusedSum + ` AS refused,
	        SUM(CASE WHEN phase IN ` + loadPhaseList + ` THEN 1 ELSE 0 END) AS loads,
	        SUM(CASE WHEN phase IN ` + powPhaseList + ` THEN 1 ELSE 0 END) AS pow_passed,
	        SUM(CASE WHEN phase IN ` + captchaPhaseList + ` THEN 1 ELSE 0 END) AS captcha_shown,
	        SUM(CASE WHEN phase IN ` + cookiePhaseList + ` THEN 1 ELSE 0 END) AS passes,
	        SUM(CASE WHEN phase='bv_pow_only' THEN 1 ELSE 0 END) AS pass_pow,
	        SUM(CASE WHEN phase='bv_captcha_only' THEN 1 ELSE 0 END) AS pass_captcha,
	        SUM(CASE WHEN phase='bv_pow_then_captcha' THEN 1 ELSE 0 END) AS pass_both,
	        ` + poolChainShownSums(conn) + `
	        SUM(CASE WHEN ` + scannerCond() + ` THEN 1 ELSE 0 END) AS scanner_hits,
	        COUNT(DISTINCT NULLIF(user_agent, '')), COUNT(DISTINCT NULLIF(ja4, '')),
	        MIN(date_created), MAX(date_created),
	        COALESCE(MAX(ja4), ''), COALESCE(MAX(user_agent), '')
	      FROM unmask_event` + conn.EventDateIndexHint("w") + `
	      WHERE date_created > ` + conn.NowMinusMinutes(opt.WindowMinutes) + `
	      GROUP BY ip_address
	      HAVING ` + servesSum + ` >= ?
	          OR SUM(CASE WHEN ` + scannerCond() + ` THEN 1 ELSE 0 END) >= ?
	          OR SUM(CASE WHEN phase IN ` + cookiePhaseList + ` THEN 1 ELSE 0 END) >= ?
	      ORDER BY serves DESC
	      LIMIT ?`
	rows, err := conn.QueryContext(ctx, q, opt.MinServes, opt.MinScanner, opt.MinPasses, ReadIPs)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	read := 0
	for rows.Next() {
		read++
		var c Candidate
		var ipBytes []byte
		var first, last, ja4, ua string
		if err := rows.Scan(&ipBytes, &c.Requests, &c.Serves, &c.Refused, &c.Loads, &c.PowPassed, &c.CaptchaShown, &c.Passes, &c.PassPow, &c.PassCaptcha, &c.PassBoth,
			&c.ShownPow, &c.ShownCaptcha, &c.ShownBoth, &c.ScannerHits, &c.DistinctUAs, &c.DistinctJA4s, &first, &last, &ja4, &ua); err != nil {
			return nil, false, err
		}
		ip := unpackIP(ipBytes)
		if skipIP(ip, excl) {
			continue
		}
		c.Type, c.Target, c.Scope = "ip", ip, "ip_only"
		c.JA4, c.UA = ja4, ua
		c.FirstSeen, c.FirstTs = dbTime(first)
		c.LastSeen, c.LastTs = dbTime(last)
		c.Contained = c.Passes == 0
		if gip != nil {
			info := gip.LookupInfo(ip)
			if info.Relay != "" {
				// A relay's address (iCloud Private Relay and the like) is
				// shared by many people: banning it bans them, whatever the
				// traffic looks like.  Not a candidate, as a private address
				// is not.
				continue
			}
			c.ASN, c.ASNOrg, c.Country = info.ASN, info.ASNOrg, info.Country
		}
		c.addressSignals(opt)
		c.settleScore()
		if c.Score >= candidateFloor {
			out = append(out, c)
		}
	}
	return out, read == ReadIPs, rows.Err()
}

// addressSignals appends the engine's signals for an address to what the row
// carries.  The same rules score an engine candidate and a model nomination
// (buildPick), so a pick's score means what a candidate's does.
func (c *Candidate) addressSignals(opt Options) {
	if c.Serves >= opt.MinServes && c.Loads+c.PowPassed+c.CaptchaShown+c.Passes == 0 {
		c.Signals = append(c.Signals, Signal{
			ID: "challenge_hammering", Weight: 3, A: c.Serves,
			Detail: fmt.Sprintf("%d challenges served, JS never executed", c.Serves),
		})
	}
	// Got past the proof-of-work (or straight to the CAPTCHA) and never
	// completed it: automation good enough for the first gate, stopped at
	// the second.  Informational (weight 1) -- the defence is working, and
	// the row says so.
	if c.HeldAtCaptcha() {
		c.Signals = append(c.Signals, Signal{
			ID: "captcha_held", Weight: 1, A: c.PowPassed, B: c.CaptchaShown,
			Detail: fmt.Sprintf("solved the proof-of-work %d times and reached the CAPTCHA %d times, never completed it", c.PowPassed, c.CaptchaShown),
		})
	}
	if c.ScannerHits >= opt.MinScanner {
		c.Signals = append(c.Signals, Signal{
			ID: "scanner_paths", Weight: 3, A: c.ScannerHits,
			Detail: fmt.Sprintf("%d requests for scanner-signature paths", c.ScannerHits),
		})
	}
	// Volume: what separates the hammerer worth a ban from the one that
	// is merely there.  A few dozen serves are not worth the operator's
	// click; a few hundred are load on their own -- a few thousand, for
	// a client the challenge already contains (volumeIsCost).
	if c.volumeIsCost() {
		c.Signals = append(c.Signals, Signal{
			ID: "high_volume", Weight: 2, A: c.Requests, B: c.Serves,
			Detail: fmt.Sprintf("%d requests, %d challenges served -- the volume itself is a cost", c.Requests, c.Serves),
		})
	}
	if hp := hostingMatch(c.ASN, c.ASNOrg); hp != "" {
		w := 1
		detail := "address in a hosting network (" + hp + ")"
		id := "hosting_network"
		if strings.HasPrefix(c.UA, "Mozilla/") {
			w = 2
			detail += " wearing a browser User-Agent"
			id = "hosting_network_browser"
		}
		c.Signals = append(c.Signals, Signal{ID: id, Weight: w, S: hp, Detail: detail})
		// The shape that gets THROUGH: a server farm running a real
		// browser engine completes the challenge like a person would.
		// This is the one signal about an actor the challenge is not
		// stopping, so it outweighs every "contained" signal.
		if c.Passes >= opt.MinPasses && strings.HasPrefix(c.UA, "Mozilla/") {
			if c.SharedEgress() {
				// The passes are people behind a proxy, not a farm: say so,
				// and weigh it as the other "the defence is fine" signals are.
				c.Signals = append(c.Signals, Signal{
					ID: "shared_egress", Weight: 1, A: c.DistinctUAs, B: c.DistinctJA4s, S: hp,
					Detail: fmt.Sprintf("%d user agents and %d fingerprints answered from this address in a hosting network (%s): a proxy with several clients behind it", c.DistinctUAs, c.DistinctJA4s, hp),
				})
			} else {
				c.Signals = append(c.Signals, Signal{
					ID: "passing_hosting", Weight: 4, A: c.Passes, S: hp,
					Detail: fmt.Sprintf("%d challenges passed from a hosting network (%s) with a browser User-Agent", c.Passes, hp),
				})
			}
		}
	}
}

// fingerprintSignals appends the engine's signals for a fingerprint: the
// herd (one fingerprint across many addresses that essentially never
// passes) and the volume.  Same rules for a candidate and a nomination.
func (c *Candidate) fingerprintSignals(opt Options) {
	if c.DistinctIPs >= opt.HerdMinIPs && c.Serves >= opt.MinServes && c.Passes*20 <= c.Serves {
		c.Signals = append(c.Signals, Signal{
			ID: "ja4_herd", Weight: 3, A: c.DistinctIPs, B: c.Serves, C: c.Passes,
			Detail: fmt.Sprintf("one fingerprint across %d addresses, %d serves, %d passes", c.DistinctIPs, c.Serves, c.Passes),
		})
	}
	if c.volumeIsCost() {
		c.Signals = append(c.Signals, Signal{
			ID: "high_volume", Weight: 2, A: c.Requests, B: c.Serves,
			Detail: fmt.Sprintf("%d requests, %d challenges served -- the volume itself is a cost", c.Requests, c.Serves),
		})
	}
}

func ja4Candidates(ctx context.Context, conn *db.DB, excl Exclusions, opt Options) (out []Candidate, full bool, err error) {
	// The stages and the pass kinds too (poolStageSums / poolPassKindSums):
	// a fingerprint row read "JS 0 · PoW 0 · CAPTCHA 0" under a real pass
	// count until 2026-09-13, because only the address query carried them.
	q := `SELECT ja4,
	        COUNT(DISTINCT ip_address) AS ips,
	        COUNT(*) AS total,
	        ` + servesSum + ` AS serves,
	        ` + refusedSum + ` AS refused,
	        ` + poolStageSums + `
	        ` + poolPassKindSums + `
	        ` + poolChainShownSums(conn) + `
	        COALESCE(MAX(CASE WHEN phase = 'serve' THEN ja4_verdict END), ''),
	        MIN(date_created), MAX(date_created), COALESCE(MAX(user_agent), '')
	      FROM unmask_event` + conn.EventDateIndexHint("w") + `
	      WHERE date_created > ` + conn.NowMinusMinutes(opt.WindowMinutes) + `
	        AND ja4 <> ''
	      GROUP BY ja4
	      HAVING COUNT(DISTINCT ip_address) >= ?
	      ORDER BY ips DESC
	      LIMIT ?`
	rows, err := conn.QueryContext(ctx, q, opt.HerdMinIPs, ReadJA4s)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	read := 0
	for rows.Next() {
		read++
		var c Candidate
		var ja4, first, last, ua string
		// The verdict comes from this pass rather than a separate read of the
		// week: a fingerprint's verdict is a function of the fingerprint, so
		// every serve of one carries the same value (checked against a live
		// database: no fingerprint held a second verdict over a whole
		// window), and MAX over the group is that value rather than an
		// approximation of it.
		if err := rows.Scan(&ja4, &c.DistinctIPs, &c.Requests, &c.Serves, &c.Refused, &c.Loads, &c.PowPassed, &c.CaptchaShown, &c.Passes,
			&c.PassPow, &c.PassCaptcha, &c.PassBoth, &c.ShownPow, &c.ShownCaptcha, &c.ShownBoth, &c.Verdict, &first, &last, &ua); err != nil {
			return nil, false, err
		}
		if excl.BannedJA4s[ja4] || excl.DismissedJA4[ja4] {
			continue
		}
		// Fingerprints are SHARED by every client on the same TLS stack: a
		// popular browser JA4 fans out over thousands of addresses and passes
		// constantly.  Only a herd that essentially never passes is a
		// candidate — and even then the suggested action goes through a human
		// (the noalpn/SWG false positive taught that a strange fingerprint
		// plus a browser UA can be a corporate proxy full of real people).
		if c.Passes*20 > c.Serves || c.Serves < opt.MinServes {
			continue
		}
		c.Type, c.Target, c.Scope = "ja4", ja4, "ja4_only"
		c.UA = ua
		c.FirstSeen, c.FirstTs = dbTime(first)
		c.LastSeen, c.LastTs = dbTime(last)
		c.Contained = c.Passes == 0
		c.fingerprintSignals(opt)
		c.settleScore()
		out = append(out, c)
	}
	return out, read == ReadJA4s, rows.Err()
}

func skipIP(ip string, excl Exclusions) bool {
	if excl.SkipsIP(ip) {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return true
	}
	return parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast()
}

// sharedEgressUAs / sharedEgressJA4s: what several different clients behind
// one address look like.  A company gateway or a VPN exit answers with the
// browsers of the people behind it -- a spread of user agents AND a spread of
// TLS stacks.  One of each is one client, however many requests it makes.
const (
	sharedEgressUAs  = 3
	sharedEgressJA4s = 2
)

// SharedEgress: the address reads as a proxy with several clients behind it
// rather than one.  Operator's question (2026-09-15): a cloud address can be a
// company's security gateway or a VPN exit carrying real people, so passing
// from one is not automation by itself.  Volume does not tell the two apart --
// a crawler on a cloud instance can be quieter than a gateway serving a floor
// of employees -- but the number of clients behind the address does.  Both
// counts matter: a crawler that rotates user agents shows a spread of them
// over a single TLS stack, which is not this shape.
func (c Candidate) SharedEgress() bool {
	return c.Type == "ip" && c.DistinctUAs >= sharedEgressUAs && c.DistinctJA4s >= sharedEgressJA4s
}

// hostingMatch returns the catalog label when the network belongs to a known
// hosting / cloud provider (the only axis that held against the
// CAPTCHA-solving JS crawlers).
func hostingMatch(asn uint, asnOrg string) string {
	if hp := settings.HostingProviderOf(asn, asnOrg); hp != nil {
		return hp.Label
	}
	return ""
}

// unpackIP renders the packed binary ip_address column (4 or 16 bytes) the
// way the events package does.
func unpackIP(b []byte) string {
	ip := net.IP(b)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if len(b) == 16 {
		return ip.To16().String()
	}
	return ""
}

// dbTime turns a date_created value as the driver hands it back (SQLite text
// with or without fractional seconds, MariaDB DATETIME as text) into the
// trimmed "2006-01-02 15:04" UTC string the page falls back to and the unix
// seconds the page formats in the operator's timezone.  Unparseable input is
// passed through with ts 0 (the page then shows the raw value).
func dbTime(raw string) (string, int64) {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02T15:04:05.999999999Z07:00",
		"2006-01-02T15:04:05Z07:00", "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05Z07:00",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			t = t.UTC()
			return t.Format("2006-01-02 15:04"), t.Unix()
		}
	}
	return raw, 0
}
