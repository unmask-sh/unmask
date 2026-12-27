package advisor

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
)

// ReasonCount: the pages a client was answered with, by the rule behind
// them -- payload_json.force_reason on the serve event (header / stale / asn /
// geo / rate_limit / honeypot / banned / protected / ja4_bot /
// community_bans; a *_deny value is a refusal, not a challenge, and
// rate_limit and banned are either, by their setting).  Reason ""
// is the ordinary path: no rule, the default challenge -- the site's, or that
// of the country or the ASN tab for whoever no rule names.  The traffic cell
// splits what it was served and refused by it (operator, 2026-09-13:
// "昇格理由とその数も").
type ReasonCount struct {
	Reason string `json:"reason"`
	Serves int    `json:"serves"`
}

// None: the ordinary path, no rule.
func (r ReasonCount) None() bool { return r.Reason == "" }

// On the wire the ordinary path is "none", the word the serve event uses,
// so the model (and anyone reading a stored review) is not left to guess
// what an empty reason means.  In memory it stays "" (None).
func (r ReasonCount) MarshalJSON() ([]byte, error) {
	reason := r.Reason
	if reason == "" {
		reason = "none"
	}
	return json.Marshal(struct {
		Reason string `json:"reason"`
		Serves int    `json:"serves"`
	}{reason, r.Serves})
}

func (r *ReasonCount) UnmarshalJSON(b []byte) error {
	var raw struct {
		Reason string `json:"reason"`
		Serves int    `json:"serves"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if raw.Reason == "none" {
		raw.Reason = ""
	}
	r.Reason, r.Serves = raw.Reason, raw.Serves
	return nil
}

// GateStats: one gate of a chain as the model reads it -- how often it was
// presented, completed and not completed.  Every difference is done here
// so the model reads results, not arithmetic.
type GateStats struct {
	Shown        int `json:"shown"`
	Passed       int `json:"passed"`
	NotCompleted int `json:"not_completed"`
}

// TwoGateStats: pow_then_captcha, its two gates in order.
type TwoGateStats struct {
	Shown               int `json:"shown"`
	PowPassed           int `json:"pow_passed"`
	PowNotCompleted     int `json:"pow_not_completed"`
	CaptchaPassed       int `json:"captcha_passed"`
	CaptchaNotCompleted int `json:"captcha_not_completed"`
}

// ChainStats: the challenge by chain, only the chains that were presented
// or completed -- what the traffic cell shows, for the model.
type ChainStats struct {
	PowOnly        *GateStats    `json:"pow_only,omitempty"`
	CaptchaOnly    *GateStats    `json:"captcha_only,omitempty"`
	PowThenCaptcha *TwoGateStats `json:"pow_then_captcha,omitempty"`
}

// chainStats folds the raw counts into ChainStats; nil when no chain was
// presented or completed.
func chainStats(shownPow, shownCaptcha, shownBoth, powPassed, passPow, passCaptcha, passBoth int) *ChainStats {
	var cs ChainStats
	if shownPow > 0 || passPow > 0 {
		cs.PowOnly = &GateStats{Shown: shownPow, Passed: passPow, NotCompleted: floor0(shownPow - passPow)}
	}
	if shownCaptcha > 0 || passCaptcha > 0 {
		cs.CaptchaOnly = &GateStats{Shown: shownCaptcha, Passed: passCaptcha, NotCompleted: floor0(shownCaptcha - passCaptcha)}
	}
	chainPow := floor0(powPassed - passPow)
	if shownBoth > 0 || passBoth > 0 || chainPow > 0 {
		cs.PowThenCaptcha = &TwoGateStats{Shown: shownBoth, PowPassed: chainPow, PowNotCompleted: floor0(shownBoth - chainPow),
			CaptchaPassed: passBoth, CaptchaNotCompleted: floor0(chainPow - passBoth)}
	}
	if cs.PowOnly == nil && cs.CaptchaOnly == nil && cs.PowThenCaptcha == nil {
		return nil
	}
	return &cs
}

// Chains: the candidate's challenge by chain (ChainStats).
func (c Candidate) Chains() *ChainStats {
	return chainStats(c.ShownPow, c.ShownCaptcha, c.ShownBoth, c.PowPassed, c.PassPow, c.PassCaptcha, c.PassBoth)
}

// sortReasons: the rules by serves, the ordinary path last.
func sortReasons(rs []ReasonCount) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.None() != b.None() {
			return !a.None()
		}
		if a.Serves != b.Serves {
			return a.Serves > b.Serves
		}
		return a.Reason < b.Reason
	})
}

// MoreUAs: the user agents the row does not list (DistinctUAs beyond the
// ones shown).
func (c Candidate) MoreUAs() int { return floor0(c.DistinctUAs - len(c.TopUAs)) }

// Escalated: a rule served at least one of this client's challenges, so
// the row carries the reasons line.  A client on the ordinary path alone
// has no line: nothing escalated it.
func (c Candidate) Escalated() bool {
	for _, r := range c.Reasons {
		if !r.None() {
			return true
		}
	}
	return false
}

// UACount: one user agent a client used and how many of its requests
// carried it.  The row lists the most frequent ones (topUAs) and says how
// many more there were: one address rotating user agents, or a
// fingerprint herd's spread of browsers, is a shape one arbitrary user
// agent hid (operator, 2026-09-13: "UA 一個だけしか表示されてないけど
// TOP5 を出すとかの方がいいかも").
type UACount struct {
	UA       string `json:"ua"`
	Requests int    `json:"requests"`
}

// topUAs: how many user agents a row lists.
const topUAs = 5

// facets: what one grouped pass over a key's events yields -- the serves by
// escalation reason, the requests by user agent.
type facets struct {
	Reasons     []ReasonCount
	TopUAs      []UACount
	DistinctUAs int
}

// keyFacets reads the events of the given keys -- packed addresses for
// ip_address, fingerprints for ja4 -- grouped by user agent and, on the
// serve rows, by force_reason, in one query per key column; the JSON path
// is read on the serve rows only.  "none", a missing reason and one that is a
// tab's default action (force_default) are the ordinary path (""); a missing
// user agent is not a user agent.
//
// A key's user agents are never all held: a client that sends a different
// one on every request has as many as it made requests, and the page that
// held them all to sort and cut could run the daemon out of memory.  The
// rows of one user agent come together (ORDER BY), so its count is summed
// over the reasons as they pass and offered once to a topN.  The user agent
// is grouped and ordered as bytes, the way SQLite and Go compare it; MariaDB's
// default collation would fold case and let one agent's rows come apart.
func keyFacets(ctx context.Context, conn *db.DB, col string, keys []any, windowMinutes int) (map[string]facets, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	ph := strings.TrimRight(strings.Repeat("?,", len(keys)), ",")
	reason := "CASE WHEN phase='serve' THEN CASE WHEN COALESCE(" + conn.JSONExtract("payload_json", "$.force_default") + ", 0) = 1 THEN '' ELSE COALESCE(" +
		conn.JSONExtract("payload_json", "$.force_reason") + ", '') END ELSE '-' END"
	q := `SELECT ` + col + `, ` + asBytes(conn, "COALESCE(user_agent, '')") + `, ` + reason + `, COUNT(*) FROM unmask_event` + keyIndexHint(conn, col) + `
	      WHERE date_created > ` + conn.NowMinusMinutes(windowMinutes) + `
	        AND ` + col + ` IN (` + ph + `)
	      GROUP BY 1, 2, 3
	      ORDER BY 1, 2`
	rows, err := conn.QueryContext(ctx, q, keys...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reasons := map[string]map[string]int{}
	uas := map[string]*topN[UACount]{}
	// The user agent whose rows are passing, and its count so far.
	var curKey, curUA string
	curN := 0
	offer := func() {
		if curUA == "" || curN == 0 {
			return
		}
		t := uas[curKey]
		if t == nil {
			t = newTopN(topUAs, uaBefore)
			uas[curKey] = t
		}
		t.offer(UACount{UA: curUA, Requests: curN})
	}
	for rows.Next() {
		var key []byte
		var ua, r string
		var n int
		if err := rows.Scan(&key, &ua, &r, &n); err != nil {
			return nil, err
		}
		k := string(key)
		if col == "ip_address" {
			k = unpackIP(key)
		}
		if r != "-" { // a serve row
			if r == "none" {
				r = ""
			}
			if reasons[k] == nil {
				reasons[k] = map[string]int{}
			}
			reasons[k][r] += n
		}
		if k != curKey || ua != curUA {
			offer()
			curKey, curUA, curN = k, ua, 0
		}
		curN += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	offer()
	out := map[string]facets{}
	for k, rs := range reasons {
		f := out[k]
		for r, n := range rs {
			f.Reasons = append(f.Reasons, ReasonCount{Reason: r, Serves: n})
		}
		sortReasons(f.Reasons)
		out[k] = f
	}
	for k, t := range uas {
		f := out[k]
		f.TopUAs, f.DistinctUAs = t.result(), t.offered
		out[k] = f
	}
	return out, nil
}

// uaBefore: the more frequent user agent first, then by name.
func uaBefore(a, b UACount) bool {
	if a.Requests != b.Requests {
		return a.Requests > b.Requests
	}
	return a.UA < b.UA
}

// asBytes is expr compared as bytes: MariaDB's default collation folds case
// (and accents), SQLite's already compares bytes.
func asBytes(conn *db.DB, expr string) string {
	if conn.Driver == db.DriverMariaDB {
		return "CAST(" + expr + " AS BINARY)"
	}
	return expr
}

// topN keeps the n items of a stream that rank first (before), in order,
// and counts every item offered -- what a row shows of a key's user agents
// or paths, without holding the rest.
type topN[T any] struct {
	n       int
	before  func(a, b T) bool
	items   []T
	offered int
}

func newTopN[T any](n int, before func(a, b T) bool) *topN[T] {
	return &topN[T]{n: n, before: before, items: make([]T, 0, n)}
}

// offer counts v and keeps it when it ranks among the first n so far.
func (t *topN[T]) offer(v T) {
	t.offered++
	i := len(t.items)
	for i > 0 && t.before(v, t.items[i-1]) {
		i--
	}
	if i >= t.n {
		return
	}
	if len(t.items) < t.n {
		var zero T
		t.items = append(t.items, zero)
	}
	copy(t.items[i+1:], t.items[i:len(t.items)-1])
	t.items[i] = v
}

// result is the items kept, in rank order, with no spare capacity behind
// them.
func (t *topN[T]) result() []T { return slices.Clip(t.items) }

// keyIndexHint: the address index for an address IN list (a few seeks), the
// date index for fingerprints (no index of their own).
func keyIndexHint(conn *db.DB, col string) string {
	if col == "ip_address" {
		return conn.EventIPIndexHint()
	}
	return conn.EventDateIndexHint("w")
}

// PathCount: one path a client requested, how many times, and where -- the
// site, scheme and port the module recorded with it, so the row can
// offer the full address (Open / Copy) the way the hunt log does.
// Operator (2026-09-13): "パスもヒット数があるといいかも".
type PathCount struct {
	Path   string `json:"path"`
	Hits   int    `json:"hits"`
	Site   string `json:"site,omitempty"`
	Scheme string `json:"scheme,omitempty"`
	Port   int    `json:"port,omitempty"`
}

// topPaths: how many paths a row lists.
const topPaths = 3

// MorePaths: the paths the row does not list.
func (c Candidate) MorePaths() int { return floor0(c.DistinctPaths - len(c.Paths)) }

type pathFacet struct {
	Top      []PathCount
	Distinct int
}

// keyPaths tallies the stopped requests of the given keys (requestPhases) by
// the path asked for (the module's orig_path; path is the older / test shape),
// keeping each key's most requested topPaths with the origin of the
// latest-sorting row and how many different paths there were.  Each row is
// one path of one key, offered to the key's topN as it passes: a client that
// asks for a new URL on every request has as many paths as requests, and none
// but the first few are held.
func keyPaths(ctx context.Context, conn *db.DB, col string, keys []any, windowMinutes int) (map[string]pathFacet, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	ph := strings.TrimRight(strings.Repeat("?,", len(keys)), ",")
	path := "COALESCE(NULLIF(" + conn.JSONExtract("payload_json", "$.orig_path") + ", ''), " + conn.JSONExtract("payload_json", "$.path") + ", '')"
	q := `SELECT ` + col + `, ` + path + `, COUNT(*), MAX(COALESCE(site, '')), MAX(COALESCE(scheme, '')), MAX(COALESCE(port, 0))
	      FROM unmask_event` + keyIndexHint(conn, col) + `
	      WHERE date_created > ` + conn.NowMinusMinutes(windowMinutes) + `
	        AND phase IN ` + requestPhases + ` AND ` + col + ` IN (` + ph + `)
	      GROUP BY 1, 2`
	rows, err := conn.QueryContext(ctx, q, keys...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tops := map[string]*topN[PathCount]{}
	for rows.Next() {
		var key []byte
		var p PathCount
		if err := rows.Scan(&key, &p.Path, &p.Hits, &p.Site, &p.Scheme, &p.Port); err != nil {
			return nil, err
		}
		if p.Path == "" {
			continue
		}
		k := string(key)
		if col == "ip_address" {
			k = unpackIP(key)
		}
		t := tops[k]
		if t == nil {
			t = newTopN(topPaths, pathBefore)
			tops[k] = t
		}
		t.offer(p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]pathFacet{}
	for k, t := range tops {
		out[k] = pathFacet{Top: t.result(), Distinct: t.offered}
	}
	return out, nil
}

// pathBefore: the more requested path first, then by path.
func pathBefore(a, b PathCount) bool {
	if a.Hits != b.Hits {
		return a.Hits > b.Hits
	}
	return a.Path < b.Path
}

// FillPaths puts the most requested paths on the candidates that have none
// -- the reviewer's "what were they after".  Per key: an address through
// its index, a fingerprint through the date index.  One shared sample of
// the newest 400 events over every candidate at once went to the busiest
// few and left the other rows empty, and fingerprint rows and the model's
// picks were never read at all (operator, 2026-09-13: "要求パス例が空欄の
// ものが多いのはなぜ？").  The engine calls it on its candidates, the page
// on the picks it appends.
func FillPaths(ctx context.Context, conn *db.DB, cands []Candidate, opt Options) error {
	opt = opt.resolved()
	var ips, ja4s []string
	for _, c := range cands {
		if len(c.Paths) > 0 {
			continue
		}
		switch c.Type {
		case "ip":
			ips = append(ips, c.Target)
		case "ja4":
			ja4s = append(ja4s, c.Target)
		}
	}
	byIP, err := keyPaths(ctx, conn, "ip_address", packedIPs(ips), opt.WindowMinutes)
	if err != nil {
		return err
	}
	byJA4, err := keyPaths(ctx, conn, "ja4", ja4Keys(ja4s), opt.WindowMinutes)
	if err != nil {
		return err
	}
	for i := range cands {
		c := &cands[i]
		if len(c.Paths) > 0 {
			continue
		}
		var f pathFacet
		switch c.Type {
		case "ip":
			f = byIP[c.Target]
		case "ja4":
			f = byJA4[c.Target]
		}
		c.Paths, c.DistinctPaths = f.Top, f.Distinct
		c.SamplePaths = c.SamplePaths[:0]
		for _, p := range f.Top {
			c.SamplePaths = append(c.SamplePaths, p.Path)
		}
	}
	return nil
}

// packedIPs: the addresses as the table stores them, for an IN list.
func packedIPs(ips []string) []any {
	var out []any
	for _, ip := range ips {
		if p := events.PackIP(ip); p != nil {
			out = append(out, p)
		}
	}
	return out
}

func ja4Keys(ja4s []string) []any {
	out := make([]any, 0, len(ja4s))
	for _, j := range ja4s {
		out = append(out, j)
	}
	return out
}

// applyFacets puts a key's facets on a row: the reasons, the user agents,
// and the most frequent user agent as the row's one (in place of the
// alphabetical maximum the ranking query yields) when there is one.
func applyFacets(f facets, reasons *[]ReasonCount, top *[]UACount, distinct *int, ua *string) {
	*reasons, *top, *distinct = f.Reasons, f.TopUAs, f.DistinctUAs
	if len(f.TopUAs) > 0 {
		*ua = f.TopUAs[0].UA
	}
}

// FillFacets puts the escalation reasons and the user agents on the
// candidates that have neither -- the engine's rows when they are built,
// and on the page the model's picks, whose stored copy predates the counts
// or the run that would carry them (operator, 2026-09-13: "UA 一種しかなくて
// も明示的に ×100 とか出してね").
func FillFacets(ctx context.Context, conn *db.DB, cands []Candidate, opt Options) error {
	opt = opt.resolved()
	var ips, ja4s []string
	for _, c := range cands {
		if len(c.TopUAs) > 0 || len(c.Reasons) > 0 {
			continue
		}
		switch c.Type {
		case "ip":
			ips = append(ips, c.Target)
		case "ja4":
			ja4s = append(ja4s, c.Target)
		}
	}
	byIP, err := keyFacets(ctx, conn, "ip_address", packedIPs(ips), opt.WindowMinutes)
	if err != nil {
		return err
	}
	byJA4, err := keyFacets(ctx, conn, "ja4", ja4Keys(ja4s), opt.WindowMinutes)
	if err != nil {
		return err
	}
	for i := range cands {
		c := &cands[i]
		if len(c.TopUAs) > 0 || len(c.Reasons) > 0 {
			continue
		}
		switch c.Type {
		case "ip":
			applyFacets(byIP[c.Target], &c.Reasons, &c.TopUAs, &c.DistinctUAs, &c.UA)
		case "ja4":
			applyFacets(byJA4[c.Target], &c.Reasons, &c.TopUAs, &c.DistinctUAs, &c.UA)
		}
	}
	return nil
}

// fillPoolFacets: the same for the pool rows, so a nomination carries them
// (fillFromPool) and the model reads them.
func fillPoolFacets(ctx context.Context, conn *db.DB, pool *Pool, windowMinutes int) error {
	ips := make([]string, 0, len(pool.IPs))
	for _, r := range pool.IPs {
		ips = append(ips, r.IP)
	}
	ja4s := make([]string, 0, len(pool.JA4s))
	for _, r := range pool.JA4s {
		ja4s = append(ja4s, r.JA4)
	}
	byIP, err := keyFacets(ctx, conn, "ip_address", packedIPs(ips), windowMinutes)
	if err != nil {
		return err
	}
	byJA4, err := keyFacets(ctx, conn, "ja4", ja4Keys(ja4s), windowMinutes)
	if err != nil {
		return err
	}
	for i := range pool.IPs {
		r := &pool.IPs[i]
		applyFacets(byIP[r.IP], &r.Reasons, &r.TopUAs, &r.DistinctUAs, &r.UA)
		if len(r.UA) > maxUAForBundle {
			r.UA = r.UA[:maxUAForBundle]
		}
	}
	for i := range pool.JA4s {
		r := &pool.JA4s[i]
		applyFacets(byJA4[r.JA4], &r.Reasons, &r.TopUAs, &r.DistinctUAs, &r.UA)
		if len(r.UA) > maxUAForBundle {
			r.UA = r.UA[:maxUAForBundle]
		}
	}
	return nil
}
