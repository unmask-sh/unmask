// Package autoban places the bans the daemon decides by itself from what it
// sees of the traffic.
//
// A rule (Rule) watches the requests the access log reports and names a
// client when its count crosses the rule's line; the engine (Engine) does
// what is the same for every rule: it asks the rule's settings whether the
// rule runs at all and whether it bans or only says what it would have
// banned, asks the ban list whether a ban on that address would be refused
// (a bypass address, a CDN's or a relay's shared exit), places the ban under
// the rule's own source, and keeps what happened for the admin's page (BAN >
// Auto ban).  A rule added later is a type that implements Rule, a section
// under auto_ban in the settings and a line where the engine is built.
//
// A rule is fed one of two ways.  The access log feeds a LogRule every
// request it reports (Engine.Request).  What the log does not carry -- what
// the daemon answered a call to the challenge page's endpoints with, which
// of a pass's traces reached it -- the daemon counts where it sees it and
// tells a CountRule (Engine.Count).  Either way the same handling follows
// (Engine.settle): the mode, the refusals, the ban and the record are not
// the feeding's.
//
// The rules of before this package -- the honeypot's ban, the forged
// crawler's, the pass budget's -- are wired on their own and keep their
// settings where they are.
package autoban

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/logsafe"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Policy is the part of a rule's settings the engine acts on: whether the
// rule runs, what it takes a client to be, and what a ban of its is.
type Policy struct {
	Mode   string // settings.AutoBanOff | AutoBanObserve | AutoBanBan
	Key    string // settings.AutoBanKeyIPAndJA4 | AutoBanKeyIP
	Action string // deny | captcha_only
	BanFor time.Duration
}

// PolicyOf reads a rule's common settings.
func PolicyOf(c settings.AutoBanRule) Policy {
	return Policy{Mode: c.Mode, Key: c.ResolvedKey(), Action: c.ResolvedAction(),
		BanFor: time.Duration(c.ResolvedBanMinutes()) * time.Minute}
}

func (p Policy) running() bool {
	return p.Mode == settings.AutoBanObserve || p.Mode == settings.AutoBanBan
}

// Finding is what a rule says of a client that crossed its line.
type Finding struct {
	// Count is what the rule counted, and Window inside what time.
	Count  int
	Window time.Duration
	// Samples are a few of the things counted (paths, for the probe rule):
	// what an operator reads to judge the finding.
	Samples []string
	// Reason is the ban's reason as the ban list shows it.
	Reason string
}

// Rule is one automatic-ban rule: what every rule is, however it is fed.  A
// rule is a LogRule or a CountRule as well, and the engine feeds it by which.
type Rule interface {
	// ID names the rule: its section under auto_ban in the settings, and the
	// source of the bans it places (ban.Entry.Source).
	ID() string
	// Policy is the rule's part of the live settings.
	Policy() Policy
	// Reset drops what the rule has counted: its settings turned it off, or
	// from observing to banning.
	Reset()
	// Quiet leaves c alone until then, counted for nothing: how long the
	// client a finding named stays out of the count is the engine's to say,
	// which knows what became of the finding (settle).
	Quiet(c Client, until time.Time)
}

// LogRule is a rule the access log feeds.
type LogRule interface {
	Rule
	// Request is told of one request the access log reported -- the client
	// as the rule's settings take it: with no fingerprint (r.JA4 "") when the
	// rule goes by the address alone -- and returns a
	// finding when that request took its client over the rule's line -- once
	// per crossing: the engine then has the rule keep quiet about the client
	// for a while (Quiet).  Called with the engine's lock held, from the log
	// reader's one goroutine.
	Request(r nginxlog.Request, now time.Time) *Finding
}

// CountRule is a rule the daemon feeds itself (Engine.Count): it is told of
// each thing it counts, for the client the thing is put down to.
type CountRule interface {
	Rule
	// Count is told of one thing for c -- the client as the rule's settings
	// take it, like a LogRule's request.  item names the thing, so the same
	// one told twice is one ("" for a thing that is one of its own each
	// time); sample is what a finding shows of it ("" for nothing).  It
	// returns a finding on the terms Request does.  Called with the
	// engine's lock held, from whichever goroutine saw the thing.
	Count(c Client, item, sample string, now time.Time) *Finding
}

// The outcomes of a finding.
const (
	// OutcomeBanned: the client was banned.
	OutcomeBanned = "banned"
	// OutcomeObserved: the rule only observes; nothing was done.
	OutcomeObserved = "observed"
	// OutcomeRefused: no ban was placed, whichever mode the rule is in
	// (Trip.Refused says why): the ban list refuses an automatic ban on this
	// address, or a ban already stands on the client.
	OutcomeRefused = "refused"
)

// RefusedStanding is Trip.Refused for a client a ban already stands on -- an
// operator's, a honeypot's, a rule's own that has not run out.  Nothing is
// placed over it: the write would replace that ban's reason, its action and
// its end with this rule's, and a rule's ban is the shorter one more often
// than not.  (The rules the access log feeds count no request unmask
// answered: what reaches here of a banned client was on its way when the ban
// was placed.  The calls to the challenge page's endpoints are counted all
// the same, a ban standing or not.)
// The other values are the ban list's (ban.Refused*).
const RefusedStanding = "banned"

// refusedQuiet is how long a rule leaves a client alone that it named and did
// not ban, at the most: the ban that stands may be over by then, the address
// off the list it was spared for.  As long as a ban of the rule's own would
// last -- days, where the operator set that -- a client whose ten-minute ban
// from elsewhere had ended went on unseen for all of it.
const refusedQuiet = 10 * time.Minute

// Client is who a finding is about.
type Client struct {
	IP string
	// JA4: "" for a client taken by its address alone -- the rule's key says
	// so, or the request showed no fingerprint.
	JA4  string
	Site string
	UA   string
}

// Trip is one finding as the engine kept it.
type Trip struct {
	At      time.Time
	Rule    string
	IP      string
	JA4     string
	Site    string
	UA      string
	Count   int
	Window  time.Duration
	Samples []string
	Outcome string
	// Refused: why no ban was placed (OutcomeRefused): one of ban.Refused*,
	// the last two with ":" and a name, or RefusedStanding.
	Refused string
	// Action and BanFor: the ban that was placed, or would have been.
	Action string
	BanFor time.Duration
}

// RuleStats counts what a rule has done since the daemon started.
type RuleStats struct {
	// Seen: what the rule was shown while it ran -- the access log's
	// requests for a LogRule, the things told to a CountRule.
	Seen uint64
	// Banned / Observed / Refused: the findings, by outcome.
	Banned   uint64
	Observed uint64
	Refused  uint64
}

// RuleState is a rule as the page shows it.
type RuleState struct {
	ID     string
	Policy Policy
	Stats  RuleStats
	// Since: when the rule was last switched from off to running in this
	// process (zero while it is off): what the counts are counted from.
	Since time.Time
}

// Banner is the ban list as the engine uses it (ban.Manager).
type Banner interface {
	// AutoBanRefused says why an automatic ban on ip -- on it and ja4
	// together, where ja4 is not "" -- would not be placed, "" when it would.
	AutoBanRefused(ip, ja4 string) string
	// IsBanned: a ban is in force on a request from (ip, ja4), whatever
	// placed it.  IsAddressBanned: one is in force on the address as a
	// whole, whatever fingerprint it shows.
	IsBanned(ctx context.Context, ip, ja4 string) bool
	IsAddressBanned(ctx context.Context, ip string) bool
	AddAutoNet(ctx context.Context, ip, ja4, scope, source, reason, action string, expiresSec int64)
}

// tripsKept is how many findings the engine keeps for the page.  In memory:
// a restart forgets them (the bans themselves are in the ban list).
const tripsKept = 300

// tripUAMax is how much of a client's User-Agent a finding keeps, in
// characters: as much as the ban list's and the events' columns take.
const tripUAMax = 255

type slot struct {
	rule Rule
	// log / count: the rule as the engine feeds it (one of them nil, or both
	// for a rule that is neither).
	log     LogRule
	count   CountRule
	running bool
	mode    string // the mode the rule ran in when it was last asked
	since   time.Time
	stats   RuleStats
}

// Engine runs the rules.
type Engine struct {
	bans Banner
	now  func() time.Time

	mu    sync.Mutex
	slots []*slot
	trips []Trip // oldest first, at most tripsKept
	// lines / statused: the requests reported since the daemon started, and
	// those of them that carried a status.  nginx logs the status once it
	// has loaded a configuration rendered with the field (st=); until then
	// a rule that goes by the status has nothing to count, and the page
	// says so.
	lines    uint64
	statused uint64
}

// New builds an engine over the ban list with the given rules.  bans may be
// nil (no ban list: findings are kept, nothing is banned).
func New(bans Banner, rules ...Rule) *Engine {
	e := &Engine{bans: bans, now: time.Now}
	for _, r := range rules {
		s := &slot{rule: r}
		s.log, _ = r.(LogRule)
		s.count, _ = r.(CountRule)
		e.slots = append(e.slots, s)
	}
	return e
}

// placed is a ban the engine decided, to be written once its lock is free.
type placed struct {
	t      Trip
	reason string
}

// Request hands one request of the access log to every running rule the log
// feeds.  It is
// the log reader's observer (nginxlog.Reader.SetRequestObserver) and runs on
// the reader's goroutine: a ban it places is written the way a honeypot's is
// (ban.Manager bounds the write).
func (e *Engine) Request(r nginxlog.Request) {
	if e == nil {
		return
	}
	// A fingerprint that is not one (behind a load balancer the value is a
	// forwarded header's) is none: the client is counted, and banned, by
	// its address.
	r.JA4 = fingerprint(r.JA4)
	now := e.now()
	var (
		logged []Trip
		bans   []placed
	)
	e.mu.Lock()
	e.lines++
	if r.Status != 0 {
		e.statused++
	}
	for _, s := range e.slots {
		if s.log == nil {
			continue
		}
		p := s.rule.Policy()
		if !e.running(s, p, now) {
			continue
		}
		// The client as this rule takes it: by the address alone, no
		// fingerprint reaches the rule's count, the finding or the ban.
		q := r
		if p.Key == settings.AutoBanKeyIP {
			q.JA4 = ""
		}
		s.stats.Seen++
		f := s.log.Request(q, now)
		if f == nil {
			continue
		}
		t, b := e.settle(s, p, Client{IP: q.IP, JA4: q.JA4, Site: q.Site, UA: q.UA}, f, now)
		logged = append(logged, t)
		if b != nil {
			bans = append(bans, *b)
		}
	}
	e.mu.Unlock()
	e.finish(logged, bans)
}

// Count tells the rule named id of one thing it counts, put down to c: what
// the daemon saw itself and the access log does not say (CountRule).  item
// and sample are the rule's (CountRule.Count).  Nothing happens for a rule
// that is off, or for a name no CountRule of the engine goes by.  A ban it
// places is written before it returns, on the caller's goroutine, the way
// the pass budget's is.
func (e *Engine) Count(id string, c Client, item, sample string) {
	if e == nil || c.IP == "" {
		return
	}
	c.JA4 = fingerprint(c.JA4) // as in Request: a value that is no fingerprint is none
	now := e.now()
	var (
		logged []Trip
		bans   []placed
	)
	e.mu.Lock()
	for _, s := range e.slots {
		if s.count == nil || s.rule.ID() != id {
			continue
		}
		p := s.rule.Policy()
		if !e.running(s, p, now) {
			break
		}
		if p.Key == settings.AutoBanKeyIP {
			c.JA4 = ""
		}
		s.stats.Seen++
		if f := s.count.Count(c, item, sample, now); f != nil {
			t, b := e.settle(s, p, c, f, now)
			logged = append(logged, t)
			if b != nil {
				bans = append(bans, *b)
			}
		}
		break
	}
	e.mu.Unlock()
	e.finish(logged, bans)
}

// Running reports whether the rule named id runs (it observes or it bans),
// and keeps the rule in step with its settings on the way: nothing else
// tells a rule the daemon feeds that it was switched off, since whoever
// feeds it asks here first and then has nothing to tell.
func (e *Engine) Running(id string) bool {
	if e == nil {
		return false
	}
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.slots {
		if s.rule.ID() == id {
			return e.running(s, s.rule.Policy(), now)
		}
	}
	return false
}

// On reports whether the rule named id is set to run, by its settings alone.
// For a caller on a visitor's path that only decides whether to keep
// something for the rule: unlike Running it takes no lock, so it does not
// wait while a finding is being settled, and it leaves the rule's count as
// it is (the rule's settings are read the way Policy reads them; the rules
// an engine holds do not change after New).
func (e *Engine) On(id string) bool {
	if e == nil {
		return false
	}
	for _, s := range e.slots {
		if s.rule.ID() == id {
			return s.rule.Policy().running()
		}
	}
	return false
}

// running keeps a slot in step with its rule's settings and says whether the
// rule runs: a rule switched off drops what it counted, and one switched on
// starts its numbers from now.  One switched from observing to banning drops
// it too: the clients it named are what the operator read before the switch,
// and the ones to ban if they go on.  Called with the lock held.
func (e *Engine) running(s *slot, p Policy, now time.Time) bool {
	was := s.mode
	s.mode = p.Mode
	if !p.running() {
		if s.running {
			s.running, s.since = false, time.Time{}
			s.rule.Reset()
		}
		return false
	}
	if s.running && was != p.Mode && p.Mode == settings.AutoBanBan {
		s.rule.Reset()
	}
	if !s.running {
		s.running, s.since, s.stats = true, now, RuleStats{}
	}
	return true
}

// settle is what happens to a finding, whichever rule made it and however
// the rule is fed: the ban list is asked whether a ban may go on the client
// at all, the rule's mode decides between banning and saying so, and the
// finding is kept for the page.  It returns the finding as kept, and the ban
// to place when there is one (the caller writes it once the lock is free:
// finish).  Called with the lock held.
func (e *Engine) settle(s *slot, p Policy, c Client, f *Finding, now time.Time) (Trip, *placed) {
	// The finding is kept (tripsKept of them): what it holds of the line
	// gets memory of its own, the User-Agent cut first -- the line's
	// strings would keep the whole line alive.
	t := Trip{At: now, Rule: s.rule.ID(), IP: strings.Clone(c.IP), JA4: strings.Clone(c.JA4), Site: strings.Clone(c.Site),
		UA:    strings.Clone(db.FitColumn(c.UA, tripUAMax)),
		Count: f.Count, Window: f.Window, Samples: f.Samples, Action: p.Action, BanFor: p.BanFor}
	var b *placed
	// Named, the client is left alone for as long as the ban lasts, or would:
	// banned, there is nothing to count; observed, the list says it once.
	quiet := p.BanFor
	switch refused := e.refused(c); {
	case refused != "":
		t.Outcome, t.Refused = OutcomeRefused, refused
		s.stats.Refused++
		quiet = min(quiet, refusedQuiet)
	case p.Mode == settings.AutoBanBan && e.bans != nil:
		t.Outcome = OutcomeBanned
		s.stats.Banned++
		b = &placed{t, f.Reason}
	default:
		t.Outcome = OutcomeObserved
		s.stats.Observed++
	}
	s.rule.Quiet(c, now.Add(quiet))
	e.trips = append(e.trips, t)
	if n := len(e.trips) - tripsKept; n > 0 {
		e.trips = append(e.trips[:0], e.trips[n:]...)
	}
	return t, b
}

// finish says each finding in the daemon's log and writes the bans.  Called
// without the lock: the write may wait on the database for a moment, and the
// page reads the engine meanwhile.
func (e *Engine) finish(logged []Trip, bans []placed) {
	// One line per finding: what the page shows is gone at a restart, the
	// journal is not.  At most one per client per ban's time, or in ten
	// minutes where no ban was placed (a rule keeps quiet for that long), and
	// the client's own text -- the address off the wire, the Host, the paths
	// -- goes through logsafe.
	for _, t := range logged {
		what := "would have banned (the rule observes)"
		switch t.Outcome {
		case OutcomeBanned:
			what = "banned for " + t.BanFor.String() + " (" + t.Action + ")"
		case OutcomeRefused:
			what = "not banned: " + logsafe.String(t.Refused)
		}
		log.Printf("auto ban: %s: %s %s on %s: %d in %s, e.g. %s: %s",
			t.Rule, logsafe.String(t.IP), logsafe.String(t.JA4), logsafe.String(t.Site), t.Count, t.Window,
			strings.Join(logsafe.Strings(t.Samples), " "), what)
	}
	for _, b := range bans {
		scope := ban.ScopeIPJA4
		if b.t.JA4 == "" {
			scope = ban.ScopeIPOnly
		}
		e.bans.AddAutoNet(context.Background(), b.t.IP, b.t.JA4, scope, b.t.Rule, b.reason, b.t.Action, int64(b.t.BanFor/time.Second))
	}
}

// fingerprint returns s when it has the shape of a JA4 (the alphabet a ban's
// key is written in, eight to forty characters), "" otherwise.
func fingerprint(s string) string {
	if len(s) < 8 || len(s) > 40 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return ""
		}
	}
	return s
}

// refused says why no ban goes on c, "" when one may: the ban list's own
// refusals first (an address it never bans automatically stays one whatever
// else is true of it), then a ban that already stands.
func (e *Engine) refused(c Client) string {
	if e.bans == nil {
		return ""
	}
	if why := e.bans.AutoBanRefused(c.IP, c.JA4); why != "" {
		return why
	}
	if Standing(e.bans, c) {
		return RefusedStanding
	}
	return ""
}

// Standing reports whether a ban is in force on c, as c would be banned: on
// the address and the fingerprint together, or -- for a client taken by its
// address alone -- on the address as a whole.  A ban on one fingerprint at
// the address is not a ban on the address: the others there go on, and the
// ban a rule places for the address covers them.
//
// The ban list answers from memory.  Only while it has none (its table could
// not be read) does it ask the database, and then for no longer than
// standingWait: the engine asks with its lock held, and the daemon's own
// requests count through that lock.  No answer in time is taken for no ban,
// and the ban a rule then places is written over the one that stands.
func Standing(b Banner, c Client) bool {
	if b == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), standingWait)
	defer cancel()
	if c.JA4 == "" {
		return b.IsAddressBanned(ctx, c.IP)
	}
	return b.IsBanned(ctx, c.IP, c.JA4)
}

// standingWait bounds Standing's question to the ban list.  A variable for
// the tests.
var standingWait = 2 * time.Second

// Lines is how many requests the log has reported since the daemon started,
// and how many of them carried a status.
func (e *Engine) Lines() (total, withStatus uint64) {
	if e == nil {
		return 0, 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lines, e.statused
}

// Rules is every rule as it stands, in the order the engine was built with.
func (e *Engine) Rules() []RuleState {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]RuleState, 0, len(e.slots))
	for _, s := range e.slots {
		st := RuleState{ID: s.rule.ID(), Policy: s.rule.Policy(), Stats: s.stats, Since: s.since}
		if !st.Policy.running() {
			// Off in the settings and no request has come by since to tell
			// the slot: the page shows the settings' truth.
			st.Stats, st.Since = RuleStats{}, time.Time{}
		}
		out = append(out, st)
	}
	return out
}

// Trips is the findings kept for rule ("" for every rule), newest first, at
// most limit of them (0 for all).
func (e *Engine) Trips(rule string, limit int) []Trip {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Trip
	for i := len(e.trips) - 1; i >= 0; i-- {
		if rule != "" && e.trips[i].Rule != rule {
			continue
		}
		out = append(out, e.trips[i])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}
