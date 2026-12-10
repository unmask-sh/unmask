package autoban

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// countRig is an engine with the three rules the daemon feeds, each over
// settings the test changes.
type countRig struct {
	api, noPage, rate *settings.AutoBanCountConfig
	bans              *fakeBans
	clock             *clock
	e                 *Engine
}

func newCountRig(t *testing.T) *countRig {
	t.Helper()
	r := &countRig{api: &settings.AutoBanCountConfig{}, noPage: &settings.AutoBanCountConfig{}, rate: &settings.AutoBanCountConfig{},
		bans: &fakeBans{refused: map[string]string{}, standing: map[string]bool{}}, clock: newClock()}
	r.e = New(r.bans,
		NewProbe4xx(func() settings.AutoBanProbe4xxConfig { return settings.AutoBanProbe4xxConfig{} }),
		NewProbeAPI(func() settings.AutoBanCountConfig { return *r.api }),
		NewPassNoPage(func() settings.AutoBanCountConfig { return *r.noPage }),
		NewPassRate(func() settings.AutoBanCountConfig { return *r.rate }))
	r.e.now = r.clock.now
	return r
}

const countJA4 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"

func client(ip string) Client {
	return Client{IP: ip, JA4: countJA4, Site: "shop.example.com", UA: "script/1.0"}
}

// A rule the daemon feeds names a client at the number set, inside the
// window set, under its own name -- and bans it for the rule's time, with
// the reason saying what was counted.  Things told without a name are each
// one of their own.
func TestCountRuleNamesAClientAtTheNumberSet(t *testing.T) {
	r := newCountRig(t)
	r.api.Mode, r.api.Count, r.api.WindowMinutes, r.api.BanMinutes = settings.AutoBanBan, 4, 2, 15
	for i := 0; i < 3; i++ {
		r.e.Count(ProbeAPIID, client("203.0.113.5"), "", "verify:invalid_json")
		r.clock.add(time.Second)
	}
	if len(r.bans.placed) != 0 || len(r.e.Trips("", 0)) != 0 {
		t.Fatalf("named below the number: %+v", r.bans.placed)
	}
	r.e.Count(ProbeAPIID, client("203.0.113.5"), "", "debug:invalid_phase")
	if len(r.bans.placed) != 1 {
		t.Fatalf("%d bans at the number, want 1", len(r.bans.placed))
	}
	b := r.bans.placed[0]
	if b.ip != "203.0.113.5" || b.ja4 != countJA4 || b.source != ProbeAPIID || b.action != settings.RateChallengeDeny || b.expiresSec != 15*60 {
		t.Errorf("placed %+v", b)
	}
	want := "4 calls to the challenge page's endpoints that no page sends in 2 min on shop.example.com: debug:invalid_phase verify:invalid_json"
	if b.reason != want {
		t.Errorf("reason %q, want %q", b.reason, want)
	}
	trips := r.e.Trips(ProbeAPIID, 0)
	if len(trips) != 1 || trips[0].Outcome != OutcomeBanned || trips[0].Count != 4 || trips[0].Window != 2*time.Minute ||
		strings.Join(trips[0].Samples, ",") != "debug:invalid_phase,verify:invalid_json" {
		t.Errorf("the finding kept: %+v", trips)
	}
	// The other rules heard nothing of it, and their lists are their own.
	if n := len(r.e.Trips(PassRateID, 0)) + len(r.e.Trips(PassNoPageID, 0)) + len(r.e.Trips(Probe4xxID, 0)); n != 0 {
		t.Errorf("%d findings under other rules", n)
	}
	for _, st := range r.e.Rules() {
		switch st.ID {
		case ProbeAPIID:
			if st.Stats.Seen != 4 || st.Stats.Banned != 1 {
				t.Errorf("probe_api stats %+v", st.Stats)
			}
		default:
			if st.Stats != (RuleStats{}) {
				t.Errorf("%s stats %+v, want none", st.ID, st.Stats)
			}
		}
	}
}

// What is counted is inside the window: a thing told longer ago is no
// longer in the count, and a client is counted apart from every other.
func TestCountRuleCountsInsideTheWindowAndPerClient(t *testing.T) {
	r := newCountRig(t)
	r.api.Mode, r.api.Count, r.api.WindowMinutes = settings.AutoBanObserve, 3, 1
	tell := func(ip string) { r.e.Count(ProbeAPIID, client(ip), "", "verify:no_token") }
	tell("203.0.113.5")
	tell("203.0.113.5")
	r.clock.add(61 * time.Second) // both are out of the window
	tell("203.0.113.5")
	tell("203.0.113.5")
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Fatalf("named on things the window had passed (%d findings)", n)
	}
	// Two other clients, two each: nobody is at three.
	tell("203.0.113.6")
	tell("203.0.113.6")
	other := client("203.0.113.5")
	other.JA4 = "t13d1517h2_8daaf6152771_b0da82dd1658"
	r.e.Count(ProbeAPIID, other, "", "verify:no_token")
	r.e.Count(ProbeAPIID, other, "", "verify:no_token")
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Fatalf("clients were counted together (%d findings)", n)
	}
	tell("203.0.113.5")
	trips := r.e.Trips("", 0)
	if len(trips) != 1 || trips[0].IP != "203.0.113.5" || trips[0].JA4 != countJA4 || trips[0].Outcome != OutcomeObserved {
		t.Fatalf("findings %+v, want the first client observed", trips)
	}
	if len(r.bans.placed) != 0 {
		t.Errorf("observing, %d bans were placed", len(r.bans.placed))
	}
}

// A thing told by name is one thing however often it is told: a pass has
// more than one trace, and each may tell the rule of it.  It stays in the
// count from when it was first told.
func TestCountRuleCountsANamedThingOnce(t *testing.T) {
	r := newCountRig(t)
	r.rate.Mode, r.rate.Count, r.rate.WindowMinutes = settings.AutoBanObserve, 3, 10
	for i := 0; i < 20; i++ {
		r.e.Count(PassRateID, client("203.0.113.5"), "0123456789abcdef", "pow")
		r.e.Count(PassRateID, client("203.0.113.5"), "fedcba9876543210", "pow")
		r.clock.add(time.Second)
	}
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Fatalf("two passes told forty times were counted as %d findings", n)
	}
	// Told again late in the window, the first pass is still the age it was:
	// once the window has passed its first telling it is out, told again or
	// not.
	r.clock.add(9*time.Minute + 45*time.Second)
	r.e.Count(PassRateID, client("203.0.113.5"), "0123456789abcdef", "pow")
	r.e.Count(PassRateID, client("203.0.113.5"), "aaaaaaaaaaaaaaaa", "captcha")
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Fatalf("a pass the window had passed was counted again (%d findings)", n)
	}
	r.e.Count(PassRateID, client("203.0.113.5"), "bbbbbbbbbbbbbbbb", "captcha")
	trips := r.e.Trips(PassRateID, 0)
	if len(trips) != 1 || trips[0].Count != 3 || strings.Join(trips[0].Samples, ",") != "captcha,pow" {
		t.Fatalf("findings %+v, want one of 3 passes", trips)
	}
}

// A client named is left alone for as long as a ban of the rule's lasts:
// one finding per ban, not one per thing told past the number.
func TestCountRuleKeepsQuietForTheBansTime(t *testing.T) {
	r := newCountRig(t)
	r.noPage.Mode, r.noPage.Count, r.noPage.BanMinutes = settings.AutoBanObserve, 2, 5
	n := 0
	tell := func() {
		n++
		r.e.Count(PassNoPageID, client("203.0.113.5"), fmt.Sprintf("pass-%d", n), "bvj-bare")
	}
	tell()
	tell()
	for i := 0; i < 10; i++ {
		r.clock.add(20 * time.Second)
		tell()
	}
	if got := len(r.e.Trips("", 0)); got != 1 {
		t.Fatalf("%d findings inside the ban's time, want 1", got)
	}
	r.clock.add(5 * time.Minute)
	tell()
	tell()
	if got := len(r.e.Trips("", 0)); got != 2 {
		t.Fatalf("%d findings once the ban's time was over, want 2", got)
	}
}

// A rule that is off hears nothing, says so when asked, and starts from
// nothing when it is switched on; switched off again it drops what it had.
func TestCountRuleOffCountsNothing(t *testing.T) {
	r := newCountRig(t)
	r.rate.Count = 3
	for i := 0; i < 10; i++ {
		r.e.Count(PassRateID, client("203.0.113.5"), fmt.Sprintf("p%d", i), "pow")
	}
	if r.e.Running(PassRateID) || len(r.e.Trips("", 0)) != 0 {
		t.Fatal("a rule that is off ran")
	}
	r.rate.Mode = settings.AutoBanObserve
	if !r.e.Running(PassRateID) {
		t.Fatal("a rule switched on does not run")
	}
	r.e.Count(PassRateID, client("203.0.113.5"), "p-a", "pow")
	r.e.Count(PassRateID, client("203.0.113.5"), "p-b", "pow")
	// Off, and on again: the two are forgotten.
	r.rate.Mode = ""
	if r.e.Running(PassRateID) {
		t.Fatal("a rule switched off still runs")
	}
	r.rate.Mode = settings.AutoBanObserve
	r.e.Count(PassRateID, client("203.0.113.5"), "p-c", "pow")
	if len(r.e.Trips("", 0)) != 0 {
		t.Fatal("what a rule counted before it was switched off was kept")
	}
	// A name no rule of the engine goes by, and a rule the log feeds: nothing.
	r.e.Count("no_such_rule", client("203.0.113.5"), "", "")
	r.e.Count(Probe4xxID, client("203.0.113.5"), "", "")
	if r.e.Running("no_such_rule") {
		t.Error("a rule nobody built runs")
	}
	var none *Engine
	none.Count(PassRateID, client("203.0.113.5"), "", "")
	if none.Running(PassRateID) {
		t.Error("no engine, and a rule runs")
	}
}

// By the rule's key: with the address alone, every fingerprint from it is
// one client, and the ban goes on the address.
func TestCountRuleTakesAClientByTheRulesKey(t *testing.T) {
	r := newCountRig(t)
	r.rate.Mode, r.rate.Count, r.rate.Key = settings.AutoBanBan, 3, settings.AutoBanKeyIP
	for i := 0; i < 3; i++ {
		c := client("203.0.113.5")
		c.JA4 = fmt.Sprintf("t13d151%dh2_8daaf6152771_b0da82dd1658", i)
		r.e.Count(PassRateID, c, fmt.Sprintf("p%d", i), "pow")
	}
	if len(r.bans.placed) != 1 || r.bans.placed[0].ja4 != "" || r.bans.placed[0].ip != "203.0.113.5" {
		t.Fatalf("placed %+v, want one ban on the address alone", r.bans.placed)
	}
	// An IPv6 client is its /64.
	r.rate.Key = ""
	for i := 0; i < 3; i++ {
		r.e.Count(PassRateID, client(fmt.Sprintf("2001:db8:1:2::%d", i+1)), fmt.Sprintf("q%d", i), "pow")
	}
	if len(r.bans.placed) != 2 {
		t.Fatalf("%d bans, want the /64 named as one client", len(r.bans.placed))
	}
}

// The ban list's refusals and a standing ban hold for these rules as for
// the probe rule: the finding is listed, nothing is placed.
func TestCountRuleLeavesWhatTheBanListRefuses(t *testing.T) {
	r := newCountRig(t)
	r.api.Mode, r.api.Count = settings.AutoBanBan, 3
	r.bans.refused["203.0.113.9"] = "bypass"
	r.bans.standing["203.0.113.8|"+countJA4] = true
	for _, ip := range []string{"203.0.113.9", "203.0.113.8"} {
		for i := 0; i < 3; i++ {
			r.e.Count(ProbeAPIID, client(ip), "", "verify:invalid_json")
		}
	}
	if len(r.bans.placed) != 0 {
		t.Fatalf("placed %+v", r.bans.placed)
	}
	trips := r.e.Trips(ProbeAPIID, 0)
	if len(trips) != 2 || trips[0].Outcome != OutcomeRefused || trips[1].Outcome != OutcomeRefused {
		t.Fatalf("findings %+v, want two refused", trips)
	}
}

// The tables are bounded: full, a rule lets go of the clients furthest from
// the number, and goes on counting.
func TestCountRuleLetsGoOfAShareWhenFull(t *testing.T) {
	cfg := settings.AutoBanCountConfig{AutoBanRule: settings.AutoBanRule{Mode: settings.AutoBanObserve}, Count: 50, WindowMinutes: 60}
	rule := NewProbeAPI(func() settings.AutoBanCountConfig { return cfg })
	rule.maxClients, rule.maxItems = 100, 400
	now := newClock().t
	// One client close to the number, then many with one thing each.
	near := Client{IP: "203.0.113.5", JA4: countJA4}
	for i := 0; i < 40; i++ {
		rule.Count(near, "", "verify:invalid_json", time.Minute, now)
	}
	for i := 0; i < 500; i++ {
		rule.Count(Client{IP: fmt.Sprintf("198.51.%d.%d", i/250, i%250), JA4: countJA4}, "", "", time.Minute, now)
		now = now.Add(time.Millisecond)
	}
	if len(rule.clients) > 100 || rule.held > 400 {
		t.Fatalf("holds %d clients and %d things past its bounds", len(rule.clients), rule.held)
	}
	sum := 0
	for _, c := range rule.clients {
		sum += len(c.items)
	}
	if sum != rule.held {
		t.Fatalf("the count of things held is %d, the sets hold %d", rule.held, sum)
	}
	// The client near the number was kept, and is named at it.
	var f *Finding
	for i := 0; i < 10 && f == nil; i++ {
		f = rule.Count(near, "", "verify:invalid_json", time.Minute, now)
	}
	if f == nil || f.Count != 50 {
		t.Fatalf("the client nearest the number was let go: %+v", f)
	}
}

// The reason fits the ban list's column whatever the samples are: as many
// as a finding shows, each as long as one may be -- more than the column
// holds together.
func TestCountReasonFitsTheColumn(t *testing.T) {
	cfg := settings.AutoBanCountConfig{AutoBanRule: settings.AutoBanRule{Mode: settings.AutoBanObserve}, Count: countSamples}
	rule := NewProbeAPI(func() settings.AutoBanCountConfig { return cfg })
	now := newClock().t
	var f *Finding
	for i := 0; i < countSamples; i++ {
		// The number first: cut to the length a sample may have, each is
		// still a sample of its own.
		f = rule.Count(Client{IP: "203.0.113.5", JA4: countJA4, Site: strings.Repeat("s", 80) + ".example.com"},
			"", fmt.Sprintf("verify:%d-%s", i, strings.Repeat("g", 80)), time.Minute, now)
	}
	if f == nil {
		t.Fatal("no finding at the number")
	}
	if len(f.Samples) != countSamples {
		t.Fatalf("%d samples, want %d: the test's samples are not distinct once cut", len(f.Samples), countSamples)
	}
	if countSamples*countSampleMax <= reasonMax {
		t.Fatalf("the samples (%d of %d characters) fit the column (%d) as they are: the test asks nothing", countSamples, countSampleMax, reasonMax)
	}
	if len(f.Reason) > reasonMax {
		t.Errorf("a reason of %d characters, past the column's %d", len(f.Reason), reasonMax)
	}
	for _, s := range f.Samples {
		if len(s) > countSampleMax {
			t.Errorf("a sample of %d characters", len(s))
		}
	}
}

// On reads a rule's settings and nothing else: it answers while the engine's
// lock is held (a finding being settled), which Running waits for, and it
// leaves what the rule has counted as it is.
func TestOnAsksTheSettingsAlone(t *testing.T) {
	r := newCountRig(t)
	if r.e.On(PassNoPageID) || r.e.On("no_such_rule") || (*Engine)(nil).On(PassNoPageID) {
		t.Fatal("on, for a rule that is off, a name no rule goes by, or no engine")
	}
	r.noPage.Mode = settings.AutoBanObserve
	r.e.mu.Lock()
	answered := make(chan bool, 1)
	go func() { answered <- r.e.On(PassNoPageID) }()
	select {
	case on := <-answered:
		if !on {
			t.Error("off, for a rule set to observe")
		}
	case <-time.After(5 * time.Second):
		t.Error("On waited for the engine's lock")
	}
	r.e.mu.Unlock()
	// Asked while the rule was off in between, it did not drop the count the
	// way Running does: two counted, off and on again by On alone, a third
	// reaches the number.
	r.noPage.Count = 3
	r.e.Count(PassNoPageID, client("203.0.113.5"), "a", "bvj-bare")
	r.e.Count(PassNoPageID, client("203.0.113.5"), "b", "bvj-bare")
	r.noPage.Mode = ""
	if r.e.On(PassNoPageID) {
		t.Error("on, with the mode taken away")
	}
	r.noPage.Mode = settings.AutoBanObserve
	r.e.Count(PassNoPageID, client("203.0.113.5"), "c", "bvj-bare")
	if got := r.e.Trips(PassNoPageID, 0); len(got) != 1 || got[0].Count != 3 {
		t.Errorf("findings %+v, want the client named at 3", got)
	}
}

// slowBans is a ban list whose table cannot be read: it answers a lookup
// only when the caller stops waiting.
type slowBans struct{ fakeBans }

func (s *slowBans) IsBanned(ctx context.Context, _, _ string) bool {
	<-ctx.Done()
	return false
}

func (s *slowBans) IsAddressBanned(ctx context.Context, _ string) bool {
	<-ctx.Done()
	return false
}

// The engine asks whether a ban stands with its lock held, so the question
// is bounded: a ban list that does not answer is taken for no ban after
// standingWait, and the finding is settled.
func TestStandingStopsWaitingForTheBanList(t *testing.T) {
	saved := standingWait
	standingWait = 50 * time.Millisecond
	t.Cleanup(func() { standingWait = saved })
	bans := &slowBans{fakeBans{refused: map[string]string{}, standing: map[string]bool{}}}
	done := make(chan bool, 2)
	go func() {
		done <- Standing(bans, client("203.0.113.5"))
		done <- Standing(bans, Client{IP: "203.0.113.5"})
	}()
	for i := 0; i < 2; i++ {
		select {
		case standing := <-done:
			if standing {
				t.Error("a ban list that did not answer was taken for a standing ban")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Standing went on waiting for the ban list")
		}
	}
}
