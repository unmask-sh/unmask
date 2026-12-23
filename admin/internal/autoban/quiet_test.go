package autoban

import (
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The rule bans for a week.  A client under somebody else's short ban crosses
// the rule's line: nothing is placed, a ban stands already.  When the short
// ban is over and the client goes on, the rule sees it; until then it names
// the client once, not at every call.
func TestAClientNamedAndNotBannedIsCountedAgainSoon(t *testing.T) {
	r := newCountRig(t)
	r.api.Mode, r.api.Count, r.api.WindowMinutes, r.api.BanMinutes = settings.AutoBanBan, 4, 5, 7*24*60
	const ip = "203.0.113.90"
	calls := func(n int) {
		for i := 0; i < n; i++ {
			r.e.Count(ProbeAPIID, client(ip), "", "verify:invalid_json")
			r.clock.add(time.Second)
		}
	}
	r.bans.standing[ip+"|"+countJA4] = true // ten minutes from another rule
	calls(40)
	if len(r.bans.placed) != 0 {
		t.Fatalf("placed over a standing ban: %+v", r.bans.placed)
	}
	if trips := r.e.Trips(ProbeAPIID, 0); len(trips) != 1 || trips[0].Outcome != OutcomeRefused {
		t.Fatalf("under the standing ban: %+v, want the client named once", trips)
	}
	r.clock.add(11 * time.Minute)
	delete(r.bans.standing, ip+"|"+countJA4)
	calls(8)
	if len(r.bans.placed) != 1 {
		t.Errorf("%d bans after the standing ban ended and the client went on, want 1", len(r.bans.placed))
	}
	// Banned, it is left alone for as long as the ban lasts.
	r.clock.add(6 * 24 * time.Hour)
	calls(8)
	if len(r.bans.placed) != 1 {
		t.Errorf("%d bans inside the first one's week, want still 1", len(r.bans.placed))
	}
}

// Observe names the client; the operator reads it and switches the rule to
// ban.  The client goes on, and is banned -- by either kind of rule.
func TestSwitchedToBanARuleCountsTheClientsItNamedAfresh(t *testing.T) {
	r := newCountRig(t)
	r.api.Mode, r.api.Count, r.api.WindowMinutes, r.api.BanMinutes = settings.AutoBanObserve, 4, 5, 7*24*60
	calls := func(n int) {
		for i := 0; i < n; i++ {
			r.e.Count(ProbeAPIID, client("203.0.113.91"), "", "verify:invalid_json")
			r.clock.add(time.Second)
		}
	}
	calls(40)
	if trips := r.e.Trips(ProbeAPIID, 0); len(trips) != 1 || trips[0].Outcome != OutcomeObserved {
		t.Fatalf("observed: %+v, want the client named once", trips)
	}
	r.api.Mode = settings.AutoBanBan
	r.clock.add(time.Hour)
	calls(8)
	if len(r.bans.placed) != 1 {
		t.Errorf("%d bans an hour after the switch to ban, want 1", len(r.bans.placed))
	}

	p := newRig(t, settings.AutoBanObserve)
	p.cfg.Paths, p.cfg.BanMinutes = settings.AutoBanProbeSeedPaths, 7*24*60
	p.walk("203.0.113.92", 5*settings.AutoBanProbeSeedPaths, "observed")
	if trips := p.e.Trips(Probe4xxID, 0); len(trips) != 1 {
		t.Fatalf("observed: %+v, want the client named once", trips)
	}
	p.cfg.Mode = settings.AutoBanBan
	p.walk("203.0.113.92", 2*settings.AutoBanProbeSeedPaths, "banned")
	if len(p.bans.placed) != 1 {
		t.Errorf("%d bans after the switch to ban, want 1", len(p.bans.placed))
	}
}
