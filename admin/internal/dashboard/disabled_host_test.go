package dashboard

import (
	"context"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
)

// Disabling a host takes it out of the figures (Settings > Sites, hosts).  The
// default view reads them from the hourly table, which has no host to leave
// out: the rows have to be passed over as they are folded.
func TestDisabledHostStaysOutOfTheHourlyTable(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	ready := hourlyReady.Load()
	hourlyReady.Store(false)
	t.Cleanup(func() { hourlyReady.Store(ready); events.SetDisabledHosts(nil) })
	at := time.Now().Add(-3 * time.Hour)
	seed := func(host string, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			for _, phase := range []string{"serve", "bv_pow_only"} {
				if err := events.Insert(ctx, d, &events.Event{
					Site: "a.example", Host: host, IPPacked: []byte{10, 0, 0, byte(i + 1)}, UserAgent: "UA",
					JA4Verdict: "ok", Phase: phase, Payload: map[string]any{"rl": 1}, OccurredAt: at,
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// What the pages read without a filter: the funnel, the per-site table and
	// the funnel's rate-limit row, which a roll-up of its own holds.
	figures := func() (serves, siteEvents, limited int) {
		t.Helper()
		rows, err := Funnel(ctx, d, "", nil, 24, nil, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			switch r.Verdict {
			case "TOTAL":
				serves = r.Serve
			case "rate_limit":
				limited = r.Serve
			}
		}
		sites, err := Sites(ctx, d, 24)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sites {
			if s.Site == "a.example" {
				siteEvents = s.Events
			}
		}
		return serves, siteEvents, limited
	}
	fold := func() {
		t.Helper()
		if err := AggregateHourly(ctx, d, nil); err != nil {
			t.Fatal(err)
		}
		if err := RollupRateLimitFunnel(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, wantServes int) {
		t.Helper()
		serves, siteEvents, limited := figures()
		if serves != wantServes || siteEvents != 2*wantServes || limited != wantServes {
			t.Errorf("%s: %d serves, %d events of the site and %d serves of rate-limited addresses, want %d, %d and %d",
				when, serves, siteEvents, limited, wantServes, 2*wantServes, wantServes)
		}
	}

	seed("live", 1)
	seed("retired", 4)
	events.SetDisabledHosts([]string{"retired"})
	check("before the first fold", 1)
	fold()
	if !HourlyAggReady() {
		t.Fatal("the hourly table did not catch up: the figures below would be read from the events")
	}
	check("read from the hourly table", 1)

	// The cursor went past the rows left out, so a fold with nothing but such
	// rows ends, and the next one does not come back to them.
	seed("retired", 3)
	fold()
	var cursor, last int64
	if err := d.QueryRow(`SELECT last_id FROM unmask_aggregate_state WHERE name = ?`, hourlyState).Scan(&cursor); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT MAX(id) FROM unmask_event`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if cursor != last {
		t.Errorf("the fold stopped at id %d of %d", cursor, last)
	}
	check("after a fold of the disabled host's rows alone", 1)
}

// The daily charts read the settled hours from the hourly table and the rest
// from the events, until this process has folded once: the two halves leave
// the same hosts out.
func TestDisabledHostStaysOutOfTheUnfoldedHours(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	ready := hourlyReady.Load()
	t.Cleanup(func() { hourlyReady.Store(ready); events.SetDisabledHosts(nil) })
	seed := func(host string, at time.Time) {
		t.Helper()
		if err := events.Insert(ctx, d, &events.Event{
			Site: "a.example", Host: host, IPPacked: []byte{10, 0, 0, 1}, UserAgent: "UA",
			Phase: "serve", Payload: map[string]any{}, OccurredAt: at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	events.SetDisabledHosts([]string{"retired"})
	seed("live", time.Now().Add(-30*time.Hour))
	seed("retired", time.Now().Add(-30*time.Hour))
	if err := AggregateHourly(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	seed("live", time.Now().Add(-2*time.Minute))
	seed("retired", time.Now().Add(-2*time.Minute))
	hourlyReady.Store(false) // as after a restart
	total := func(name string, daily func() (int, error)) {
		t.Helper()
		if n, err := daily(); err != nil || n != 2 {
			t.Errorf("%s counts %d serves (%v), want the live host's 2", name, n, err)
		}
	}
	total("the daily serve chart", func() (int, error) {
		_, days, err := DailyServeByKind(ctx, d, "", nil, 30, nil, time.UTC)
		n := 0
		for _, day := range days {
			n += day.Req
		}
		return n, err
	})
	total("the daily blocked chart", func() (int, error) {
		days, err := DailyBlockedByDay(ctx, d, "", nil, 30, time.UTC)
		n := 0
		for _, day := range days {
			n += day.Serves
		}
		return n, err
	})
}
