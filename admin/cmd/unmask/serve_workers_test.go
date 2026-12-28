package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/handlers"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A GeoIP file the first tries did not get is asked for every hour while a
// filter goes by it, and while the downloads are on: with both of the page's
// switches off since the start, the tries went on until the daemon ended.
func TestGeoIPFileIsAskedForWhileTheDownloadsAreOn(t *testing.T) {
	var geo, asn settings.Settings
	geo.Nginx.Geo.DefaultAction, asn.Nginx.Asn.DefaultAction = settings.GeoActionDeny, settings.GeoActionDeny
	on := settings.IPGeo{AutoFetch: true, AutoUpdateASN: true}
	rule := func(kind, value string, enabled bool) (s settings.Settings) {
		s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: enabled, Action: settings.GeoActionDeny, Conditions: []settings.CustomCondition{{Kind: kind, Values: []string{value}}}}}
		return s
	}
	for _, c := range []struct {
		name         string
		s            settings.Settings
		g            settings.IPGeo
		country, net bool
	}{
		{"no filter", settings.Settings{}, on, false, false},
		{"the country filter", geo, on, true, false},
		{"the ASN filter", asn, on, false, true},
		{"a custom rule by country", rule("country", "JP", true), on, true, false},
		{"a custom rule by AS number", rule("asn", "64500", true), on, false, true},
		{"a custom rule by hosting company", rule("hosting", "any", true), on, false, true},
		{"a custom rule by address", rule("ip", "203.0.113.5", true), on, false, false},
		{"a custom rule that is off", rule("country", "JP", false), on, false, false},
		{"the country filter, both updates off", geo, settings.IPGeo{AutoFetch: true}, false, false},
		{"the ASN filter, the first fetch off", asn, settings.IPGeo{AutoUpdate: true, AutoUpdateASN: true}, false, false},
	} {
		c.s.IPGeo = c.g
		if got := ipgeoFetchNeeded(c.s, ipgeo.InstallKindCountry); got != c.country {
			t.Errorf("%s: the country file is asked for: %v", c.name, got)
		}
		if got := ipgeoFetchNeeded(c.s, ipgeo.InstallKindASN); got != c.net {
			t.Errorf("%s: the ASN file is asked for: %v", c.name, got)
		}
	}
}

// What the daemon does by itself towards the outside waits for the setup, and
// starts in the daemon that ran the wizard: on the database the package sets
// up nothing restarts it, so the shared ban list and the GeoIP databases came
// with the next restart, whenever that was.
func TestWorkersThatWaitForTheSetup(t *testing.T) {
	h := &handlers.Handler{}
	g := newWorkerGroup(context.Background())
	started := make(chan struct{})
	g.GoAfterSetup("waits", h, func(context.Context) { close(started) })
	select {
	case <-started:
		t.Fatal("started before this install was set up")
	case <-time.After(50 * time.Millisecond):
	}
	h.MarkSetupComplete()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the setup is done and the worker never started")
	}
	// Set up already: at once.
	again := make(chan struct{})
	g.GoAfterSetup("at once", h, func(context.Context) { close(again) })
	select {
	case <-again:
	case <-time.After(10 * time.Second):
		t.Fatal("a worker of an install that is set up never started")
	}

	// A shutdown before the setup ends the wait, and the worker never runs.
	fresh := newWorkerGroup(context.Background())
	var ran atomic.Bool
	fresh.GoAfterSetup("never", &handlers.Handler{}, func(context.Context) { ran.Store(true) })
	fresh.Cancel()
	if !fresh.Wait(10 * time.Second) {
		t.Fatal("a worker waiting for the setup holds up the shutdown")
	}
	if ran.Load() {
		t.Fatal("a worker ran at the shutdown of an install nobody has set up")
	}
}

// TestWorkerGroupStopsAndWaits: a worker that watches the context ends at
// Cancel and Wait sees it; one that does not is reported at the limit, not
// waited for forever.
func TestWorkerGroupStopsAndWaits(t *testing.T) {
	g := newWorkerGroup(context.Background())
	var ticks, ended atomic.Int32
	g.Go("ticker", func(ctx context.Context) {
		defer ended.Add(1)
		tk := time.NewTicker(time.Millisecond)
		defer tk.Stop()
		for tick(ctx, tk) {
			ticks.Add(1)
		}
	})
	g.Go("sleeper", func(ctx context.Context) {
		defer ended.Add(1)
		if sleepCtx(ctx, time.Hour) {
			t.Error("sleepCtx waited the hour out")
		}
	})
	g.Go("panics", func(context.Context) { panic("one bad worker") })
	time.Sleep(20 * time.Millisecond)
	g.Cancel()
	if !g.Wait(5 * time.Second) {
		t.Fatal("the workers did not stop at Cancel")
	}
	if ended.Load() != 2 || ticks.Load() == 0 {
		t.Fatalf("ended=%d ticks=%d", ended.Load(), ticks.Load())
	}

	deaf := newWorkerGroup(context.Background())
	release := make(chan struct{})
	deaf.Go("deaf", func(context.Context) { <-release })
	deaf.Cancel()
	if deaf.Wait(30 * time.Millisecond) {
		t.Fatal("Wait returned true with a worker still running")
	}
	close(release)
	if !deaf.Wait(5 * time.Second) {
		t.Fatal("the released worker was not seen ending")
	}
}
