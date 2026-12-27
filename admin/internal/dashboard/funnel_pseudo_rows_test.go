package dashboard

import (
	"context"
	"testing"
	"time"
)

// The funnel's rows beside the verdicts count by phase alone.  How many
// addresses loaded a page, and on a reason's row how many of the loads came
// without a trace of automation, is not known there: the two columns read 0
// with thousands of loads in the row.  And the rate_limit row's own column is
// how often the limit was exceeded, not all that its addresses were served.
// The same from the events and from both aggregates.
func TestFunnelPseudoRowsSayWhatTheyCount(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	at := time.Now().Add(-10 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	seed := func(ip byte, phase, payload string, n int) {
		for i := 0; i < n; i++ {
			if _, err := d.ExecContext(ctx, `INSERT INTO unmask_event
				(site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
				VALUES ('a.example','','',0,?,'UA','','bot_x',0,?,0,0,'','',?,?)`, []byte{10, 0, 0, ip}, phase, payload, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	seed(1, "serve", `{"rl":1,"force_reason":"rate_limit"}`, 2)
	seed(1, "serve", `{"rl":0,"force_reason":"none"}`, 3) // before it went over the limit
	seed(1, "load", `{"force_reason":"none"}`, 4)
	for i, reason := range forceReasonFunnelKinds {
		seed(byte(10+i), "serve", `{"force_reason":"`+reason+`"}`, 1)
		seed(byte(10+i), "load", `{"force_reason":"`+reason+`"}`, 1)
	}
	prev := DefinedSitesFn
	DefinedSitesFn = func() map[string]bool { return map[string]bool{"a.example": true} }
	defer func() { DefinedSitesFn = prev }()
	if err := AggregateHourly(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	defer hourlyReady.Store(false)

	bots := []string{"bot_x"}
	for name, read := range map[string]func() ([]FunnelRow, error){
		"the events":           func() ([]FunnelRow, error) { return funnelScan(ctx, d, "", nil, 100, bots, nil) },
		"the hourly rollup":    func() ([]FunnelRow, error) { return funnelAgg(ctx, d, "", 100, bots, nil) },
		"the events of a site": func() ([]FunnelRow, error) { return funnelScan(ctx, d, "a.example", nil, 100, bots, nil) },
		"the rollup of a site": func() ([]FunnelRow, error) { return funnelAgg(ctx, d, "a.example", 100, bots, nil) },
	} {
		rows, err := read()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		byName := map[string]FunnelRow{}
		for _, r := range rows {
			byName[r.Verdict] = r
		}
		rl := byName["rate_limit"]
		if rl.Serve != 5 || rl.ServeRL != 2 || rl.Load != 4 {
			t.Errorf("%s: the rate_limit row has %d served, %d of them over the limit, %d loads; want 5, 2, 4", name, rl.Serve, rl.ServeRL, rl.Load)
		}
		if rl.Force || !rl.LoadUniqUnknown || rl.StealthUnknown || rl.Stealth != 4 {
			t.Errorf("%s: the rate_limit row: %+v (want its addresses unknown and its 4 loads without a trace counted)", name, rl)
		}
		for _, reason := range forceReasonFunnelKinds {
			r, ok := byName[reason]
			if !ok {
				t.Errorf("%s: no row for %s", name, reason)
				continue
			}
			if !r.Force || !r.LoadUniqUnknown || !r.StealthUnknown || r.Load != 1 || r.ServeRL != 0 {
				t.Errorf("%s: the %s row: %+v (want a reason's row with 1 load, its addresses and stealth loads unknown)", name, reason, r)
			}
		}
		for _, v := range []string{"bot_x", "TOTAL"} {
			if r := byName[v]; r.Force || r.LoadUniqUnknown || r.StealthUnknown || r.LoadUniq != 1+len(forceReasonFunnelKinds) || r.ServeRL != 2 {
				t.Errorf("%s: the %s row: %+v (want every address counted, 2 serves over the limit)", name, v, r)
			}
		}
	}
}
