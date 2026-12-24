package nginxlog

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/live"
)

// A visitor whose address has changed is not a bot unmask stopped.  The
// daemon moves the pass to the new address and has the request sent again,
// and the line of that answer is fc=1, as a challenge's is, with a 307.  It
// counted as a challenge served: every request a page had on its way when a
// phone left the Wi-Fi was a "blocked bot" on the overview, beside an event
// log that said "bv_rebind".
func TestAHandedOverRequestIsNoBlockedOne(t *testing.T) {
	stopped := func(ip, why, st, watched, ua string) string {
		return strings.Replace(statusLine(ip, why, "", st, "", "0", watched, ua), " fc=0 ", " fc=1 ", 1)
	}
	const crawler = "SearchBot/1.0"
	for _, tc := range []struct {
		name, line string
		kind       string
		live       live.Kind
		blocked    bool // the address counts as one that was stopped
	}{
		{"handed over to its new address", stopped("192.0.2.1", "", "307", "", "Mozilla/5.0"), "rebind", live.Pass, false},
		{"the challenge page", stopped("192.0.2.1", "", "200", "", "Mozilla/5.0"), "challenge_served", live.Requests, true},
		{"a refusal", stopped("192.0.2.1", "", "403", "", "Mozilla/5.0"), "challenge_served", live.Requests, true},
		{"the breaker's redirect", stopped("192.0.2.1", "", "302", "", "Mozilla/5.0"), "challenge_served", live.Requests, true},
		{"a 307 of the site's own", stopped("192.0.2.1", LetAhead, "307", "", "Mozilla/5.0"), "challenge_served", live.Requests, true},
		{"a site in monitor mode", stopped("192.0.2.1", "", "307", "1", "Mozilla/5.0"), "observe_pass", live.Bypass, true},
		{"a crawler's name, handed over", stopped("192.0.2.1", "", "307", "", crawler), "rebind", live.Pass, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := handoverDB(t)
			r := Start("", d)
			t.Cleanup(r.Close)
			strip := live.New()
			r.SetLive(strip)
			r.SetCrawlerClassifier(func(ua string) string {
				if ua == crawler {
					return "search-engine"
				}
				return ""
			})
			r.onLine(tc.line)

			total, kinds := 0, map[string]int{}
			r.mu.Lock()
			for _, b := range r.buckets {
				total += b.total
				for kind, cnt := range b.kinds {
					kinds[kind] += cnt
				}
			}
			r.mu.Unlock()
			if want := map[string]int{tc.kind: 1}; total != 1 || !reflect.DeepEqual(kinds, want) {
				t.Errorf("counted as %d requests, %v; want one, %v", total, kinds, want)
			}
			last := strip.Snapshot(time.Now()).Last30
			for k, got := range last {
				want := uint32(0)
				if live.Kind(k) == live.Requests || live.Kind(k) == tc.live {
					want = 1
				}
				if got != want {
					t.Errorf("the live strip counts %d under %q, want %d", got, live.Names[k], want)
				}
			}

			r.flushOnce(true)
			ctx := context.Background()
			comp, err := dashboard.TrafficRequests(ctx, d, 60, "")
			if err != nil {
				t.Fatal(err)
			}
			if got := comp.Challenged == 1; got != (tc.kind == "challenge_served") {
				t.Errorf("the overview counts %d challenged: %+v", comp.Challenged, comp)
			}
			if got := comp.Rebound == 1; got != (tc.kind == "rebind") {
				t.Errorf("the overview counts %d let in on a moved pass: %+v", comp.Rebound, comp)
			}
			_, blocked, ok, err := dashboard.TrafficUniqueAgg(ctx, d, 60)
			if err != nil || !ok || (blocked == 1) != tc.blocked {
				t.Errorf("the overview's blocked addresses: %d (known %v, %v), want one: %v", blocked, ok, err, tc.blocked)
			}
			if strings.HasSuffix(tc.line, crawler) {
				var all, served int
				if err := d.QueryRow(`SELECT COALESCE(SUM(total), 0), COALESCE(SUM(served), 0) FROM unmask_crawler_minute`).Scan(&all, &served); err != nil {
					t.Fatal(err)
				}
				if all != 1 || served != 0 {
					t.Errorf("the crawler funnel: %d requests, %d served a challenge; want 1 and 0", all, served)
				}
			}
		})
	}
}
