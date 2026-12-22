package dashboard

import (
	"context"
	"maps"
	"strconv"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
)

// A user agent is classified whole.  Every browser's begins with the same 80
// bytes or so, and what tells a headless one, one of ten years ago or a
// crawler that writes itself at the end comes after them: read to the 80th
// byte only, they were "human" on the 30-day chart, and Bytespider, Applebot
// and Amazonbot had no challenges on the card that lists them.  From the
// rollup as from the events themselves.
func TestAUserAgentIsClassifiedWhole(t *testing.T) {
	d := openTestDB(t)
	wantTag, wantKind := map[string]int{}, map[int]int{}
	var evs []seedEvent
	for i, ua := range []string{
		"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10_1) AppleWebKit/600.2.5 (KHTML, like Gecko) Version/8.0.2 Safari/600.2.5 (Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/126.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/28.0.1500.95 Safari/537.36",
	} {
		if tag := classify.LookupTag(ua); tag != "" {
			wantTag[tag]++
		}
		kind := classify.IsBot(ua, "")
		if kind == classify.Human {
			t.Fatalf("%q reads as human: it shows nothing here", ua)
		}
		wantKind[int(kind)]++
		evs = append(evs, seedEvent{"192.0.2." + strconv.Itoa(i+1), ua})
	}
	seedAITrafficEvents(t, d, "", evs)
	ctx := context.Background()
	chart := func(from string, daily []DailyKindBucket, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		kinds := map[int]int{}
		for _, b := range daily {
			kinds[b.Kind] += b.Req
		}
		if !maps.Equal(kinds, wantKind) {
			t.Errorf("30-day chart from the %s: %v by kind, want %v", from, kinds, wantKind)
		}
	}

	daily, _, err := dailyServeByKindScan(ctx, d, "", nil, 30, nil, time.UTC)
	chart("events", daily, err)
	if err := AggregateHourly(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hourlyReady.Store(false) })
	daily, _, err = DailyServeByKind(ctx, d, "", nil, 30, nil, time.UTC)
	chart("rollup", daily, err)

	rows, err := AITrafficBreakdown(ctx, d, "", nil, 36)
	if err != nil {
		t.Fatal(err)
	}
	got := indexByTag(rows)
	maps.DeleteFunc(got, func(_ string, n int) bool { return n == 0 })
	if !maps.Equal(got, wantTag) {
		t.Errorf("crawler card: %v, want %v", got, wantTag)
	}
}
