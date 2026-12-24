package nginxlog

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/live"
)

// The composition card divides ONE total into its shares, so every request has
// to land in exactly one bucket.  Overlaps have shipped:
//
//   - a listed crawler fetching a bypassed path counted as both, which drove
//     the human remainder negative in production (fixed in 0.1.18)
//   - a request carrying a pass cookie AND matching a bypass rule counted as
//     both, which is bigger and hid behind the first, on an install serving
//     its own assets from bypassed paths.  The excess tracked each site's
//     bypass-path share exactly -- large where the assets sat under bypassed
//     paths, near zero on a sister site serving them from a CDN -- which is
//     what identified it.
//
// Each condition was right on its own and nothing stopped two of them firing,
// so every combination of what a line can say is asked for here: one bucket,
// or none beside the total, and the same one on the live strip.
//
// The order is the classification.  What happened to the request comes first,
// then the most specific statement about the client, and "we exempted it from
// judgement" last, because that is the one case that says nothing about what
// the traffic was:
//
//	stopped > pass cookie > listed crawler > bypassed
//
// (stopped being two of them: a challenge served, or a page's own part
// refused).
//
// Pass cookie ahead of stopped counted a banned client, or one over a rate
// limit, as a visitor who passed for as long as its cookie was good.  Bypass
// ahead of crawler filed a listed crawler fetching a bypassed path as "passed
// through" -- while the crawler funnel further down the same page counted it
// as a crawler regardless of path: one page, one day, two answers.
func TestKindCountersAreMutuallyExclusive(t *testing.T) {
	r := Start("", handoverDB(t))
	t.Cleanup(r.Close)
	strip := live.New()
	r.SetLive(strip)
	r.SetCrawlerClassifier(func(ua string) string {
		if ua == "crawler" {
			return "search-engine"
		}
		return ""
	})
	filed := func(kind string, stopped, watched, crawler, bypassed, part bool) (string, live.Kind) {
		switch {
		case stopped && watched:
			return "observe_pass", live.Bypass
		case stopped && part:
			return "part_refused", live.Requests
		case stopped:
			return "challenge_served", live.Requests // the serve event names the answer
		case kind != "":
			return kind, live.Pass
		case crawler:
			return "crawler_pass", live.Crawler
		case bypassed:
			return "bypass_pass", live.Bypass
		}
		return "", live.Requests
	}
	flag := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	n := 0
	for _, kind := range []string{"", "pow", "captcha", "rebind", "passthrough"} {
		// Each case has a site of its own, and they are more than a minute
		// keeps apart (siteCapPerMinute).
		r.mu.Lock()
		r.sitesSeen = nil
		r.mu.Unlock()
		for bits := 0; bits < 1<<6; bits++ {
			stopped, watched, crawler, bypassed, trap, part := bits&1 != 0, bits&2 != 0, bits&4 != 0, bits&8 != 0, bits&16 != 0, bits&32 != 0
			ua, pa := "visitor", ""
			if crawler {
				ua = "crawler"
			}
			if part {
				pa = "1"
			}
			n++
			site := fmt.Sprintf("s%d.example", n)
			before := strip.Snapshot(time.Now()).Last30
			line := fmt.Sprintf("1754000000.000 site=%s kind=%s fc=%d hp=%d ip=192.0.2.1 ja4=- hpuri=- bp=%d scheme=https cr= ob=%d pa=%s ua=%s",
				site, kind, flag(stopped), flag(trap), flag(bypassed), flag(watched), pa, ua)
			r.onLine(line)
			wantKind, wantLive := filed(kind, stopped, watched, crawler, bypassed, part)

			total, kinds := 0, map[string]int{}
			r.mu.Lock()
			for k, b := range r.buckets {
				if k.site != site {
					continue
				}
				total += b.total
				for kind, cnt := range b.kinds {
					kinds[kind] += cnt
				}
			}
			r.mu.Unlock()
			want := map[string]int{}
			if wantKind != "" {
				want[wantKind] = 1
			}
			if total != 1 || !reflect.DeepEqual(kinds, want) {
				t.Errorf("%s\n  is counted as %d requests, %v; want one, %v", line, total, kinds, want)
			}
			after := strip.Snapshot(time.Now()).Last30
			for k := range after {
				want := uint32(0)
				if live.Kind(k) == live.Requests || live.Kind(k) == wantLive {
					want = 1
				}
				if got := after[k] - before[k]; got != want {
					t.Errorf("%s\n  the live strip counts %d under %q, want %d", line, got, live.Names[k], want)
				}
			}
		}
	}
}

// A request unmask stopped is a blocked one on every page, whatever pass the
// client held: the overview's composition and its count of the addresses
// behind it, the statistics page's daily chart, its countries and its cookie
// card, and the realtime page all read what the reader filed for the line.
// And the part of a page that was refused -- the web app manifest, which a
// browser asks for without the pass its visitor has -- is blocked on none of
// them: it has a share of its own, and its address is no bot's.
func TestAStoppedPassHolderIsBlockedOnEveryPage(t *testing.T) {
	d := handoverDB(t)
	r := Start("", d)
	t.Cleanup(r.Close)
	strip := live.New()
	r.SetLive(strip)
	visit := func(times int, ip, kind, fc, pa string) {
		for i := 0; i < times; i++ {
			r.onLine("1754000000.000 site=shop.example kind=" + kind + " fc=" + fc + " hp=0 ip=" + ip +
				" ja4=- hpuri=- bp=0 scheme=https pa=" + pa + " ua=Mozilla/5.0 Chrome/140")
		}
	}
	visit(4, "192.0.2.1", "pow", "0", "") // a visitor on a pass...
	visit(1, "192.0.2.1", "pow", "1", "") // ...who went over a rate limit once
	visit(3, "192.0.2.2", "pow", "1", "") // a banned client whose pass is still good
	visit(2, "192.0.2.3", "", "1", "")    // a client that solved nothing
	visit(5, "192.0.2.4", "", "1", "1")   // the parts of pages open at another visitor's
	const passed, stopped, parts, all = 4, 6, 5, 15
	r.flushOnce(true)
	ctx := context.Background()

	comp, err := dashboard.TrafficRequests(ctx, d, 60, "")
	if err != nil {
		t.Fatal(err)
	}
	if comp.Total != all || comp.Passed != passed || comp.Challenged != stopped || comp.Parts != parts || comp.Unchallenged != 0 {
		t.Errorf("the overview: %+v; want %d passed, %d stopped and %d parts refused of %d", comp, passed, stopped, parts, all)
	}
	// The addresses behind the blocked requests: the one that was let in on
	// its pass is a visitor, and the one refused nothing but parts was not
	// blocked; the other two were.
	if _, blocked, ok, err := dashboard.TrafficUniqueAgg(ctx, d, 60); err != nil || !ok || blocked != 2 {
		t.Errorf("the overview's blocked addresses: %d (known %v, %v), want 2", blocked, ok, err)
	}

	perKind := func(name string, got map[int]int) {
		t.Helper()
		if want := map[int]int{dashboard.KindPoWPass: passed, dashboard.KindNotPass: stopped, dashboard.KindPartRefused: parts}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v by kind, want %v", name, got, want)
		}
	}
	daily, _, err := dashboard.DailyPassByDay(ctx, d, "", nil, 2, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]int{}
	for _, b := range daily {
		got[b.Kind] += b.Req
	}
	perKind("the daily chart", got)
	countries, err := dashboard.DailyPassByCountry(ctx, d, "", 2, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	got = map[int]int{}
	for _, b := range countries {
		got[b.Kind] += b.Req
	}
	perKind("the countries", got)
	cookies, err := dashboard.CookieStatus(ctx, d, "", nil, 24)
	if err != nil {
		t.Fatal(err)
	}
	byRow := map[string]int{}
	for _, row := range cookies {
		byRow[row.Kind] = row.Count
	}
	if want := map[string]int{"total": all, "captcha_passed": 0, "pow_passed": passed, "none": stopped + parts}; !reflect.DeepEqual(byRow, want) {
		t.Errorf("the cookie card: %v, want %v", byRow, want)
	}
	last := strip.Snapshot(time.Now()).Last30
	if last[live.Requests] != all || last[live.Pass] != passed || last[live.Bypass] != 0 {
		t.Errorf("the realtime page: %d requests, %d passed, %d bypassed; want %d, %d and 0", last[live.Requests], last[live.Pass], last[live.Bypass], all, passed)
	}
}

// The four figures must come from one bookkeeping.  The install-wide view used
// to read the benign half from unmask_crawler_minute -- a different table, not
// part of the total's bookkeeping, whose "passed" includes crawlers that hit a
// bypassed path and so double-counts against bypass_pass (535,977 in a day).
// The card then could not compute a human remainder at all and rendered "—".
// The bookkeeping is unmask_cookie_minute and its install-wide hourly fold
// (hkCookiePass, every kind summed hour by hour from the same rows), which
// the read takes for the settled hours; the read and the helpers it hands
// the tables to are one family, scanned together.
func TestCompositionReadsOneTable(t *testing.T) {
	src := readFile(t, "../dashboard/queries.go")
	fn := strings.Index(src, "func TrafficRequests(")
	if fn < 0 {
		t.Fatal("TrafficRequests not found")
	}
	body := src[fn:]
	last := strings.Index(body, "func (c *TrafficComposition) addRows(")
	if last < 0 {
		t.Fatal("the composition's row scanner (addRows) is not next to TrafficRequests any more; point this test at the helpers")
	}
	if end := strings.Index(body[last:], "\n}\n"); end > 0 {
		body = body[:last+end]
	}
	if strings.Contains(body, "unmask_crawler_minute") {
		t.Error("the composition reads unmask_crawler_minute; the four shares must all come from unmask_cookie_minute or they do not divide one total")
	}
	if !strings.Contains(body, "unmask_cookie_minute") {
		t.Error("the composition no longer reads unmask_cookie_minute")
	}
	if !strings.Contains(body, "hkCookiePass") {
		t.Error("the settled hours must come from unmask_cookie_minute's own fold (hkCookiePass), not another rollup")
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
