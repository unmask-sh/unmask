package dashboard

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aiagents"
	"github.com/unmask-sh/unmask/admin/internal/db"
	iphll "github.com/unmask-sh/unmask/admin/internal/hll"
)

func aiExec(t *testing.T, d *db.DB, q string, args ...any) {
	t.Helper()
	if _, err := d.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// aiPutPage writes one row of the pages: hours is "hour:count ...".
func aiPutPage(t *testing.T, d *db.DB, day int64, site, path, crawler, hours string) {
	t.Helper()
	n, last := 0, int64(0)
	for _, h := range aiagents.ParseHours(hours) {
		n += h.N
		last = (day*24+int64(h.Hour))*3600 + 1800
	}
	aiExec(t, d, `INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours, last_read) VALUES (?,?,?,?,?,?,?)`,
		day, site, path, crawler, n, hours, last)
}

func mustLoad(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Skipf("no time zone data for %s: %v", name, err)
	}
	return loc
}

// The page's days are its reader's: the last N of their calendar with today
// among them, and before them as many again, up to the same time of day.
func TestAISpanIsTheReadersDays(t *testing.T) {
	utc := func(s string) int64 {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v.Unix() / 3600
	}
	for _, c := range []struct {
		zone, now                  string // now in UTC
		days                       int
		from, to, prevFrom, prevTo string
	}{
		{"UTC", "2026-12-22 09:30", 7, "2026-12-16 00:00", "2026-12-22 09:00", "2026-12-09 00:00", "2026-12-15 09:00"},
		// 18:30 in Tokyo: the 22nd there began at 15:00 on the 21st.
		{"Asia/Tokyo", "2026-12-22 09:30", 7, "2026-12-15 15:00", "2026-12-22 09:00", "2026-12-08 15:00", "2026-12-15 09:00"},
		// The next day in Tokyo already.
		{"Asia/Tokyo", "2026-12-22 15:10", 1, "2026-12-22 15:00", "2026-12-22 15:00", "2026-12-21 15:00", "2026-12-21 15:00"},
		// Half an hour off: midnight is 18:30, and the hour that starts at
		// 18:00 is the day before's.
		{"Asia/Kolkata", "2026-12-22 09:30", 1, "2026-12-21 19:00", "2026-12-22 09:00", "2026-12-20 19:00", "2026-12-21 09:00"},
		// Clocks changed on 2026-03-08: the days before it began at 05:00.
		{"America/New_York", "2026-03-10 12:00", 7, "2026-03-04 05:00", "2026-03-10 12:00", "2026-02-25 05:00", "2026-03-03 13:00"},
	} {
		now, err := time.Parse("2006-01-02 15:04", c.now)
		if err != nil {
			t.Fatal(err)
		}
		s := NewAISpan(c.days, now, mustLoad(t, c.zone))
		if w, want := s.Window(), (AIWindow{utc(c.from), utc(c.to)}); w != want {
			t.Errorf("%s, %d days at %s: %+v, want %+v", c.zone, c.days, c.now, w, want)
		}
		if w, want := s.Before(), (AIWindow{utc(c.prevFrom), utc(c.prevTo)}); w != want {
			t.Errorf("%s, the %d days before at %s: %+v, want %+v", c.zone, c.days, c.now, w, want)
		}
	}
}

// How often, by whom, and under what name: the window's hours and no others.
func TestAIReadsSumTheWindow(t *testing.T) { aiReadsSumCase(t, openTestDB(t)) }

func aiReadsSumCase(t *testing.T, d *db.DB) {
	ctx := context.Background()
	h := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Unix() / 3600
	put := func(hour int64, site, crawler, ident string, reads, robots int, last int64) {
		aiExec(t, d, `INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, page_reads, robots, files, sitemaps, unchanged, missing, moved, held, other, last_read)
			VALUES (?,?,?,?,?,?,1,1,1,1,1,1,1,?)`, hour, site, crawler, ident, reads, robots, last)
	}
	put(h-1, "a.example", "GPTBot", "range", 100, 0, 1) // the hour before
	put(h, "a.example", "GPTBot", "range", 2, 5, 11)
	put(h+3, "a.example", "GPTBot", "range", 3, 0, 14)
	put(h+3, "b.example", "GPTBot", "range", 4, 0, 13)
	put(h+3, "a.example", "GPTBot", "spoof", 7, 0, 15)
	put(h+3, "a.example", "CCBot", "claim", 0, 1, 0)
	put(h+4, "a.example", "GPTBot", "range", 100, 0, 99) // the hour after
	put(h+3, "a.example", "A-Newer-Versions-Bot", "range", 100, 0, 99)
	w := AIWindow{h, h + 3}

	rows, err := AIReads(ctx, d, "", w)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Crawler+"|"+r.Ident] = fmt.Sprintf("reads %d robots %d all %d last %d", r.PageReads, r.Robots, r.Requests(), r.LastRead)
	}
	want := map[string]string{
		"GPTBot|range": "reads 9 robots 5 all 35 last 14",
		"GPTBot|spoof": "reads 7 robots 0 all 14 last 15",
		"CCBot|claim":  "reads 0 robots 1 all 8 last 0",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rows = %v\nwant   %v", got, want)
	}
	rows, err = AIReads(ctx, d, "b.example", w)
	if err != nil || len(rows) != 1 || rows[0].PageReads != 4 {
		t.Errorf("one site: %+v, %v", rows, err)
	}

	hours, err := AIReadsByHour(ctx, d, "", w)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i].Hour < hours[j].Hour })
	if g, want := fmt.Sprint(hours), fmt.Sprint([]AIReadHour{{h, "GPTBot", 2}, {h + 3, "GPTBot", 7}}); g != want {
		t.Errorf("by hour: %s, want %s (a forged name's reads are none)", g, want)
	}
}

// The pages, against a count made by hand over the same reads: windows that
// begin and end anywhere in a day, a day's part of them, one site or all.
func TestAIPagesReadMatchesACountByHand(t *testing.T) { aiPagesByHandCase(t, openTestDB(t)) }

func aiPagesByHandCase(t *testing.T, d *db.DB) {
	ctx := context.Background()
	rnd := rand.New(rand.NewSource(1))
	day0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Unix() / 86400
	const days = 12
	type read struct {
		site, path, crawler string
		hour                int64
	}
	sites := []string{"a.example", "b.example"}
	crawlers := []string{"GPTBot", "ClaudeBot", "ChatGPT-User"}
	reads := map[read]int{}
	for i := 0; i < 900; i++ {
		r := read{sites[rnd.Intn(2)], fmt.Sprintf("/p/%d", int(rnd.ExpFloat64()*12)), crawlers[rnd.Intn(3)], (day0+rnd.Int63n(days))*24 + rnd.Int63n(24)}
		reads[r]++
	}
	byRow := map[string]map[int]int{} // day|site|path|crawler -> hour -> reads
	for r, n := range reads {
		k := fmt.Sprintf("%d|%s|%s|%s", r.hour/24, r.site, r.path, r.crawler)
		if byRow[k] == nil {
			byRow[k] = map[int]int{}
		}
		byRow[k][int(r.hour%24)] += n
	}
	for k, hs := range byRow {
		f := strings.Split(k, "|")
		var day int64
		fmt.Sscan(f[0], &day)
		var hours []string
		for h := 0; h < 24; h++ {
			if hs[h] > 0 {
				hours = append(hours, fmt.Sprintf("%d:%d", h, hs[h]))
			}
		}
		aiPutPage(t, d, day, f[1], f[2], f[3], strings.Join(hours, " "))
	}

	for i := 0; i < 60; i++ {
		from := day0*24 + rnd.Int63n(days*24)
		to := from + rnd.Int63n(days*24)
		switch i % 4 { // whole days at an end now and then
		case 1:
			from -= from % 24
		case 2:
			to += 23 - to%24
		case 3:
			from -= from % 24
			to += 23 - to%24
		}
		site := []string{"", "a.example"}[i%2]
		w := AIWindow{from, to}

		pages := map[string]map[string]int{} // site+path -> crawler -> reads
		total := map[string]int{}
		best := map[string]int{}
		for r, n := range reads {
			if r.hour < from || r.hour > to || site != "" && r.site != site {
				continue
			}
			k := r.site + r.path
			if pages[k] == nil {
				pages[k] = map[string]int{}
			}
			pages[k][r.crawler] += n
			total[k] += n
		}
		ties := map[string]int{}
		for _, by := range pages {
			for c, n := range by {
				if n > best[c] {
					best[c], ties[c] = n, 0
				}
				if n == best[c] {
					ties[c]++
				}
			}
		}
		var order []string
		for k := range total {
			order = append(order, k)
		}
		sort.Slice(order, func(i, j int) bool {
			a, b := order[i], order[j]
			if total[a] != total[b] {
				return total[a] > total[b]
			}
			if a[9:] != b[9:] {
				return a[9:] < b[9:]
			}
			return a < b
		})

		got, err := AIPagesRead(ctx, d, site, w, 5)
		if err != nil {
			t.Fatal(err)
		}
		if got.Count != len(pages) || got.Estimated || got.Unlisted != 0 {
			t.Errorf("window %+v of %q: %d pages (estimated %v, unlisted %d), want %d", w, site, got.Count, got.Estimated, got.Unlisted, len(pages))
		}
		if len(got.Top) != min(5, len(order)) {
			t.Fatalf("window %+v: %d pages listed, want %d", w, len(got.Top), min(5, len(order)))
		}
		for j, p := range got.Top {
			k := p.Site + p.Path
			if k != order[j] || p.Reads != total[k] {
				t.Errorf("window %+v: number %d is %s with %d reads, want %s with %d", w, j+1, k, p.Reads, order[j], total[order[j]])
			}
			sum := 0
			for _, by := range p.By {
				sum += by.Reads
				if by.Reads != pages[k][by.Crawler] {
					t.Errorf("window %+v: %s by %s: %d, want %d", w, k, by.Crawler, by.Reads, pages[k][by.Crawler])
				}
			}
			if sum != p.Reads || p.By[0].Reads < p.By[len(p.By)-1].Reads {
				t.Errorf("window %+v: %s: its crawlers %v add up to %d of %d", w, k, p.By, sum, p.Reads)
			}
		}
		for c, n := range best {
			if b := got.Best[c]; b.Reads != n || b.Pages != ties[c] || pages[b.Site+b.Path][c] != n {
				t.Errorf("window %+v: %s read most: %+v, want %d reads of each of %d pages", w, c, b, n, ties[c])
			}
		}
	}
}

// A site with more pages a day than are kept by name: how many there were is
// an estimate over the ones named and the sketch of the others, of each site
// by itself, and their reads are told.
// The pages are read in the order of the index by site: a sort of a month's
// rows is most of the time the page would take on a busy install.
func TestAIPagesReadSortsNothing(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	q := func(ctx context.Context, stmt string, args ...any) (rowsScanner, error) {
		return d.QueryContext(ctx, stmt, args...)
	}
	for _, c := range []struct {
		oneSite bool
		args    []any
	}{{false, []any{-1, -1, 20000, 20030}}, {true, []any{-1, -1, 20000, 20030, "a.example"}}} {
		plan := explainPlan(ctx, t, q, aiPagesQuery(d, c.oneSite), c.args...)
		if !strings.Contains(plan, "idx_ai_page_site_day") || strings.Contains(plan, "TEMP B-TREE") {
			t.Errorf("one site %v: the plan is %s", c.oneSite, plan)
		}
	}
}

func TestAIPagesReadPastTheDaysList(t *testing.T) { aiPagesPastTheListCase(t, openTestDB(t)) }

func aiPagesPastTheListCase(t *testing.T, d *db.DB) {
	ctx := context.Background()
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Unix() / 86400
	rest := func(day int64, site, hours string, from, to int) {
		var sk iphll.Sketch
		for i := from; i < to; i++ {
			sk.Add([]byte(fmt.Sprintf("/p/%d", i)))
		}
		n := 0
		for _, h := range aiagents.ParseHours(hours) {
			n += h.N
		}
		aiExec(t, d, `INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours, last_read, paths) VALUES (?,?,'','',?,?,0,?)`,
			day, site, n, hours, sk.Compact())
	}
	for i := 0; i < 20; i++ {
		aiPutPage(t, d, day, "a.example", fmt.Sprintf("/p/%d", i), "GPTBot", "5:3")
		aiPutPage(t, d, day+1, "a.example", fmt.Sprintf("/p/%d", 100+i), "GPTBot", "5:3") // named here, not the day before
		aiPutPage(t, d, day, "b.example", fmt.Sprintf("/p/%d", i), "GPTBot", "5:1")       // the same paths of another site
	}
	rest(day, "a.example", "3:200 20:100", 20, 320)
	aiPutPage(t, d, day, "a.example", "/p/0", "A-Newer-Versions-Bot", "5:9")
	got, err := AIPagesRead(ctx, d, "", AIWindow{day * 24, day*24 + 47}, 3)
	if err != nil {
		t.Fatal(err)
	}
	// a.example: /p/0 to /p/319; b.example: /p/0 to /p/19.
	if !got.Estimated || got.Unlisted != 300 || got.Count < 300 || got.Count > 380 {
		t.Errorf("%d pages (estimated %v), %d reads unlisted; want about 340, 300", got.Count, got.Estimated, got.Unlisted)
	}
	if len(got.Top) != 3 || got.Top[0].Reads != 3 || got.Top[0].Site != "a.example" {
		t.Errorf("the most read: %+v", got.Top)
	}
	// The hours of the day that are in the window, and none outside it.
	got, err = AIPagesRead(ctx, d, "a.example", AIWindow{day*24 + 10, day*24 + 47}, 3)
	if err != nil || got.Unlisted != 100 {
		t.Errorf("from 10:00 on %d reads are unlisted, want 100 (%v)", got.Unlisted, err)
	}
	got, err = AIPagesRead(ctx, d, "b.example", AIWindow{day * 24, day*24 + 47}, 0)
	if err != nil || got.Estimated || got.Count != 20 || len(got.Top) != 0 {
		t.Errorf("the site without a rest: %+v, %v", got, err)
	}
}

func TestAIVisitsOfTheWindow(t *testing.T) { aiVisitsCase(t, openTestDB(t)) }

func aiVisitsCase(t *testing.T, d *db.DB) {
	ctx := context.Background()
	h := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Unix() / 3600
	put := func(hour int64, site, service, visitor, path string, n int) {
		aiExec(t, d, `INSERT INTO unmask_ai_visit_hourly (bucket_hour, site, service, visitor, cnt, seen_at, path) VALUES (?,?,?,?,?,?,?)`,
			hour, site, service, visitor, n, hour*3600+60, path)
	}
	put(h-1, "a.example", "chatgpt", "v0", "/before", 1)
	put(h, "a.example", "chatgpt", "v1", "/one", 1)
	put(h+2, "a.example", "chatgpt", "v2", "/two", 1)
	put(h+2, "a.example", "chatgpt", "", "", 30) // past the hour's list
	put(h+1, "b.example", "claude", "v1", "/three", 1)
	w := AIWindow{h, h + 2}
	totals, err := AIVisitTotals(ctx, d, "", w)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, v := range totals {
		got[v.Service] = v.People
	}
	if len(got) != 2 || got["chatgpt"] != 32 || got["claude"] != 1 {
		t.Errorf("people by service: %v", got)
	}
	vs, err := AIVisits(ctx, d, "", w, 2)
	if err != nil || len(vs) != 2 || vs[0].Path != "/two" || vs[1].Path != "/three" || vs[1].Site != "b.example" {
		t.Errorf("the latest two: %+v, %v", vs, err)
	}
	if vs, err = AIVisits(ctx, d, "a.example", w, 10); err != nil || len(vs) != 2 || vs[1].Path != "/one" || vs[1].SeenAt != h*3600+60 {
		t.Errorf("one site: %+v, %v", vs, err)
	}
}

// Since when the page knows: the first line that said, and no further back
// than the rows are kept.  A comparison takes a record that covers all of it.
func TestAIRecordSince(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	now := time.Now()
	if since, err := AIRecordSince(ctx, d, now); err != nil || since != 0 {
		t.Errorf("before the first line: %d, %v", since, err)
	}
	began := now.Unix() - 40*86400
	if err := d.SaveMaintState(ctx, db.MaintAIReads, db.AIReadsRecord{Since: began}); err != nil {
		t.Fatal(err)
	}
	if since, err := AIRecordSince(ctx, d, now); err != nil || since != began {
		t.Errorf("since = %d, %v; want %d", since, err, began)
	}
	if since, _ := AIRecordSince(ctx, d, now.AddDate(1, 0, 0)); since != now.AddDate(1, 0, 0).Unix()-aiKeepDays*86400 {
		t.Errorf("a year on it reaches back to %d", since)
	}
	for _, c := range []struct {
		days          int
		window, prior bool
	}{{7, true, true}, {30, true, false}, {90, false, false}} {
		s := NewAISpan(c.days, now, time.UTC)
		if g := s.Window().CoveredSince(began); g != c.window {
			t.Errorf("%d days covered: %v, want %v", c.days, g, c.window)
		}
		if g := s.Before().CoveredSince(began); g != c.prior {
			t.Errorf("the %d days before covered: %v, want %v", c.days, g, c.prior)
		}
	}
	if (AIWindow{}).CoveredSince(0) {
		t.Error("no record covers nothing")
	}
}

// The three tables are kept for the page's longest range and no longer, the
// audit holds them to their own window, and a backlog goes in chunks.
func TestPruneHourlyPrunesTheAIReads(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	nowHour := time.Now().Unix() / 3600
	put := func(daysAgo int64, who string) {
		h := nowHour - daysAgo*24
		aiExec(t, d, `INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, page_reads) VALUES (?,?,'GPTBot','range',1)`, h, who)
		aiPutPage(t, d, h/24, who, "/", "GPTBot", "1:1")
		aiExec(t, d, `INSERT INTO unmask_ai_visit_hourly (bucket_hour, site, service, visitor, cnt, seen_at, path) VALUES (?,?,'chatgpt','v',1,?,'/')`, h, who, h*3600)
	}
	put(0, "today.example")
	put(40, "past-the-shared-window.example") // the other aggregates' 32 days
	put(aiKeepDays-1, "inside.example")
	prev := pruneChunkRows
	pruneChunkRows = 4
	t.Cleanup(func() { pruneChunkRows = prev })

	tables := []string{"unmask_ai_read_hourly", "unmask_ai_page_daily", "unmask_ai_visit_hourly"}
	audit := func(over bool, when string) {
		t.Helper()
		ws, err := AuditAggregateWindows(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for _, w := range ws {
			if !strings.HasPrefix(w.Table, "unmask_ai_") {
				continue
			}
			seen++
			if w.Over != over || w.Empty || w.KeepDays != aiKeepDays {
				t.Errorf("%s: %+v, want over = %v at %d days", when, w, over, aiKeepDays)
			}
		}
		if seen != len(tables) {
			t.Errorf("%s: the audit measures %d of the %d tables", when, seen, len(tables))
		}
	}
	audit(false, "inside the window")
	for i := 0; i < 10; i++ {
		put(aiKeepDays+5, fmt.Sprintf("old%d.example", i))
	}
	audit(true, "with a backlog")
	if err := PruneHourly(ctx, d); err != nil {
		t.Fatal(err)
	}
	audit(false, "after the prune")
	for _, table := range tables {
		var left, old int
		if err := d.QueryRow(`SELECT COUNT(*), COALESCE(SUM(site LIKE 'old%'), 0) FROM `+table).Scan(&left, &old); err != nil {
			t.Fatal(err)
		}
		if left != 3 || old != 0 {
			t.Errorf("%s: %d rows are left, %d of them past the window; want the 3 inside it", table, left, old)
		}
	}
}
