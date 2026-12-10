package nginxlog

import (
	"fmt"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// passReader is cookieIPReader with the pass-count maps.
func passReader(t *testing.T) (*Reader, *db.DB) {
	t.Helper()
	r, d := cookieIPReader(t)
	r.passBuckets = map[passKey]*passBucket{}
	r.passHours = map[passHourKey]int{}
	return r, d
}

type passRow struct {
	cookies, ja4s, cnt, judged, peak int
	ja4, ua                          string
}

func readPassRow(t *testing.T, d *db.DB, site string) (passRow, int) {
	t.Helper()
	rows, err := d.Query(`SELECT cookies, ja4s, cnt, judged, peak_hour, ja4, ua FROM unmask_pass_ip_day WHERE site = ?`, site)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out passRow
	n := 0
	for rows.Next() {
		n++
		if err := rows.Scan(&out.cookies, &out.ja4s, &out.cnt, &out.judged, &out.peak, &out.ja4, &out.ua); err != nil {
			t.Fatal(err)
		}
	}
	return out, n
}

// TestParseBVField: the line carries the pass cookie ahead of the UA, and a
// line from a configuration without the field still parses with none.
func TestParseBVField(t *testing.T) {
	r := &Reader{}
	head := "<134>1761700000.123 site=s1.example kind=pow fc=0 hp=0 ip=203.0.113.9 ja4=t13d_a hpuri= bp=0 scheme=https cr= pv=0 sb=0 sfs= sfd= rh="
	p, ok := r.parse(head + " bv=1785943030.pow2.2ni9.2~1785943000.9993339aa811854e.captcha ua=Mozilla/5.0 (X11) pass-test")
	if !ok {
		t.Fatal("the line with bv= did not parse")
	}
	if p.bv != "1785943030.pow2.2ni9.2~1785943000.9993339aa811854e.captcha" {
		t.Errorf("bv = %q", p.bv)
	}
	if p.ua != "Mozilla/5.0 (X11) pass-test" || p.kind != "pow" || p.ip != "203.0.113.9" {
		t.Errorf("the fields around bv= moved: ua=%q kind=%q ip=%q", p.ua, p.kind, p.ip)
	}
	p, ok = r.parse(head + " ua=Mozilla/5.0 (X11) pass-test")
	if !ok || p.bv != "" || p.ua != "Mozilla/5.0 (X11) pass-test" {
		t.Errorf("a line without bv=: ok=%v bv=%q ua=%q", ok, p.bv, p.ua)
	}
	// An empty field, as nginx logs a request without a verified cookie.
	p, ok = r.parse(head + " bv= ua=curl/8.0")
	if !ok || p.bv != "" || p.ua != "curl/8.0" {
		t.Errorf("a line with an empty bv=: ok=%v bv=%q ua=%q", ok, p.bv, p.ua)
	}
	// The plugin's name for the pass beside it, from 0.1.58 on; empty, as
	// nginx logs a request on no pass.
	p, ok = r.parse(head + " bv=x bvid=0123456789abcdef mo=00112233aabbccdd ua=curl/8.0")
	if !ok || p.bv != "x" || p.bvid != "0123456789abcdef" || p.mo != "00112233aabbccdd" || p.ua != "curl/8.0" {
		t.Errorf("a line with bvid=: ok=%v bv=%q bvid=%q mo=%q ua=%q", ok, p.bv, p.bvid, p.mo, p.ua)
	}
	p, ok = r.parse(head + " bv= bvid= mo= ua=curl/8.0")
	if !ok || p.bv != "" || p.bvid != "" || p.ua != "curl/8.0" {
		t.Errorf("a line with an empty bvid=: ok=%v bv=%q bvid=%q ua=%q", ok, p.bv, p.bvid, p.ua)
	}
}

// TestPassCountsByThePluginsName: a line that names the pass the plugin let
// the request in on is counted and reported by that name, whatever the first
// _bv of the request was -- junk ahead of the pass, or nothing at all when the
// pass came in quotes -- and the daemon does not verify it again.  Before
// 0.1.58 the count went by the first _bv alone: a client that sent
// "_bv=x; _bv=<pass>" was counted for x, which verified for nobody, and the
// pass budget never heard of its passes.
func TestPassCountsByThePluginsName(t *testing.T) {
	r, d := passReader(t)
	asked := 0
	r.SetPassMatcher(func(value, ip, host string) string {
		asked++
		return ""
	})
	var heard []string
	r.SetPassObserver(func(p PassSeen) {
		heard = append(heard, p.IP+" "+p.Kind+" "+p.ID)
	})
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	const id = "0123456789abcdef"
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "x", id, "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "y", id, "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "", id, "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "", "fedcba9876543210", "captcha", true, now)
	if asked != 0 {
		t.Errorf("the matcher was asked %d times about lines that name their pass", asked)
	}
	want := []string{"203.0.113.9 pow " + id, "203.0.113.9 captcha fedcba9876543210"}
	if len(heard) != len(want) || heard[0] != want[0] || heard[1] != want[1] {
		t.Errorf("heard %q, want %q", heard, want)
	}
	r.flushOnce(true)
	if got, _ := readPassRow(t, d, "s1"); got.cookies != 2 || got.cnt != 4 {
		t.Errorf("cookies=%d cnt=%d, want the two passes the lines named and their four requests", got.cookies, got.cnt)
	}
}

// TestPassCountsDistinctCookiesAndPeak: an address's day counts the distinct
// passes it presented and the busiest hour of one of them, with the requests
// and the judged requests beside; what is not a verified pass is not counted;
// the row keeps the levels across flushes and a restart, and accumulates the
// deltas.
func TestPassCountsDistinctCookiesAndPeak(t *testing.T) {
	r, d := passReader(t)
	// A day well in the past: the flush sweeps the hourly counters by the
	// wall clock, and the bucket of a past day stays as long as it has
	// something to write (the deltas below arrive before any flush that
	// could drop it clean).
	now := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	const a, b = "1785943030.pow2.aaaa.0", "1785943031.pow2.bbbb.0"

	for i := 0; i < 3; i++ {
		r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", a, "", "pow", true, now)
	}
	// A static file on the same pass: counted in the whole, not judged, and
	// not the peak.
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", a, "", "pow", false, now)
	// A second pass, with another fingerprint.
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_b", "UA-B", b, "", "pow", true, now)
	// Not a verified pass: no kind, no cookie, no address.
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_c", "UA-C", a, "", "", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_c", "UA-C", "", "", "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "", "t13d_c", "UA-C", a, "", "pow", true, now)

	r.flushOnce(true)
	got, n := readPassRow(t, d, "s1")
	if n != 1 {
		t.Fatalf("%d rows for the day, want 1", n)
	}
	want := passRow{cookies: 2, ja4s: 2, cnt: 5, judged: 4, peak: 3, ja4: "t13d_b", ua: "UA-B"}
	if got != want {
		t.Fatalf("after the first flush: %+v, want %+v", got, want)
	}

	// The next hour: the first pass again, twice -- below the peak so far;
	// the deltas accumulate and the levels hold.
	later := now.Add(time.Hour)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", a, "", "pow", true, later)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", a, "", "pow", true, later)
	r.flushOnce(true)
	got, _ = readPassRow(t, d, "s1")
	want = passRow{cookies: 2, ja4s: 2, cnt: 7, judged: 6, peak: 3, ja4: "t13d_a", ua: "UA-A"}
	if got != want {
		t.Fatalf("after the second flush: %+v, want %+v", got, want)
	}

	// A restart forgets the day's set: a fresh reader seeing one pass must
	// not lower the stored count, and its requests still add up.
	r2 := &Reader{d: d, cookieIPBuckets: map[cookieIPKey]*cookieIPBucket{}}
	r2.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", "1785943032.pow2.cccc.0", "", "pow", true, later)
	r2.flushOnce(true)
	got, _ = readPassRow(t, d, "s1")
	want = passRow{cookies: 2, ja4s: 2, cnt: 8, judged: 7, peak: 3, ja4: "t13d_a", ua: "UA-A"}
	if got != want {
		t.Fatalf("after a restart: %+v, want %+v", got, want)
	}
}

// TestPassBucketOfAPastDayIsDropped: once a past day's bucket has nothing
// left to write it leaves memory, and the passes it held leave the count
// that bounds them.
func TestPassBucketOfAPastDayIsDropped(t *testing.T) {
	r, _ := passReader(t)
	// The flush prunes the hourly counters by the clock, so the day under
	// test is today: its last hour, which the next flush -- an hour on, so
	// the day after -- then drops with the bucket.  (A fixed date passed
	// and failed this test the morning after it was written.)
	y, m, d := time.Now().UTC().Date()
	now := time.Date(y, m, d, 23, 50, 0, 0, time.UTC)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", "1785943030.pow2.aaaa.0", "", "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", "1785943031.pow2.bbbb.0", "", "pow", true, now)
	r.flushOnce(true)
	r.mu.Lock()
	if len(r.passBuckets) != 1 || r.passIDs != 2 {
		t.Fatalf("after the flush: %d buckets, %d passes held; want the day's bucket with its 2 passes", len(r.passBuckets), r.passIDs)
	}
	if len(r.passHours) != 2 {
		t.Fatalf("%d hourly counters, want one per pass in the hour", len(r.passHours))
	}
	// The next day's flush: the written bucket of the day before goes, and
	// the hourly counters of the past hour with it.
	entries := r.collectPassLocked(now.Add(time.Hour))
	if len(entries) != 0 || len(r.passBuckets) != 0 || r.passIDs != 0 {
		t.Errorf("the past day's bucket: %d entries, %d buckets, %d passes held; want none", len(entries), len(r.passBuckets), r.passIDs)
	}
	if len(r.passHours) != 0 {
		t.Errorf("%d hourly counters of a past hour survived the flush", len(r.passHours))
	}
	r.mu.Unlock()
}

// TestPassMatcherNamesThePass: with a matcher, the pass is the entry that
// verified -- two cookie values carrying the same entry among junk are one
// pass -- and a value the matcher cannot name is named by itself.
func TestPassMatcherNamesThePass(t *testing.T) {
	r, d := passReader(t)
	r.SetPassMatcher(func(value, ip, host string) string {
		if ip != "203.0.113.9" || host != "s1.example" {
			t.Errorf("the matcher was asked about ip=%q host=%q", ip, host)
		}
		switch value {
		case "A~junk1", "A~junk2", "A":
			return "A"
		case "B~A":
			return "B"
		}
		return ""
	})
	now := time.Date(2026, 10, 29, 10, 0, 0, 0, time.UTC)
	for _, v := range []string{"A~junk1", "A~junk2", "A", "B~A", "Z"} {
		r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", v, "", "pow", true, now)
	}
	r.flushOnce(true)
	got, _ := readPassRow(t, d, "s1")
	if got.cookies != 3 {
		t.Errorf("cookies = %d, want 3 (A, B and the unnamed Z)", got.cookies)
	}
	if got.peak != 3 {
		t.Errorf("peak = %d, want 3 (the three requests on A in the hour)", got.peak)
	}
}

// TestPassFlushPutsTheDeltasBackOnFailure: a flush that fails leaves the
// requests it carried for the next one, and the levels never left memory.
func TestPassFlushPutsTheDeltasBackOnFailure(t *testing.T) {
	r, d := passReader(t)
	now := time.Date(2026, 10, 29, 10, 0, 0, 0, time.UTC)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", "1785943030.pow2.aaaa.0", "", "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "UA-A", "1785943031.pow2.bbbb.0", "", "pow", true, now)
	if _, err := d.Exec(`DROP TABLE unmask_pass_ip_day`); err != nil {
		t.Fatal(err)
	}
	r.flushOnce(true)
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.passBuckets[passKey{day: now.Unix() / 86400, site: "s1", ip: "203.0.113.9"}]
	if b == nil {
		t.Fatal("the bucket is gone after the failed flush")
	}
	if b.cnt != 2 || b.judged != 2 || !b.dirty || len(b.ids) != 2 || b.peak != 1 {
		t.Errorf("after the failed flush: cnt=%d judged=%d dirty=%v passes=%d peak=%d; want the two requests back, dirty, levels kept",
			b.cnt, b.judged, b.dirty, len(b.ids), b.peak)
	}
}

// TestPassObserverHearsEachPassOnce: the observer is told of a pass the
// first time an address presents it in a day -- not again for the same
// pass, not for a value the matcher could not verify -- with the pass's
// name and the line's kind.
func TestPassObserverHearsEachPassOnce(t *testing.T) {
	r, _ := passReader(t)
	r.SetPassMatcher(func(value, ip, host string) string {
		if value == "junk" {
			return ""
		}
		return "id-" + value + "@" + ip
	})
	var heard []string
	r.SetPassObserver(func(p PassSeen) {
		heard = append(heard, p.IP+" "+p.JA4+" "+p.Site+" "+p.Kind+" "+p.ID)
	})
	now := time.Unix(1_761_700_000, 0)
	for i := 0; i < 3; i++ {
		r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "bvA", "", "pow", true, now)
	}
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "bvB", "", "captcha", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "junk", "", "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.10", "t13d_b", "ua", "bvA", "", "pow", false, now)
	// The next day, the same pass is news again.
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "bvA", "", "pow", true, now.Add(24*time.Hour))
	want := []string{
		"203.0.113.9 t13d_a s1 pow id-bvA@203.0.113.9",
		"203.0.113.9 t13d_a s1 captcha id-bvB@203.0.113.9",
		"203.0.113.10 t13d_b s1 pow id-bvA@203.0.113.10",
		"203.0.113.9 t13d_a s1 pow id-bvA@203.0.113.9",
	}
	if len(heard) != len(want) {
		t.Fatalf("heard %d reports, want %d: %q", len(heard), len(want), heard)
	}
	for i := range want {
		if heard[i] != want[i] {
			t.Errorf("report %d = %q, want %q", i, heard[i], want[i])
		}
	}
}

// setPassBounds lowers the table's two bounds for one test.  No test of the
// package runs in parallel, so the change is seen by this test alone.
func setPassBounds(t *testing.T, buckets, ids int) {
	t.Helper()
	pb, pi := passBucketsMax, passIDsMax
	passBucketsMax, passIDsMax = buckets, ids
	t.Cleanup(func() { passBucketsMax, passIDsMax = pb, pi })
}

// TestPassObserverHearsAPassPastTheBucketBound: with the table at its bound
// of addresses, a verified pass from an address without a bucket is still
// reported -- on every line that carries it, since the table cannot remember
// it -- and is not counted in the statistics.  Before, the table's bound was
// also the pass budget's: once it was full the budget heard nothing of a new
// address from the log for the rest of the day.
func TestPassObserverHearsAPassPastTheBucketBound(t *testing.T) {
	setPassBounds(t, 1, 100)
	r, d := passReader(t)
	var heard []string
	r.SetPassObserver(func(p PassSeen) {
		heard = append(heard, p.IP+" "+p.Kind+" "+p.ID)
	})
	now := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "", "0000000000000001", "pow", true, now)
	// The table is full: the next address has no bucket and gets none.
	r.bumpPassAt("s1", "s1.example", "203.0.113.10", "t13d_b", "ua", "", "0000000000000002", "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.10", "t13d_b", "ua", "", "0000000000000002", "pow", true, now)
	// A value that verified for nobody is not reported, room or not.
	r.bumpPassAt("s1", "s1.example", "203.0.113.10", "t13d_b", "ua", "junk", "", "pow", true, now)
	want := []string{
		"203.0.113.9 pow 0000000000000001",
		"203.0.113.10 pow 0000000000000002",
		"203.0.113.10 pow 0000000000000002",
	}
	if len(heard) != len(want) {
		t.Fatalf("heard %q, want %q", heard, want)
	}
	for i := range want {
		if heard[i] != want[i] {
			t.Errorf("report %d = %q, want %q", i, heard[i], want[i])
		}
	}
	r.flushOnce(true)
	got, n := readPassRow(t, d, "s1")
	if n != 1 || got.cookies != 1 || got.cnt != 1 {
		t.Errorf("%d rows, cookies=%d cnt=%d; want only the first address's row, with its one pass and request", n, got.cookies, got.cnt)
	}
}

// TestPassObserverHearsAPassPastThePassBound: with the table holding its
// bound of passes, a new verified pass from an address that has a bucket is
// still reported, and is not counted among the address's passes.
func TestPassObserverHearsAPassPastThePassBound(t *testing.T) {
	setPassBounds(t, 100, 1)
	r, d := passReader(t)
	var heard []string
	r.SetPassObserver(func(p PassSeen) {
		heard = append(heard, p.IP+" "+p.Kind+" "+p.ID)
	})
	now := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "", "0000000000000001", "pow", true, now)
	// The pass the table holds is not news again.
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "", "0000000000000001", "pow", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "", "0000000000000002", "captcha", true, now)
	r.bumpPassAt("s1", "s1.example", "203.0.113.9", "t13d_a", "ua", "junk", "", "pow", true, now)
	want := []string{
		"203.0.113.9 pow 0000000000000001",
		"203.0.113.9 captcha 0000000000000002",
	}
	if len(heard) != len(want) {
		t.Fatalf("heard %q, want %q", heard, want)
	}
	for i := range want {
		if heard[i] != want[i] {
			t.Errorf("report %d = %q, want %q", i, heard[i], want[i])
		}
	}
	r.flushOnce(true)
	if got, _ := readPassRow(t, d, "s1"); got.cookies != 1 || got.cnt != 4 {
		t.Errorf("cookies=%d cnt=%d; want the one pass the table held and all four requests", got.cookies, got.cnt)
	}
}

// The observer is told what the line's request said of where it came from:
// a browser that moves on from the challenge page says a page sent it (a
// Sec-Fetch-Site of a document's request, a Referer, an Origin), and a
// program says nothing -- or says "none", as one dressed as a browser does
// with every request, which is no word of a page.
func TestPassObserverHearsWhatTheLineSaid(t *testing.T) {
	for _, c := range []struct {
		sfs, rh string
		og      bool
		want    bool
	}{
		{"", "", false, false},
		{"none", "", false, false},
		{"same-origin", "", false, true},
		{"same-site", "", false, true},
		{"cross-site", "", false, true},
		{"", "shop.example", false, true},
		{"none", "shop.example", false, true},
		{"", "", true, true},
	} {
		if got := saidByPage(c.sfs, c.rh, c.og); got != c.want {
			t.Errorf("saidByPage(%q, %q, %v) = %v, want %v", c.sfs, c.rh, c.og, got, c.want)
		}
	}

	// Through the reader, off whole lines: each a first sight of its pass.
	r := Start("", handoverDB(t))
	defer r.Close()
	heard := map[string]bool{}
	r.SetPassObserver(func(p PassSeen) { heard[p.ID] = p.Said })
	line := func(id int, sfs, rh, og string) string {
		return fmt.Sprintf("%d.000 site=shop.example kind=pow fc=0 hp=0 ip=203.0.113.9 ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri= bp=0 scheme=https cr=- pv=0 sb=0 sfs=%s sfd=document rh=%s bv=1785943030.pow2.1a.0 bvid=%016x mo= mc= why=cookie lp= st=200 bx=0 og=%s ua=Mozilla/5.0",
			time.Now().Unix(), sfs, rh, id, og)
	}
	r.onLine(line(1, "same-origin", "", ""))
	r.onLine(line(2, "none", "", ""))
	r.onLine(line(3, "", "", ""))
	r.onLine(line(4, "", "shop.example", ""))
	r.onLine(line(5, "", "", "1"))
	want := map[string]bool{
		"0000000000000001": true, "0000000000000002": false, "0000000000000003": false,
		"0000000000000004": true, "0000000000000005": true,
	}
	if len(heard) != len(want) {
		t.Fatalf("heard of %d passes, want %d: %v", len(heard), len(want), heard)
	}
	for id, said := range want {
		if got, ok := heard[id]; !ok || got != said {
			t.Errorf("pass %s: heard=%v said=%v, want said=%v", id, ok, got, said)
		}
	}
}
