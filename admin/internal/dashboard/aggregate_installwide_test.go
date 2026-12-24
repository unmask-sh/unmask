package dashboard

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

func iwTestDB(t *testing.T) *db.DB {
	t.Helper()
	tmp, _ := os.MkdirTemp("", "iwtest-*")
	t.Cleanup(func() { os.RemoveAll(tmp) })
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(tmp, "t.db")})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.Migrate(d); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return d
}

// TestDailyPassByDay_RollupMatchesLiveScan seeds per-minute cookie counts across
// several sites, spanning rolled (>= trafficSettleHours old) and live (< 1h old)
// minutes, and asserts DailyPassByDay's default (site="") view reproduces a
// direct all-site, per-UTC-day sum — before the rollup (all live), after the
// rollup (install-wide hourly + live tail), and after deleting the raw rows for
// the settled hours (settled days must then be served entirely from
// unmask_aggregate_hourly). The install-wide rollup sums across sites, so the
// default view must equal the sum of every site's minute counts.
func TestDailyPassByDay_RollupMatchesLiveScan(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	nowMin := time.Now().Unix() / 60

	// (minutesAgo, site, {kind: cnt}). minutesAgo >= 120 rolls up; < 60 is the
	// live tail. Two sites share old minutes so the install-wide sum is exercised.
	type seed struct {
		minutesAgo int64
		site       string
		kinds      map[string]int
	}
	seeds := []seed{
		{4000, "s1", map[string]int{"total": 100, "captcha": 10, "pow": 20, "challenge_served": 5, "part_refused": 7}},
		{4000, "s2", map[string]int{"total": 50, "captcha": 5}},
		{2600, "s1", map[string]int{"total": 30, "challenge_served": 3}},
		{200, "s1", map[string]int{"total": 40, "captcha": 4, "pow": 8, "challenge_served": 2}},
		{30, "s2", map[string]int{"total": 25, "pow": 5, "challenge_served": 1, "part_refused": 2}}, // live tail
		{3, "s1", map[string]int{"total": 15, "captcha": 2}},                                        // live tail
	}

	type cacc struct{ total, bv, bp, fc, parts int }
	ref := map[string]*cacc{}
	for _, s := range seeds {
		bm := nowMin - s.minutesAgo
		for k, c := range s.kinds {
			if _, err := d.ExecContext(ctx,
				`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?,?,?,?)`,
				bm, s.site, k, c); err != nil {
				t.Fatalf("insert: %v", err)
			}
		}
		date := time.Unix(bm*60, 0).UTC().Format("2006-01-02")
		a := ref[date]
		if a == nil {
			a = &cacc{}
			ref[date] = a
		}
		a.total += s.kinds["total"]
		a.bv += s.kinds["captcha"]
		a.bp += s.kinds["pow"]
		a.fc += s.kinds["challenge_served"]
		a.parts += s.kinds["part_refused"]
	}

	assertMatch := func(label string) {
		t.Helper()
		daily, totals, err := DailyPassByDay(ctx, d, "", nil, 30, time.UTC)
		if err != nil {
			t.Fatalf("%s: DailyPassByDay: %v", label, err)
		}
		gotTotal := map[string]int{}
		for _, tot := range totals {
			gotTotal[tot.Date] = tot.Req
		}
		gotKind := map[string]map[int]int{}
		for _, b := range daily {
			if gotKind[b.Date] == nil {
				gotKind[b.Date] = map[int]int{}
			}
			gotKind[b.Date][b.Kind] = b.Req
		}
		if len(gotTotal) != len(ref) {
			t.Fatalf("%s: day count = %d, want %d", label, len(gotTotal), len(ref))
		}
		for date, a := range ref {
			notPass := a.fc
			white := a.total - a.bv - a.bp - a.fc - a.parts
			if white < 0 {
				white = 0
			}
			if gotTotal[date] != a.total {
				t.Errorf("%s: %s total = %d, want %d", label, date, gotTotal[date], a.total)
			}
			want := map[int]int{}
			if white > 0 {
				want[KindWhitePass] = white
			}
			if a.bv > 0 {
				want[KindCaptchaPass] = a.bv
			}
			if a.bp > 0 {
				want[KindPoWPass] = a.bp
			}
			if notPass > 0 {
				want[KindNotPass] = notPass
			}
			if a.parts > 0 {
				want[KindPartRefused] = a.parts
			}
			for k, v := range want {
				if gotKind[date][k] != v {
					t.Errorf("%s: %s kind %d = %d, want %d", label, date, k, gotKind[date][k], v)
				}
			}
			if len(gotKind[date]) != len(want) {
				t.Errorf("%s: %s kind buckets = %v, want %v", label, date, gotKind[date], want)
			}
		}
	}

	// 1) cursor=-1 -> entirely live. Must already match.
	assertMatch("pre-rollup (all live)")

	// 2) roll up; the install-wide cursor advances and hkCookiePass rows appear.
	if err := RollupInstallWideHourly(ctx, d); err != nil {
		t.Fatalf("rollup: %v", err)
	}
	cur, err := stateCursor(ctx, d, installWideState)
	if err != nil {
		t.Fatalf("cursor: %v", err)
	}
	if cur < 0 {
		t.Fatalf("cursor did not advance (still -1)")
	}
	var ckRows int
	if err := d.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM unmask_aggregate_hourly WHERE bucket_kind=?`, hkCookiePass).Scan(&ckRows); err != nil {
		t.Fatalf("count ckph: %v", err)
	}
	if ckRows == 0 {
		t.Fatalf("no hkCookiePass rows after rollup")
	}
	assertMatch("post-rollup (rollup + live tail)")

	// 3) delete raw rows for the settled hours: settled days must now be served
	//    from the hourly rollup alone.
	if _, err := d.ExecContext(ctx,
		`DELETE FROM unmask_cookie_minute WHERE bucket_min < ?`, (cur+1)*60); err != nil {
		t.Fatalf("delete raw: %v", err)
	}
	assertMatch("post-delete (settled days from rollup only)")
}

// TestRollupInstallWide_MultiSiteUnionAndPerSite verifies the install-wide IP
// sketch is the union across every site (the site="" view), while a site-scoped
// view still reports that site's own distinct IPs — both after the raw
// per-minute rows are deleted so each is served purely from its rollup.
func TestRollupInstallWide_MultiSiteUnionAndPerSite(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	nowMin := time.Now().Unix() / 60
	bm := nowMin - 3000 // settled

	insert := func(site string, ips []string) {
		var s hll
		for _, ip := range ips {
			s.add([]byte(ip))
		}
		if _, err := d.ExecContext(ctx,
			`INSERT INTO unmask_traffic_hll (bucket_min, site, kind, sketch) VALUES (?,?,?,?)`,
			bm, site, "ip", s[:]); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	s1IPs := []string{"a", "b", "c"}
	s2IPs := []string{"c", "d"} // overlaps 'c'
	insert("s1", s1IPs)
	insert("s2", s2IPs)

	// Reference estimates: same register math the read path uses.
	var refUnion, refS1 hll
	for _, ip := range append(append([]string{}, s1IPs...), s2IPs...) {
		refUnion.add([]byte(ip))
	}
	for _, ip := range s1IPs {
		refS1.add([]byte(ip))
	}

	// Drive both rollups, then delete the raw rows so each view is served purely
	// from its rollup (install-wide for site="", per-site for site="s1").
	if err := RollupInstallWideHourly(ctx, d); err != nil {
		t.Fatalf("install-wide rollup: %v", err)
	}
	if err := RollupTrafficHLL(ctx, d); err != nil {
		t.Fatalf("per-site rollup: %v", err)
	}
	cur, _ := stateCursor(ctx, d, installWideState)
	if _, err := d.ExecContext(ctx,
		`DELETE FROM unmask_traffic_hll WHERE bucket_min < ?`, (cur+1)*60); err != nil {
		t.Fatalf("delete raw: %v", err)
	}

	uniqOn := func(site string) int64 {
		got, err := DailyUniqueIPs(ctx, d, site, 30, time.UTC)
		if err != nil {
			t.Fatalf("DailyUniqueIPs(%q): %v", site, err)
		}
		var sum int64
		for _, r := range got {
			sum += r.UniqIPs
		}
		return sum
	}
	if got, want := uniqOn(""), int64(refUnion.estimate()); got != want {
		t.Errorf("install-wide uniq = %d, want union %d", got, want)
	}
	if got, want := uniqOn("s1"), int64(refS1.estimate()); got != want {
		t.Errorf("per-site s1 uniq = %d, want %d", got, want)
	}
}

// TestDailyPassByCountry_RollupMatchesLiveScan seeds per-site, per-country
// hourly counts spanning settled and live hours and asserts DailyPassByCountry's
// default (site="") view reproduces a direct all-site, per-(UTC-day, country)
// sum — before the rollup (all live), after (install-wide hourly + live tail),
// and after deleting the raw settled rows (settled served from hkCountryPass).
func TestDailyPassByCountry_RollupMatchesLiveScan(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	nowHour := time.Now().Unix() / 3600

	type seed struct {
		hoursAgo int64
		site     string
		country  string
		kinds    map[string]int
	}
	seeds := []seed{
		{100, "s1", "US", map[string]int{"total": 100, "captcha": 10, "pow": 20, "challenge_served": 5, "part_refused": 7}},
		{100, "s2", "US", map[string]int{"total": 50, "captcha": 5}},          // same hour+country, other site -> summed
		{100, "s1", "JP", map[string]int{"total": 30, "challenge_served": 3}}, // same hour, other country
		{60, "s1", "US", map[string]int{"total": 40, "pow": 8}},
		{60, "s1", "", map[string]int{"total": 12}},                                                      // unresolved country
		{1, "s2", "DE", map[string]int{"total": 25, "pow": 5, "challenge_served": 1, "part_refused": 2}}, // live tail
	}

	type cacc struct{ total, bv, bp, fc, parts int }
	ref := map[[2]string]*cacc{} // key {date, country}
	for _, s := range seeds {
		bh := nowHour - s.hoursAgo
		for k, c := range s.kinds {
			if _, err := d.ExecContext(ctx,
				`INSERT INTO unmask_traffic_country_hourly (bucket_hour, site, country, kind, cnt) VALUES (?,?,?,?,?)`,
				bh, s.site, s.country, k, c); err != nil {
				t.Fatalf("insert: %v", err)
			}
		}
		date := time.Unix(bh*3600, 0).UTC().Format("2006-01-02")
		key := [2]string{date, s.country}
		a := ref[key]
		if a == nil {
			a = &cacc{}
			ref[key] = a
		}
		a.total += s.kinds["total"]
		a.bv += s.kinds["captcha"]
		a.bp += s.kinds["pow"]
		a.fc += s.kinds["challenge_served"]
		a.parts += s.kinds["part_refused"]
	}

	assertMatch := func(label string) {
		t.Helper()
		got, err := DailyPassByCountry(ctx, d, "", 30, time.UTC)
		if err != nil {
			t.Fatalf("%s: DailyPassByCountry: %v", label, err)
		}
		gotKind := map[[2]string]map[int]int{}
		for _, b := range got {
			key := [2]string{b.Date, b.Country}
			if gotKind[key] == nil {
				gotKind[key] = map[int]int{}
			}
			gotKind[key][b.Kind] = b.Req
		}
		for key, a := range ref {
			notPass := a.fc
			white := a.total - a.bv - a.bp - a.fc - a.parts
			if white < 0 {
				white = 0
			}
			want := map[int]int{}
			if white > 0 {
				want[KindWhitePass] = white
			}
			if a.bv > 0 {
				want[KindCaptchaPass] = a.bv
			}
			if a.bp > 0 {
				want[KindPoWPass] = a.bp
			}
			if notPass > 0 {
				want[KindNotPass] = notPass
			}
			if a.parts > 0 {
				want[KindPartRefused] = a.parts
			}
			for k, v := range want {
				if gotKind[key][k] != v {
					t.Errorf("%s: %v kind %d = %d, want %d", label, key, k, gotKind[key][k], v)
				}
			}
			if len(gotKind[key]) != len(want) {
				t.Errorf("%s: %v buckets = %v, want %v", label, key, gotKind[key], want)
			}
		}
		if len(gotKind) != len(ref) {
			t.Errorf("%s: (date,country) count = %d, want %d", label, len(gotKind), len(ref))
		}
	}

	assertMatch("pre-rollup (all live)")

	if err := RollupInstallWideCountry(ctx, d); err != nil {
		t.Fatalf("rollup: %v", err)
	}
	cur, err := stateCursor(ctx, d, installWideCountryState)
	if err != nil || cur < 0 {
		t.Fatalf("cursor did not advance: cur=%d err=%v", cur, err)
	}
	var ccphRows int
	if err := d.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM unmask_aggregate_hourly WHERE bucket_kind=?`, hkCountryPass).Scan(&ccphRows); err != nil {
		t.Fatalf("count ccph: %v", err)
	}
	if ccphRows == 0 {
		t.Fatalf("no hkCountryPass rows after rollup")
	}
	assertMatch("post-rollup (rollup + live tail)")

	if _, err := d.ExecContext(ctx,
		`DELETE FROM unmask_traffic_country_hourly WHERE bucket_hour <= ?`, cur); err != nil {
		t.Fatalf("delete raw: %v", err)
	}
	assertMatch("post-delete (settled from rollup only)")
}

// TestTrafficUniqueAgg_MatchesLiveScan seeds ip/ipc/ipp sketches across sites,
// spanning settled and live minutes, and asserts the overview's install-wide
// non-human-% figures (total, blocked) match a direct all-site union — before
// the rollups (all live), after them, and after the raw settled rows are
// deleted (settled served from the rollup alone).
func TestTrafficUniqueAgg_MatchesLiveScan(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	nowMin := time.Now().Unix() / 60
	ins := func(site string, minutesAgo int64, kind string, ips ...string) {
		var s hll
		for _, ip := range ips {
			s.add([]byte(ip))
		}
		if _, err := d.ExecContext(ctx,
			`INSERT INTO unmask_traffic_hll (bucket_min, site, kind, sketch) VALUES (?,?,?,?)`,
			nowMin-minutesAgo, site, kind, s[:]); err != nil {
			t.Fatal(err)
		}
	}
	// Settled (>2h) rows on two sites + a live (<1h) row.
	ins("s1", 3000, "ip", "a", "b")
	ins("s1", 3000, "ipc", "c")
	ins("s2", 3000, "ip", "c", "d")
	ins("s2", 3000, "ipc", "d")
	ins("s1", 30, "ip", "e")
	ins("s1", 30, "ipc", "e")
	ins("s1", 30, "ipp", "e")

	// Reference: all-site union per kind, same register math the read path uses.
	var refIP, refIPC, refIPP hll
	for _, ip := range []string{"a", "b", "c", "d", "e"} {
		refIP.add([]byte(ip))
	}
	for _, ip := range []string{"c", "d", "e"} {
		refIPC.add([]byte(ip))
	}
	refIPP.add([]byte("e"))
	wantTotal := refIP.estimate()
	var refUnion hll
	refUnion.merge(&refIPC)
	refUnion.merge(&refIPP)
	wantBlocked := refUnion.estimate() - refIPP.estimate()

	check := func(label string) {
		t.Helper()
		total, blocked, ok, err := TrafficUniqueAgg(ctx, d, 60*24*30)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if !ok {
			t.Fatalf("%s: ok=false", label)
		}
		if total != wantTotal {
			t.Errorf("%s: total=%d want %d", label, total, wantTotal)
		}
		if blocked != wantBlocked {
			t.Errorf("%s: blocked=%d want %d", label, blocked, wantBlocked)
		}
	}

	check("pre-rollup (all live)")

	if err := RollupInstallWideHourly(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := RollupInstallWideBlocked(ctx, d); err != nil {
		t.Fatal(err)
	}
	var blkRows int
	if err := d.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM unmask_aggregate_hll WHERE bucket_kind=?`, hkTrafficBlockedAll).Scan(&blkRows); err != nil {
		t.Fatal(err)
	}
	if blkRows == 0 {
		t.Fatalf("no hkTrafficBlockedAll rows after rollup")
	}
	check("post-rollup (rollup + live tail)")

	curIP, _ := stateCursor(ctx, d, installWideState)
	curBl, _ := stateCursor(ctx, d, installWideBlockedState)
	cur := curIP
	if curBl < cur {
		cur = curBl
	}
	if _, err := d.ExecContext(ctx, `DELETE FROM unmask_traffic_hll WHERE bucket_min < ?`, (cur+1)*60); err != nil {
		t.Fatal(err)
	}
	check("post-delete (settled from rollup only)")
}

// TestRollupInstallWide_Idempotent verifies a second install-wide pass neither
// advances behind the first nor changes the reported values (crash-replay safe).
func TestRollupInstallWide_Idempotent(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	nowMin := time.Now().Unix() / 60

	var s hll
	for i := 0; i < 40; i++ {
		s.add([]byte(fmt.Sprintf("7.7.7.%d", i)))
	}
	if _, err := d.ExecContext(ctx,
		`INSERT INTO unmask_traffic_hll (bucket_min, site, kind, sketch) VALUES (?,?,?,?)`,
		nowMin-3000, "s1", "ip", s[:]); err != nil {
		t.Fatalf("insert hll: %v", err)
	}
	if _, err := d.ExecContext(ctx,
		`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?,?,?,?)`,
		nowMin-3000, "s1", "total", 99); err != nil {
		t.Fatalf("insert cookie: %v", err)
	}

	if err := RollupInstallWideHourly(ctx, d); err != nil {
		t.Fatalf("rollup 1: %v", err)
	}
	uniq1 := 0
	if got, err := DailyUniqueIPs(ctx, d, "", 30, time.UTC); err == nil {
		for _, r := range got {
			uniq1 += int(r.UniqIPs)
		}
	} else {
		t.Fatalf("read1: %v", err)
	}
	_, tot1, err := DailyPassByDay(ctx, d, "", nil, 30, time.UTC)
	if err != nil {
		t.Fatalf("pass1: %v", err)
	}
	cur1, _ := stateCursor(ctx, d, installWideState)

	if err := RollupInstallWideHourly(ctx, d); err != nil {
		t.Fatalf("rollup 2: %v", err)
	}
	uniq2 := 0
	if got, err := DailyUniqueIPs(ctx, d, "", 30, time.UTC); err == nil {
		for _, r := range got {
			uniq2 += int(r.UniqIPs)
		}
	} else {
		t.Fatalf("read2: %v", err)
	}
	_, tot2, err := DailyPassByDay(ctx, d, "", nil, 30, time.UTC)
	if err != nil {
		t.Fatalf("pass2: %v", err)
	}
	cur2, _ := stateCursor(ctx, d, installWideState)

	if cur2 < cur1 {
		t.Fatalf("cursor regressed: %d -> %d", cur1, cur2)
	}
	if uniq1 != uniq2 {
		t.Fatalf("uniq changed across passes: %d -> %d", uniq1, uniq2)
	}
	if len(tot1) != len(tot2) || (len(tot1) == 1 && tot1[0].Req != tot2[0].Req) {
		t.Fatalf("totals changed across passes: %+v -> %+v", tot1, tot2)
	}
}
