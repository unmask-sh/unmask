package advisor

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// insertPass is the row of an address that came on a pass, days ago.
func insertPass(t *testing.T, d *db.DB, ip, ja4, ua string, days int) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO unmask_pass_ip_day (bucket_day, site, ip, cookies, ja4s, ja4, cnt, judged, peak_hour, ua)
		VALUES (?, 'default', ?, 1, 1, ?, 5, 5, 3, ?)`, time.Now().Unix()/86400-int64(days), events.PackIP(ip), ja4, ua); err != nil {
		t.Fatal(err)
	}
}

// insertLet is the row of an address let through without a challenge, hours
// ago, on the ground reason and what it matched.
func insertLet(t *testing.T, d *db.DB, ip, ja4, reason, detail string, hours int) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO unmask_let_ip_hourly (bucket_hour, site, reason, detail, ip, cnt, ja4, ua, path)
		VALUES (?, 'default', ?, ?, ?, 9, ?, 'x', '/')`, time.Now().Unix()/3600-int64(hours), reason, detail, events.PackIP(ip), ja4); err != nil {
		t.Fatal(err)
	}
}

// The collateral of a fingerprint ban: how many addresses got through the
// challenge with it lately, graded none / some / block.
func TestJA4Collateral(t *testing.T) {
	d := newTestDB(t)
	// A herd that never passes: three addresses, serves only.
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		insertEvent(t, d, ip, "t13d_herd", "serve", "curl/8", "")
	}
	// A shared browser fingerprint: real visitors pass with it.
	for i, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		insertEvent(t, d, ip, "t13d_browser", "serve", "Mozilla/5.0 (iPhone)", "")
		if i < 2 {
			insertEvent(t, d, ip, "t13d_browser", "bv_pow_only", "Mozilla/5.0 (iPhone)", "")
		}
	}
	herd, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, "t13d_herd")
	if err != nil {
		t.Fatal(err)
	}
	if herd.IPs != 3 || herd.PassIPs != 0 || herd.Level != "none" || len(herd.PassUAs) != 0 {
		t.Errorf("herd: %+v", herd)
	}
	br, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, "t13d_browser")
	if err != nil {
		t.Fatal(err)
	}
	if br.IPs != 3 || br.PassIPs != 2 || br.Level != "some" || len(br.PassUAs) != 1 || br.PassUAs[0] != "Mozilla/5.0 (iPhone)" {
		t.Errorf("browser: %+v", br)
	}
	// Enough passers and a ban is refused outright.
	for i := 10; i < 10+collateralAckMax; i++ {
		insertEvent(t, d, "198.51.100."+itoa(i), "t13d_common", "bv_captcha_only", "Mozilla/5.0", "")
	}
	common, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, "t13d_common")
	if err != nil {
		t.Fatal(err)
	}
	if common.PassIPs != collateralAckMax || common.Level != "block" {
		t.Errorf("common: %+v", common)
	}
	if unknown, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, "t13d_nobody"); err != nil || unknown.Level != "none" || unknown.IPs != 0 {
		t.Errorf("unknown fingerprint: %+v %v", unknown, err)
	}
}

// The passers are who solved the challenge and who came on a pass, over as
// many days as a pass can last: a visitor whose solve is older than the raw
// events is in the passes' own table, and one in both is one address.
func TestCollateralCountsThePassHolders(t *testing.T) {
	d := newTestDB(t)
	const fp = "t13d_holder"
	insertEvent(t, d, "198.51.100.1", fp, "bv_pow_only", "Mozilla/5.0 (solved)", "")
	insertPass(t, d, "198.51.100.1", fp, "Mozilla/5.0 (solved)", 0)
	insertPass(t, d, "198.51.100.2", fp, "Mozilla/5.0 (came back)", 0)
	insertPass(t, d, "198.51.100.2", fp, "Mozilla/5.0 (came back)", 11)
	insertPass(t, d, "2001:db8::7", fp, "Mozilla/5.0 (came back)", 12)
	insertPass(t, d, "198.51.100.3", "t13d_other", "Mozilla/5.0", 1)
	insertPass(t, d, "198.51.100.4", fp, "Mozilla/5.0 (long ago)", 40)
	c, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, fp)
	if err != nil {
		t.Fatal(err)
	}
	if c.PassIPs != 3 || c.Days != 14 || c.Level != "some" {
		t.Errorf("passers %d over %d days, level %q; want 3 over 14, some", c.PassIPs, c.Days, c.Level)
	}
	if got := strings.Join(c.PassUAs, " | "); got != "Mozilla/5.0 (solved) | Mozilla/5.0 (came back)" {
		t.Errorf("the passers' user agents: %s", got)
	}
	// A site whose passes last a day looks back a week: the visitor who comes
	// every Monday is a visitor.
	short := settings.ChallengeConfig{Default: settings.ChallengeValues{PowCookieValidSeconds: 86400, CaptchaCookieValidSeconds: 3600}}
	if c, err := JA4Collateral(context.Background(), d, short, fp); err != nil || c.Days != 7 || c.PassIPs != 2 {
		t.Errorf("with day-long passes: %d passers over %d days (%v), want 2 over 7", c.PassIPs, c.Days, err)
	}
}

// The window is the longest pass of any site, inside what is kept.
func TestCollateralWindowIsTheLongestPass(t *testing.T) {
	const day = 86400
	pow := func(n int) settings.ChallengeValues { return settings.ChallengeValues{PowCookieValidSeconds: n} }
	short := settings.ChallengeValues{PowCookieValidSeconds: 1 * day, CaptchaCookieValidSeconds: 1 * day}
	for _, c := range []struct {
		name string
		ch   settings.ChallengeConfig
		want int
	}{
		{"the defaults: the CAPTCHA's pass", settings.ChallengeConfig{}, 14},
		{"short passes: a week all the same", settings.ChallengeConfig{Default: short}, 7},
		{"a part of a day is a day", settings.ChallengeConfig{Default: settings.ChallengeValues{PowCookieValidSeconds: 9*day + 1, CaptchaCookieValidSeconds: day}}, 10},
		{"one site's are longer", settings.ChallengeConfig{Default: short, Sites: map[string]settings.ChallengeValues{"shop.example": pow(10 * day)}}, 10},
		{"a site record that is turned off", settings.ChallengeConfig{Default: short, Sites: map[string]settings.ChallengeValues{"shop.example": {Disabled: true, PowCookieValidSeconds: 10 * day}}}, 7},
		{"longer than the passes are kept for", settings.ChallengeConfig{Default: pow(90 * day)}, 15},
	} {
		if got := collateralWindow(c.ch); got != c.want {
			t.Errorf("%s: %d days, want %d", c.name, got, c.want)
		}
	}
}

// A ban on a fingerprint comes before everything that lets a request pass, so
// whoever passes without a challenge is caught too -- and has no event to be
// found by.  Not counted: a file any client fetches, and a request judged a
// challenge that nothing had exempted.  Nor an answer from a location without
// protect.inc, the images of many a site, which the dialog names beside.  A
// site in monitor mode exempts nobody either, and lets everybody through: who
// comes there is told by itself, and to be acknowledged.
func TestCollateralNamesWhoIsLetThrough(t *testing.T) {
	d := newTestDB(t)
	for i, c := range []struct {
		name           string
		reason, detail string
		hours          int
		caught         bool
	}{
		{"a crawler on its range", nginxlog.LetIP, "google-common", 1, true},
		{"an address of the operator's", nginxlog.LetIP, "list:payment webhook", 100, true},
		{"a crawler by its name", nginxlog.LetName, "ExampleBot", 1, true},
		{"a link preview", nginxlog.LetPreview, "ExampleBot", 1, true},
		{"a path of the operator's", nginxlog.LetPath, "list:partner API", 1, true},
		{"a health check", nginxlog.LetPath, "health", 1, true},
		{"a verified signature", nginxlog.LetSigned, "", 1, true},
		{"a site that lets everyone pass", nginxlog.LetGlobal, "", 1, true},
		{"robots.txt", nginxlog.LetPath, "static-assets", 1, false},
		{"a browser's own files", nginxlog.LetPath, "browser-metadata", 1, false},
		{"monitor mode", nginxlog.LetWatch, "", 1, false},
		{"monitor mode, last month", nginxlog.LetWatch, "", 30 * 24, false},
		{"the daemon was down", nginxlog.LetDown, "", 1, false},
		{"nginx answered first", nginxlog.LetAhead, "", 1, false},
		{"no ground", nginxlog.LetNone, "", 1, false},
		{"a location without the gate", nginxlog.LetNoGate, "", 1, false},
		{"a crawler, last month", nginxlog.LetIP, "google-common", 30 * 24, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fp := fmt.Sprintf("t13d_let%d", i)
			insertEvent(t, d, "203.0.113.1", fp, "serve", "curl/8", "") // the target: challenged, never through
			for _, ip := range []string{"198.51.100.7", "198.51.100.8"} {
				insertLet(t, d, ip, fp, c.reason, c.detail, c.hours)
				insertLet(t, d, ip, fp, c.reason, c.detail, c.hours+1)
			}
			insertLet(t, d, "198.51.100.9", "t13d_other", c.reason, c.detail, c.hours)
			got, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, fp)
			if err != nil {
				t.Fatal(err)
			}
			if !c.caught {
				watched, level := 0, "none"
				if c.reason == nginxlog.LetWatch && c.hours < 24 {
					watched, level = 2, "some"
				}
				if len(got.Let) != 0 || got.Watched != watched || got.Level != level {
					t.Errorf("level %q with %+v and %d addresses in monitor mode, want %s and %d", got.Level, got.Let, got.Watched, level, watched)
				}
				if want := map[bool]int{true: 2}[c.reason == nginxlog.LetNoGate]; got.NoGate != want {
					t.Errorf("%d addresses at a location without the gate, want %d", got.NoGate, want)
				}
				return
			}
			if got.Level != "some" || len(got.Let) != 1 || got.Let[0] != (LetGroup{Reason: c.reason, Detail: c.detail, IPs: 2}) {
				t.Errorf("level %q with %+v, want some with the two addresses on this ground", got.Level, got.Let)
			}
		})
	}
}

// Today's Chrome: nobody on record with it yet, and a ban would stop every
// visitor on that browser.
func TestCollateralKnowsACurrentBrowser(t *testing.T) {
	d := newTestDB(t)
	const chrome = "t13d1516h2_8daaf6152771_cb7bf5808d99"
	insertEvent(t, d, "203.0.113.1", chrome, "serve", "HeadlessChrome", "")
	c, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, chrome)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Browser || c.PassIPs != 0 || c.Level != "some" {
		t.Errorf("a current browser's fingerprint: %+v", c)
	}
	// Enough passers refuse it whatever else holds.
	for i := 0; i < collateralAckMax; i++ {
		insertPass(t, d, "198.51.100."+itoa(i+1), chrome, "Mozilla/5.0", 1)
	}
	if c, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, chrome); err != nil || c.Level != "block" {
		t.Errorf("with %d passers: %+v %v", collateralAckMax, c, err)
	}
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}

// The consultation asks of every fingerprint candidate whom a ban would stop.
// It must agree with the single read the ban dialog makes, fingerprint by
// fingerprint.
func TestJA4CaughtManyMatchesSingle(t *testing.T) {
	d := newTestDB(t)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		insertEvent(t, d, ip, "t13d_herd", "serve", "curl/8", "")
	}
	for i, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		insertEvent(t, d, ip, "t13d_browser", "serve", "Mozilla/5.0 (iPhone)", "")
		if i < 2 {
			insertEvent(t, d, ip, "t13d_browser", "bv_pow_only", "Mozilla/5.0 (iPhone)", "")
		}
	}
	// The same address passing twice is one address.
	insertEvent(t, d, "198.51.100.1", "t13d_browser", "bv_captcha_only", "Mozilla/5.0 (iPhone)", "")
	insertPass(t, d, "198.51.100.1", "t13d_browser", "Mozilla/5.0 (iPhone)", 3)
	insertLet(t, d, "198.51.100.7", "t13d_herd", nginxlog.LetIP, "google-common", 1)
	insertLet(t, d, "198.51.100.8", "t13d_herd", nginxlog.LetPath, "static-assets", 1)
	insertLet(t, d, "198.51.100.8", "t13d_browser", nginxlog.LetName, "ExampleBot", 1)
	ja4s := []string{"t13d_herd", "t13d_browser", "t13d_nobody", "t13d_herd", ""}
	many, err := JA4CaughtMany(context.Background(), d, settings.ChallengeConfig{}, ja4s)
	if err != nil {
		t.Fatal(err)
	}
	if len(many) != 3 {
		t.Fatalf("want 3 fingerprints (duplicates and blanks dropped), got %d: %v", len(many), many)
	}
	for _, j := range []string{"t13d_herd", "t13d_browser", "t13d_nobody"} {
		one, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, j)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(many[j]) != fmt.Sprint(one.Caught) {
			t.Errorf("%s: %+v, the dialog says %+v", j, many[j], one.Caught)
		}
	}
	if many["t13d_browser"].PassIPs != 2 || many["t13d_herd"].PassIPs != 0 || many["t13d_nobody"].PassIPs != 0 {
		t.Errorf("passers: %+v", many)
	}
	if len(many["t13d_browser"].Let) != 1 || len(many["t13d_herd"].Let) != 1 || len(many["t13d_nobody"].Let) != 0 {
		t.Errorf("let through: %+v", many)
	}
	if empty, err := JA4CaughtMany(context.Background(), d, settings.ChallengeConfig{}, nil); err != nil || len(empty) != 0 {
		t.Errorf("no fingerprints: %v %v", empty, err)
	}
}

// The collateral reads are pinned to the fingerprint index (migration 0032).
// INDEXED BY is a requirement, not a hint: if the index is ever dropped from
// the schema the query fails outright rather than quietly walking the date
// index across the whole retention window, which is what this read cost
// before the index existed.
func TestCollateralUsesTheFingerprintIndex(t *testing.T) {
	d := newTestDB(t)
	var name string
	if err := d.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='idx_unmask_event_ja4_phase'`).Scan(&name); err != nil {
		t.Fatalf("migration 0032 must create the fingerprint index: %v", err)
	}
	insertEvent(t, d, "203.0.113.7", "t13d_idx", "serve", "curl/8", "")
	insertEvent(t, d, "203.0.113.7", "t13d_idx", "bv_pow_only", "curl/8", "")
	// Both readers must run against it -- the dialog's single read and the
	// consultation's grouped one.
	one, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, "t13d_idx")
	if err != nil {
		t.Fatal(err)
	}
	many, err := JA4CaughtMany(context.Background(), d, settings.ChallengeConfig{}, []string{"t13d_idx"})
	if err != nil {
		t.Fatal(err)
	}
	if one.PassIPs != 1 || many["t13d_idx"].PassIPs != 1 {
		t.Errorf("single %+v grouped %v", one, many)
	}
	// The planner actually picks it: EXPLAIN QUERY PLAN names the index.
	var id, parent, notused int
	var detail string
	rows, err := d.Query(`EXPLAIN QUERY PLAN SELECT COUNT(DISTINCT ip_address) FROM unmask_event INDEXED BY idx_unmask_event_ja4_phase
	    WHERE date_created > datetime('now','-7 days') AND ja4 = 't13d_idx' AND phase IN ('bv_pow_only')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := false
	for rows.Next() {
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "idx_unmask_event_ja4_phase") {
			seen = true
		}
	}
	if !seen {
		t.Error("the plan does not use the fingerprint index")
	}
}
