package nginxlog

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/hll"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestParseUA checks that the ua= field (last, space-containing) is extracted
// while the existing fields keep parsing — and that an old-format line with no
// ua= still parses.
func TestParseUA(t *testing.T) {
	r := &Reader{}

	withUA := `<134>1749000000.123 site=shop.example.com kind= fc=1 hp=0 ip=1.2.3.4 ` +
		`ja4=t13d1516h2 ua=Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)`
	p, ok := r.parse(withUA)
	if !ok {
		t.Fatal("parse failed on a line with ua=")
	}
	if p.site != "shop.example.com" || !p.fc || p.ip != "1.2.3.4" || p.ja4 != "t13d1516h2" {
		t.Errorf("fields wrong: %+v", p)
	}
	if !strings.Contains(p.ua, "Googlebot/2.1") || !strings.Contains(p.ua, "bot.html)") {
		t.Errorf("ua not fully captured: %q", p.ua)
	}

	// Old format (no ua=) still parses; ua is empty.
	old := `<134>1749000000.5 site=default kind=pow fc=0 hp=0 ip=2.3.4.5 ja4=t13d`
	p2, ok := r.parse(old)
	if !ok {
		t.Fatal("parse failed on an old-format line")
	}
	if p2.ua != "" || p2.kind != "pow" {
		t.Errorf("old line: ua=%q kind=%q", p2.ua, p2.kind)
	}

	// Honeypot line: hpuri= carries the tripped URL, and ua= after it still
	// parses (the hpuri group sits before the greedy ua group).
	hp := `<134>1749000000.9 site=shop.example.com kind= fc=1 hp=1 ip=9.9.9.9 ` +
		`ja4=t13d1516h2 hpuri=/wp-login.php ua=curl/8.1`
	p3, ok := r.parse(hp)
	if !ok {
		t.Fatal("parse failed on a honeypot line with hpuri=")
	}
	if !p3.hp || p3.hpuri != "/wp-login.php" || p3.ua != "curl/8.1" || p3.ip != "9.9.9.9" {
		t.Errorf("honeypot line fields wrong: %+v", p3)
	}
	// A line without hpuri= leaves it empty (backward-compat with older nginx).
	if p.hpuri != "" {
		t.Errorf("hpuri should be empty on a no-hpuri line: %q", p.hpuri)
	}
}

// TestParseNoJA4Placeholder: nginx logs an unavailable $effective_ja4 as "-"
// (TLS session resumption etc.).  The parser must normalize it to "" AND keep
// the later fields anchored -- an earlier charset refused the "-", silently
// blanking hpuri/ua on exactly those lines, so a resumption-visit honeypot ban
// was recorded with a bare "honeypot" reason instead of its trip URL.
func TestParseNoJA4Placeholder(t *testing.T) {
	r := &Reader{}

	// The real-world shape from a production incident: second honeypot trip
	// over a resumed session, ja4=- but hpuri/ua present.
	line := `<134>1751400000.123 site=shop.example.com kind= fc=0 hp=1 ip=20.220.217.32 ` +
		`ja4=- hpuri=//cgi-bin/index.php ua=Mozilla/5.0 zgrab/0.x`
	p, ok := r.parse(line)
	if !ok {
		t.Fatal("parse failed on a ja4=- line")
	}
	if p.ja4 != "" {
		t.Errorf(`ja4 "-" not normalized to empty: %q`, p.ja4)
	}
	if !p.hp || p.ip != "20.220.217.32" {
		t.Errorf("hp/ip lost on a ja4=- line: %+v", p)
	}
	if p.hpuri != "//cgi-bin/index.php" {
		t.Errorf("hpuri lost on a ja4=- line (chained-group regression): %q", p.hpuri)
	}
	if !strings.Contains(p.ua, "zgrab") {
		t.Errorf("ua lost on a ja4=- line: %q", p.ua)
	}

	// Empty value (ja4= with nothing) parses the same way.
	line2 := `<134>1751400000.5 site=default kind= fc=0 hp=1 ip=9.9.9.9 ja4= hpuri=/x ua=curl/8`
	p2, ok := r.parse(line2)
	if !ok {
		t.Fatal("parse failed on an empty-ja4 line")
	}
	if p2.ja4 != "" || p2.hpuri != "/x" || p2.ua != "curl/8" {
		t.Errorf("empty-ja4 line fields wrong: %+v", p2)
	}
}

// TestCrawlerAggregation drives bumpCrawler + flushOnce and checks the rows
// land in unmask_crawler_minute with the expected total / served split.
func TestCrawlerAggregation(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}

	r := &Reader{
		d:              d,
		buckets:        map[bucketKey]*bucket{},
		crawlerBuckets: map[crawlerKey]*crawlerBucket{},
	}
	r.SetCrawlerClassifier(func(ua string) string {
		if strings.Contains(ua, "Googlebot") {
			return "search"
		}
		return ""
	})

	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; Googlebot/2.1)", false, false, "")  // passed
	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; Googlebot/2.1)", false, false, "")  // passed
	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; Googlebot/2.1)", true, false, "")   // served (challenged)
	r.bumpCrawler("s1.example", "Mozilla/5.0 (Windows NT 10.0) Chrome/120", false, false, "") // not a crawler -> ignored
	r.bumpCrawler("s1.example", "", false, false, "")                                         // empty UA -> ignored

	r.flushOnce(true)

	var total, served int
	err = d.QueryRowContext(context.Background(),
		`SELECT total, served FROM unmask_crawler_minute WHERE category = 'search'`).
		Scan(&total, &served)
	if err != nil {
		t.Fatalf("query crawler_minute: %v", err)
	}
	if total != 3 || served != 1 {
		t.Errorf("search bucket: total=%d served=%d, want 3 / 1", total, served)
	}

	// the non-crawler / empty UA must not have created any other category row.
	var n int
	if err := d.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM unmask_crawler_minute`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("want exactly 1 crawler_minute row, got %d", n)
	}
}

// TestCrawlerDetailAggregation drives bumpCrawler with a namer wired and
// checks the per-crawler rows land in unmask_crawler_detail_hourly, and that
// they sum back to the unmask_crawler_minute category total (the card + its
// drill-down popover must agree).
func TestCrawlerDetailAggregation(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}

	r := &Reader{
		d:                    d,
		buckets:              map[bucketKey]*bucket{},
		crawlerBuckets:       map[crawlerKey]*crawlerBucket{},
		crawlerDetailBuckets: map[crawlerDetailKey]*crawlerBucket{},
	}
	r.SetCrawlerClassifier(func(ua string) string {
		if strings.Contains(ua, "Googlebot") || strings.Contains(ua, "bingbot") {
			return "search-engine"
		}
		return ""
	})
	r.SetCrawlerNamer(func(ua, tag string) string {
		switch {
		case strings.Contains(ua, "Googlebot"):
			return "Googlebot"
		case strings.Contains(ua, "bingbot"):
			return "Bingbot"
		default:
			return "other"
		}
	})

	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; Googlebot/2.1)", false, false, "")  // Googlebot passed
	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; Googlebot/2.1)", false, false, "")  // Googlebot passed
	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; Googlebot/2.1)", true, false, "")   // Googlebot served
	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; bingbot/2.0)", false, false, "")    // Bingbot passed
	r.bumpCrawler("s1.example", "Mozilla/5.0 (Windows NT 10.0) Chrome/120", false, false, "") // not a crawler -> ignored

	r.flushOnce(true)

	ctx := context.Background()
	got := map[string][2]int{} // crawler -> {total, served}
	rows, err := d.QueryContext(ctx,
		`SELECT crawler, total, served FROM unmask_crawler_detail_hourly WHERE category = 'search-engine'`)
	if err != nil {
		t.Fatalf("query crawler_detail_hourly: %v", err)
	}
	for rows.Next() {
		var name string
		var total, served int
		if err := rows.Scan(&name, &total, &served); err != nil {
			t.Fatal(err)
		}
		got[name] = [2]int{total, served}
	}
	rows.Close()

	if got["Googlebot"] != [2]int{3, 1} {
		t.Errorf("Googlebot detail = %v, want [3 1]", got["Googlebot"])
	}
	if got["Bingbot"] != [2]int{1, 0} {
		t.Errorf("Bingbot detail = %v, want [1 0]", got["Bingbot"])
	}
	if len(got) != 2 {
		t.Errorf("want exactly 2 detail crawlers, got %d (%v)", len(got), got)
	}

	// Consistency: the detail rows must sum to the crawler_minute category total.
	var catTotal, catServed int
	if err := d.QueryRowContext(ctx,
		`SELECT total, served FROM unmask_crawler_minute WHERE category = 'search-engine'`).
		Scan(&catTotal, &catServed); err != nil {
		t.Fatalf("query crawler_minute: %v", err)
	}
	var sumTotal, sumServed int
	for _, v := range got {
		sumTotal += v[0]
		sumServed += v[1]
	}
	if sumTotal != catTotal || sumServed != catServed {
		t.Errorf("detail sum (total=%d served=%d) != category (total=%d served=%d)",
			sumTotal, sumServed, catTotal, catServed)
	}
}

// TestCrawlerDetailNamerUnset: with a classifier but no namer, only the
// per-category crawler_minute aggregation runs -- the detail table stays empty
// (the drill-down degrades cleanly to "no breakdown").
func TestCrawlerDetailNamerUnset(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	r := &Reader{
		d:                    d,
		buckets:              map[bucketKey]*bucket{},
		crawlerBuckets:       map[crawlerKey]*crawlerBucket{},
		crawlerDetailBuckets: map[crawlerDetailKey]*crawlerBucket{},
	}
	r.SetCrawlerClassifier(func(ua string) string {
		if strings.Contains(ua, "Googlebot") {
			return "search-engine"
		}
		return ""
	})
	// no SetCrawlerNamer
	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; Googlebot/2.1)", false, false, "")
	r.flushOnce(true)
	var nDetail, nCat int
	if err := d.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM unmask_crawler_detail_hourly`).Scan(&nDetail); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM unmask_crawler_minute`).Scan(&nCat); err != nil {
		t.Fatal(err)
	}
	if nDetail != 0 {
		t.Errorf("namer unset: want 0 detail rows, got %d", nDetail)
	}
	if nCat != 1 {
		t.Errorf("namer unset: per-category aggregation should still run, want 1 row, got %d", nCat)
	}
}

// TestCrawlerClassifierUnset: with no classifier, bumpCrawler is a no-op (the
// feature degrades cleanly rather than panicking).
func TestCrawlerClassifierUnset(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	r := &Reader{d: d, buckets: map[bucketKey]*bucket{}, crawlerBuckets: map[crawlerKey]*crawlerBucket{}}
	r.bumpCrawler("s1.example", "Mozilla/5.0 (compatible; Googlebot/2.1)", false, false, "") // classifier nil -> no-op
	r.flushOnce(true)
	var n int
	if err := d.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM unmask_crawler_minute`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("classifier unset: want 0 rows, got %d", n)
	}
}

// scheme= joined the line after bp=.  Both shapes parse -- the binary is
// deployed before the configuration that emits the field -- and neither
// un-anchors the fields after it (the chained-group regression ja4=- had).
func TestParseScheme(t *testing.T) {
	r := &Reader{}
	p, ok := r.parse(`<134>1751400000.1 site=shop.example.com kind= fc=0 hp=1 ip=9.9.9.9 ja4=- hpuri=/x bp=0 scheme=https ua=curl/8`)
	if !ok || p.scheme != "https" || p.hpuri != "/x" || p.bypassed || p.ua != "curl/8" {
		t.Errorf("line with scheme=https: ok=%v %+v", ok, p)
	}
	if p.plaintext() {
		t.Error("scheme=https read as plaintext")
	}
	p, ok = r.parse(`<134>1751400000.2 site=shop.example.com kind= fc=0 hp=1 ip=9.9.9.9 ja4=- hpuri=/x bp=1 scheme=http ua=curl/8`)
	if !ok || p.scheme != "http" || !p.bypassed || p.ua != "curl/8" {
		t.Errorf("line with scheme=http: ok=%v %+v", ok, p)
	}
	if !p.plaintext() {
		t.Error("scheme=http not read as plaintext")
	}
	// A line from an older configuration: no scheme, and the plaintext
	// question falls back to the JA4 (none = no TLS).
	p, ok = r.parse(`<134>1751400000.3 site=shop.example.com kind= fc=0 hp=1 ip=9.9.9.9 ja4=- hpuri=/x bp=0 ua=curl/8`)
	if !ok || p.scheme != "" || p.hpuri != "/x" || p.ua != "curl/8" {
		t.Errorf("line without scheme: ok=%v %+v", ok, p)
	}
	if !p.plaintext() {
		t.Error("an older line with no JA4 is not read as plaintext")
	}
	p, _ = r.parse(`<134>1751400000.4 site=shop.example.com kind= fc=0 hp=1 ip=9.9.9.9 ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri=/x ua=curl/8`)
	if p.plaintext() {
		t.Error("an older line with a JA4 is read as plaintext")
	}
}

// The custom rule that decided the request rides as cr= before the UA; "-"
// (nginx's empty) and a line from a configuration without the field both
// read as none.
func TestParseCustomRule(t *testing.T) {
	r := &Reader{}
	p, ok := r.parse(`<134>1751400000.1 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=cr1a2b ua=curl/8`)
	if !ok || p.cr != "cr1a2b" || p.ua != "curl/8" || p.scheme != "https" {
		t.Errorf("line with cr: ok=%v %+v", ok, p)
	}
	p, ok = r.parse(`<134>1751400000.2 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- ua=curl/8`)
	if !ok || p.cr != "" || p.ua != "curl/8" {
		t.Errorf("line with cr=-: ok=%v %+v", ok, p)
	}
	p, ok = r.parse(`<134>1751400000.3 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https ua=curl/8`)
	if !ok || p.cr != "" || p.ua != "curl/8" {
		t.Errorf("older line: ok=%v %+v", ok, p)
	}
}

// Monitor mode rides as ob=1 between cr= and the UA.  A line from a site in
// the mode is a judgement that was recorded and not enforced; a line without
// the field, or with ob=0, is enforced as it always was.
func TestParseMonitorMode(t *testing.T) {
	r := &Reader{}
	p, ok := r.parse(`<134>1751400000.1 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- ob=1 ua=curl/8`)
	if !ok || !p.observe || !p.fc || p.cr != "" || p.ua != "curl/8" {
		t.Errorf("line with ob=1: ok=%v %+v", ok, p)
	}
	p, ok = r.parse(`<134>1751400000.2 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=cr1a2b ob=0 ua=curl/8`)
	if !ok || p.observe || p.cr != "cr1a2b" || p.ua != "curl/8" {
		t.Errorf("line with ob=0: ok=%v %+v", ok, p)
	}
	p, ok = r.parse(`<134>1751400000.3 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- ua=curl/8`)
	if !ok || p.observe || p.ua != "curl/8" {
		t.Errorf("line without ob (older configuration): ok=%v %+v", ok, p)
	}
}

// The render id rides as rv= just before the UA (after ob= when the site is
// in monitor mode).  A line from a configuration written before render ids
// carries none, and the watch hears "" for it; a malformed value is not an
// id and the UA still parses.
func TestParseRenderID(t *testing.T) {
	r := &Reader{}
	p, ok := r.parse(`<134>1751400000.1 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab ua=Mozilla/5.0 (X11)`)
	if !ok || p.rv != "0123456789ab" || p.ua != "Mozilla/5.0 (X11)" || p.cr != "" {
		t.Errorf("line with rv: ok=%v %+v", ok, p)
	}
	p, ok = r.parse(`<134>1751400000.2 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=cr1a2b ob=1 rv=0123456789ab ua=curl/8`)
	if !ok || p.rv != "0123456789ab" || !p.observe || p.cr != "cr1a2b" || p.ua != "curl/8" {
		t.Errorf("line with ob and rv: ok=%v %+v", ok, p)
	}
	p, ok = r.parse(`<134>1751400000.3 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- ua=curl/8`)
	if !ok || p.rv != "" || p.ua != "curl/8" {
		t.Errorf("older line: ok=%v %+v", ok, p)
	}

	// The watch hears the id, and when the request began: its line comes at
	// the end, for a connection that is held an hour after everybody else's.
	var heard []string
	r.SetRenderSeen(func(id string, began time.Time) {
		heard = append(heard, id+" "+began.UTC().Format("15:04:05.000"))
	})
	r.onLine(`1751400000.4 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab ua=curl/8`)
	r.onLine(`1751400000.5 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- ua=curl/8`)
	r.onLine(`1751400000.600 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab rt=3600.250 pv=1 sb=0 ua=curl/8`)
	want := []string{"0123456789ab 20:00:00.400", " 20:00:00.500", "0123456789ab 19:00:00.350"}
	if !slices.Equal(heard, want) {
		t.Errorf("render watch heard %q, want %q", heard, want)
	}
	if p, ok := r.parse(`1751400000.7 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab rt=0.012 pv=1 sb=0 sfs= sfd= rh= bv= mo= mc= why=ip lp=/a st=404 bx=1 og=1 rq=doc ai=chatgpt pa=1 ua=curl/8`); !ok ||
		p.rt != 0.012 || !p.pv || p.why != "ip" || p.st != 404 || !p.bx || !p.og || p.rq != "doc" || p.ai != "chatgpt" || !p.part || p.ua != "curl/8" {
		t.Errorf("the fields after rt=: ok=%v %+v", ok, p)
	}
	// A User-Agent that spells the field does not become it.
	if p, ok := r.parse(`1751400000.8 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- ai= pa= ua=curl/8 pa=1`); !ok || p.part || p.ua != "curl/8 pa=1" {
		t.Errorf("a User-Agent with a field in it: ok=%v %+v", ok, p)
	}
}

// TestMonitorModeLineIsItsOwnKind: a judged request a watched site let through
// is filed as observe_pass, not as a served challenge -- nothing was served --
// and the crawler funnel reads it as passed, not challenged.  The same line
// from an enforcing site still counts as challenge_served, and one for a page's
// own part, refused there, is in the crawler funnel on neither side.
func TestMonitorModeLineIsItsOwnKind(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	r := &Reader{
		d: d, buckets: map[bucketKey]*bucket{},
		crawlerBuckets:       map[crawlerKey]*crawlerBucket{},
		countryHourlyBuckets: map[countryHourKey]*countryHourBucket{},
		cookieIPBuckets:      map[cookieIPKey]*cookieIPBucket{},
	}
	r.SetCrawlerClassifier(func(ua string) string {
		if strings.Contains(ua, "Googlebot") {
			return "search"
		}
		return ""
	})
	// watched site: judged (fc=1), let through
	r.onLine(`1751400000.1 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- ob=1 ua=curl/8`)
	r.onLine(`1751400000.2 site=shop.example.com kind= fc=1 hp=1 ip=9.9.9.10 ja4=- hpuri=/wp-login.php bp=0 scheme=https cr=- ob=1 ua=Mozilla/5.0 (compatible; Googlebot/2.1)`)
	// enforcing site: the same judgement, served
	r.onLine(`1751400000.3 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.11 ja4=- hpuri=- bp=0 scheme=https cr=- ob=0 ua=curl/8`)
	// and an image of a page, refused
	r.onLine(`1751400000.4 site=shop.example.com kind= fc=1 hp=0 ip=9.9.9.12 ja4=- hpuri=- bp=0 scheme=https cr=- ob=0 pa=1 ua=Mozilla/5.0 (compatible; Googlebot/2.1)`)
	r.flushOnce(true)

	counts := map[string]int{}
	rows, err := d.QueryContext(context.Background(), `SELECT kind, cnt FROM unmask_cookie_minute WHERE site = 'shop.example.com'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			t.Fatal(err)
		}
		counts[k] += n
	}
	rows.Close()
	if counts["total"] != 4 || counts["observe_pass"] != 2 || counts["challenge_served"] != 1 || counts["part_refused"] != 1 {
		t.Errorf("cookie_minute = %v, want total 4 / observe_pass 2 / challenge_served 1 / part_refused 1", counts)
	}
	// The crawler on the watched site passed; nothing was served to it.  The
	// image it was refused is no challenge, and in the total alone it would
	// read as passed.
	var total, served int
	if err := d.QueryRowContext(context.Background(),
		`SELECT total, served FROM unmask_crawler_minute WHERE category = 'search'`).Scan(&total, &served); err != nil {
		t.Fatalf("query crawler_minute: %v", err)
	}
	if total != 1 || served != 0 {
		t.Errorf("search crawler let through once and refused an image: total=%d served=%d, want 1 / 0", total, served)
	}
}

// A line with sb=1 and nothing else passing the request -- no challenge, no
// cookie, no bypass -- went through on the crawler's name alone: the reader
// counts it per crawler and folds the address into that crawler's sketch.  A
// line from a configuration that predates the field reads as not claimed.
func TestNamedRescueAggregation(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	r := &Reader{
		d:                    d,
		buckets:              map[bucketKey]*bucket{},
		crawlerBuckets:       map[crawlerKey]*crawlerBucket{},
		crawlerDetailBuckets: map[crawlerDetailKey]*crawlerBucket{},
		namedBuckets:         map[namedKey]*namedBucket{},
	}
	r.SetCrawlerClassifier(func(ua string) string {
		if strings.Contains(ua, "PetalBot") {
			return "search-engine"
		}
		return ""
	})
	r.SetCrawlerNamer(func(ua, tag string) string { return "PetalBot" })

	const ua = "Mozilla/5.0 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)"
	line := func(extra string) string {
		return "1700000000.123 site=example.com kind= fc=0 hp=0 ip=203.0.113.9 ja4=t13d1517h2_a_b hpuri= bp=0 scheme=https cr=- rv=0123456789ab" + extra + " ua=" + ua
	}
	p, ok := r.parse(line(" sb=1"))
	if !ok || !p.sb {
		t.Fatalf("sb=1 must parse as a claim: ok=%v sb=%v", ok, p.sb)
	}
	if p, ok := r.parse(line("")); !ok || p.sb {
		t.Fatalf("a line without sb must read as not claimed: ok=%v sb=%v", ok, p.sb)
	}

	r.bumpCrawler("example.com", ua, false, true, "203.0.113.9")
	r.bumpCrawler("example.com", ua, false, true, "203.0.113.9")
	r.bumpCrawler("example.com", ua, false, true, "198.51.100.7")
	r.bumpCrawler("example.com", ua, true, false, "203.0.113.9") // challenged: not a pass on the name
	r.flushOnce(true)

	var cnt int
	var sketch []byte
	if err := d.QueryRowContext(context.Background(),
		`SELECT cnt, ips FROM unmask_crawler_named_hourly WHERE crawler = 'PetalBot'`).Scan(&cnt, &sketch); err != nil {
		t.Fatalf("named row: %v", err)
	}
	if cnt != 3 {
		t.Errorf("cnt = %d, want 3 (the challenged request is not a pass on the name)", cnt)
	}
	if n := hll.Load(sketch).Estimate(); n < 2 || n > 3 {
		t.Errorf("address estimate = %d, want 2", n)
	}
	// The drill-down beside it still counts every request.
	var total, served int
	if err := d.QueryRowContext(context.Background(),
		`SELECT total, served FROM unmask_crawler_detail_hourly WHERE crawler = 'PetalBot'`).Scan(&total, &served); err != nil {
		t.Fatalf("detail row: %v", err)
	}
	if total != 4 || served != 1 {
		t.Errorf("detail total/served = %d/%d, want 4/1", total, served)
	}
}

// The module id rides as mo= between bv= and the UA: the hash of the module
// file nginx loaded.  A configuration rendered without the module logs the
// field empty, an older configuration has none; the UA still parses, and
// the watch hears "" for both.
func TestParseModuleID(t *testing.T) {
	r := &Reader{}
	p, ok := r.parse(`<134>1751400000.1 site=shop.example.com kind=pow fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab pv=0 sb=0 sfs= sfd= rh= bv=1785943030.pow2.1a.0 mo=fedcba9876543210 ua=Mozilla/5.0 (X11)`)
	if !ok || p.mo != "fedcba9876543210" || p.bv != "1785943030.pow2.1a.0" || p.ua != "Mozilla/5.0 (X11)" {
		t.Errorf("line with mo: ok=%v %+v", ok, p)
	}
	p, ok = r.parse(`<134>1751400000.2 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab pv=0 sb=0 sfs= sfd= rh= bv= mo= ua=curl/8`)
	if !ok || p.mo != "" || p.ua != "curl/8" {
		t.Errorf("line with an empty mo (no module): ok=%v %+v", ok, p)
	}
	p, ok = r.parse(`<134>1751400000.3 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab ua=curl/8`)
	if !ok || p.mo != "" || p.rv != "0123456789ab" || p.ua != "curl/8" {
		t.Errorf("older line: ok=%v %+v", ok, p)
	}

	var heard []string
	r.SetModuleSeen(func(id, caps string) { heard = append(heard, id+"/"+caps) })
	r.onLine(`1751400000.4 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab pv=0 sb=0 sfs= sfd= rh= bv= mo=fedcba9876543210 ua=curl/8`)
	r.onLine(`1751400000.5 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab ua=curl/8`)
	r.onLine(`1751400000.6 site=shop.example.com kind= fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab pv=0 sb=0 sfs= sfd= rh= bv= bvid= mo=fedcba9876543210 mc=sig128 ua=curl/8`)
	if len(heard) != 3 || heard[0] != "fedcba9876543210/" || heard[1] != "/" || heard[2] != "fedcba9876543210/sig128" {
		t.Errorf("module watch heard %q, want [fedcba9876543210/ / fedcba9876543210/sig128]", heard)
	}
}

// What the module says it verifies rides as mc= between mo= and the UA:
// words joined by commas.  A module from before 0.1.58 leaves the field
// empty (the configuration's own placeholder answers), a configuration from
// before it has none; the fields around it parse either way, and a value
// outside the words' alphabet is not a line the configuration writes.
func TestParseModuleCaps(t *testing.T) {
	r := &Reader{}
	const head = `<134>1751400000.1 site=shop.example.com kind=captcha fc=0 hp=0 ip=9.9.9.9 ja4=- hpuri=- bp=0 scheme=https cr=- rv=0123456789ab pv=0 sb=0 sfs= sfd= rh= bv=1785943030.0123456789abcdef0123456789abcdef.captcha bvid=0123456789abcdef mo=fedcba9876543210`
	for _, c := range []struct{ tail, mc, ua string }{
		{` mc=sig128 ua=Mozilla/5.0 (X11)`, "sig128", "Mozilla/5.0 (X11)"},
		{` mc=sig128,other9 ua=curl/8`, "sig128,other9", "curl/8"},
		{` mc= ua=curl/8`, "", "curl/8"},
		{` ua=curl/8`, "", "curl/8"},
		{` mc=sig128 ua=`, "sig128", ""},
		// A User-Agent that spells a field stays a User-Agent.
		{` mc= ua=x mc=sig128`, "", "x mc=sig128"},
	} {
		p, ok := r.parse(head + c.tail)
		if !ok || p.mc != c.mc || p.ua != c.ua || p.mo != "fedcba9876543210" || p.bvid != "0123456789abcdef" ||
			p.bv != "1785943030.0123456789abcdef0123456789abcdef.captcha" || p.kind != "captcha" {
			t.Errorf("%q: ok=%v mc=%q ua=%q mo=%q bvid=%q bv=%q", c.tail, ok, p.mc, p.ua, p.mo, p.bvid, p.bv)
		}
	}
	for _, tail := range []string{` mc=SIG128 ua=curl/8`, ` mc=sig128;x ua=curl/8`, ` mc=sig 128 ua=curl/8`} {
		if p, ok := r.parse(head + tail); ok {
			t.Errorf("%q parsed: %+v", tail, p)
		}
	}
}
