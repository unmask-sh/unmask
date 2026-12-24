package nginxlog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/hll"
)

const (
	uaGPT     = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)"
	uaDiffbot = "Mozilla/5.0 (compatible; Diffbot/0.1; +http://www.diffbot.com)"
	uaClaude  = "Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)"
	uaCode    = "Claude-User (claude-code/2.1.4; +https://support.anthropic.com/)"
	uaChrome  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	uaBook    = "Mozilla/5.0 (compatible; Google-GeminiNotebook)"
	ipVendor  = "198.51.100.7" // on every vendor's list, in these tests
	ipSomeone = "203.0.113.9"  // on none
)

// aiLine is an access-log line as the configuration writes it from 0.1.64 on.
type aiLine struct {
	ts                               int64
	site, kind, scheme, ip, sfd, why string
	lp, st, rq, ai, ua               string
}

func (l aiLine) String() string {
	or := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	if l.ts == 0 {
		l.ts = time.Now().Unix()
	}
	return fmt.Sprintf("<134>%d.000 site=%s kind=%s fc=0 hp=0 ip=%s ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri= bp=0 scheme=%s cr= pv=0 sb=0 sfs= sfd=%s rh= bv= bvid= mo= mc= why=%s lp=%s st=%s bx=0 og= rq=%s ai=%s ua=%s",
		l.ts, or(l.site, "shop.example.com"), l.kind, or(l.ip, ipVendor), or(l.scheme, "https"), l.sfd, l.why, l.lp, or(l.st, "200"), or(l.rq, ReqDoc), l.ai, l.ua)
}

// aiReader is a reader with a database and a list of addresses of its own.
func aiReader(t *testing.T) (*Reader, *db.DB) {
	t.Helper()
	r, d := cookieIPReader(t)
	r.crawlerInRange = func(_, ip string) bool { return ip == ipVendor }
	return r, d
}

// aiFeed counts one line the way onLine does, without the other tables'.
func aiFeed(t *testing.T, r *Reader, l aiLine) {
	t.Helper()
	p, ok := r.parse(l.String())
	if !ok {
		t.Fatalf("the line did not parse: %s", l)
	}
	r.bumpAI(p.site, p, strings.Contains(l.ua, "Googlebot"))
}

func aiCount(t *testing.T, d *db.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// The two fields are read where they are, and a User-Agent that spells them
// does not become them; a line from a configuration before them has neither.
func TestParseAIFields(t *testing.T) {
	r := &Reader{}
	p, ok := r.parse(aiLine{why: "name", lp: "/guide", rq: "doc", ai: "chatgpt", ua: "X/1 rq=file ai=claude"}.String())
	if !ok || p.rq != "doc" || p.ai != "chatgpt" || p.ua != "X/1 rq=file ai=claude" || p.lp != "/guide" || p.st != 200 {
		t.Errorf("ok=%v rq=%q ai=%q ua=%q lp=%q st=%d", ok, p.rq, p.ai, p.ua, p.lp, p.st)
	}
	old := "<134>1761700000.123 site=s1.example kind= fc=0 hp=0 ip=203.0.113.9 ja4=t13d_a hpuri= bp=0 scheme=https cr= pv=0 sb=0 sfs= sfd= rh= bv= bvid= mo= mc= why=name lp=/feed st=200 bx=0 og= ua=Bot rq=doc ai=claude"
	if p, ok = r.parse(old); !ok || p.rq != "" || p.ai != "" || p.ua != "Bot rq=doc ai=claude" {
		t.Errorf("a line without the fields: ok=%v rq=%q ai=%q ua=%q", ok, p.rq, p.ai, p.ua)
	}
}

// Every request under an AI crawler's name is filed once, under what it came
// to; only a page that went out is a page read.
func TestAIRequestsAreFiledByWhatTheyCameTo(t *testing.T) {
	r, d := aiReader(t)
	for _, c := range []struct {
		what, column string
		l            aiLine
	}{
		{"a page", "page_reads", aiLine{why: "name", lp: "/guide/"}},
		{"a page behind a pass, which has no path on its line", "page_reads", aiLine{why: "cookie", kind: "pow"}},
		{"a page on a site in monitor mode", "page_reads", aiLine{why: "watch", lp: "/guide/"}},
		{"what an AI is meant to read", "page_reads", aiLine{why: "name", lp: "/llms.txt"}},
		{"a page about sitemaps", "page_reads", aiLine{why: "name", lp: "/docs/sitemap.html"}},
		{"an image", "files", aiLine{why: "name", lp: "/a.png", rq: ReqFile}},
		{"a part of a file", "files", aiLine{why: "name", lp: "/a.zip", rq: ReqFile, st: "206"}},
		{"a file for programs", "files", aiLine{why: "name", lp: "/ads.txt"}},
		{"another", "files", aiLine{why: "name", lp: "/.well-known/security.txt"}},
		{"robots.txt", "robots", aiLine{why: "name", lp: "/robots.txt"}},
		{"robots.txt that is not there", "robots", aiLine{why: "name", lp: "/robots.txt", st: "404"}},
		{"a sitemap", "sitemaps", aiLine{why: "name", lp: "/sitemap.xml", rq: ReqFile}},
		{"one of several", "sitemaps", aiLine{why: "name", lp: "/wp-sitemap-posts-1.xml.gz", rq: ReqFile}},
		{"a page it has already", "unchanged", aiLine{why: "name", lp: "/guide/", st: "304", rq: ReqFile}},
		{"a page that is not there", "missing", aiLine{why: "name", lp: "/old", st: "404"}},
		{"a page that is gone", "missing", aiLine{why: "name", lp: "/old", st: "410"}},
		{"a redirect", "moved", aiLine{why: "ahead", lp: "/guide", st: "301"}},
		{"a challenge", "held", aiLine{why: "", st: "403"}},
		{"a refusal", "held", aiLine{why: "", st: "429"}},
		{"a HEAD", "other", aiLine{why: "name", lp: "/guide/", rq: ReqHead}},
		{"a POST", "other", aiLine{why: "name", lp: "/guide/", rq: ReqOther}},
		{"an error", "other", aiLine{why: "name", lp: "/guide/", st: "500"}},
		{"a refusal of the site's own", "other", aiLine{why: "name", lp: "/guide/", st: "403"}},
	} {
		if _, err := d.Exec(`DELETE FROM unmask_ai_read_hourly`); err != nil {
			t.Fatal(err)
		}
		c.l.ua = uaGPT
		aiFeed(t, r, c.l)
		r.flushOnce(true)
		if n := aiCount(t, d, `SELECT `+c.column+` FROM unmask_ai_read_hourly WHERE crawler = 'GPTBot' AND ident = 'range'`); n != 1 {
			t.Errorf("%s: %s = %d, want 1", c.what, c.column, n)
		}
		if n := aiCount(t, d, `SELECT SUM(`+strings.Join(aiReadColumns[:], "+")+`) FROM unmask_ai_read_hourly`); n != 1 {
			t.Errorf("%s: filed %d times, want once", c.what, n)
		}
		if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_read_hourly WHERE last_read > 0`); (n == 1) != (c.column == "page_reads") {
			t.Errorf("%s: %d rows with the time of a page read", c.what, n)
		}
	}
	// Sent from http to https, the client asks again there: that is the
	// request.
	if _, err := d.Exec(`DELETE FROM unmask_ai_read_hourly`); err != nil {
		t.Fatal(err)
	}
	aiFeed(t, r, aiLine{why: "", st: "301", scheme: "http", ua: uaGPT})
	r.flushOnce(true)
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_read_hourly`); n != 0 {
		t.Error("the redirect to https was counted as a request of its own")
	}
}

// Whose the request is: on the company's list, under a name with no list to
// check, from Claude Code's user, or under a name it has no right to -- whose
// reads are in no page's figure.
func TestAIReadsSayWhatStandsBehindTheName(t *testing.T) {
	r, d := aiReader(t)
	page := func(ua, ip string) { aiFeed(t, r, aiLine{why: "name", lp: "/guide/", ua: ua, ip: ip}) }
	page(uaGPT, ipVendor)
	page(uaGPT, ipSomeone)
	page(uaDiffbot, ipSomeone) // nobody publishes a list unmask has
	page(uaCode, ipSomeone)
	page(uaClaude, ipSomeone)
	page(uaBook, ipVendor)
	page(uaBook, ipSomeone) // one list of several: no proof of a forgery
	page(uaChrome, ipSomeone)
	page("Mozilla/5.0 (compatible; Googlebot/2.1)", ipVendor)
	r.flushOnce(true)
	rows, err := d.Query(`SELECT crawler, ident, page_reads FROM unmask_ai_read_hourly`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]int{}
	for rows.Next() {
		var c, i string
		var n int
		if err := rows.Scan(&c, &i, &n); err != nil {
			t.Fatal(err)
		}
		got[c+"|"+i] = n
	}
	want := map[string]int{"GPTBot|range": 1, "GPTBot|spoof": 1, "Diffbot|claim": 1, "Claude-User|own": 1, "Claude-User|spoof": 1,
		"Google-GeminiNotebook|range": 1, "Google-GeminiNotebook|claim": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
	if n := aiCount(t, d, `SELECT COALESCE(SUM(cnt), 0) FROM unmask_ai_page_daily`); n != 5 {
		t.Errorf("%d reads of the page are listed, want 5: a forged name's are none", n)
	}
	// Without the lists loaded nothing can be called a forgery.
	r2, d2 := aiReader(t)
	r2.crawlerInRange = nil
	aiFeed(t, r2, aiLine{why: "name", lp: "/guide/", ua: uaGPT, ip: ipSomeone})
	r2.flushOnce(true)
	if n := aiCount(t, d2, `SELECT page_reads FROM unmask_ai_read_hourly WHERE ident = 'claim'`); n != 1 {
		t.Error("a name nothing could check was not counted as one")
	}
}

// A page's reads are kept by crawler and by hour, and a second flush -- of
// this process or of the next -- adds to the row.
func TestAIPagesKeepTheirHours(t *testing.T) {
	r, d := aiReader(t)
	day := time.Now().Unix() / 86400
	at := func(hour int) int64 { return day*86400 + int64(hour)*3600 + 60 }
	bump := func(r *Reader, path, crawler string, hour int) {
		r.mu.Lock()
		r.bumpAIPageLocked("shop.example.com", path, crawler, at(hour))
		r.mu.Unlock()
	}
	bump(r, "/guide/", "GPTBot", 3)
	bump(r, "/guide/", "GPTBot", 3)
	bump(r, "/guide/", "ClaudeBot", 4)
	r.flushOnce(true)
	bump(r, "/guide/", "GPTBot", 13)
	r.flushOnce(true)
	next := &Reader{d: d}
	bump(next, "/guide/", "GPTBot", 13)
	bump(next, "/Guide/", "GPTBot", 14)
	next.flushOnce(true)
	for _, c := range []struct {
		path, crawler, hours string
		cnt, last            int
	}{
		{"/guide/", "GPTBot", "3:2 13:2", 4, int(at(13))},
		{"/guide/", "ClaudeBot", "4:1", 1, int(at(4))},
		{"/Guide/", "GPTBot", "14:1", 1, int(at(14))}, // another page
	} {
		var hours string
		var cnt, last int
		if err := d.QueryRow(`SELECT hours, cnt, last_read FROM unmask_ai_page_daily WHERE bucket_day = ? AND path = ? AND crawler = ?`,
			day, c.path, c.crawler).Scan(&hours, &cnt, &last); err != nil {
			t.Fatalf("%s by %s: %v", c.path, c.crawler, err)
		}
		if hours != c.hours || cnt != c.cnt || last != c.last {
			t.Errorf("%s by %s: hours %q cnt %d last %d, want %q %d %d", c.path, c.crawler, hours, cnt, last, c.hours, c.cnt, c.last)
		}
	}
}

// A site with more pages than the list holds: the most read ones stay on it,
// the others are a count and a sketch, and no read is lost between the two.
func TestAIPageListKeepsTheMostRead(t *testing.T) {
	defer func(n int) { aiPagesPerSite = n }(aiPagesPerSite)
	aiPagesPerSite = 10
	r, d := aiReader(t)
	now := time.Now().Unix()
	reads := 0
	bump := func(path, crawler string) {
		r.mu.Lock()
		r.bumpAIPageLocked("shop.example.com", path, crawler, now)
		r.mu.Unlock()
		reads++
	}
	for round := 0; round < 4; round++ {
		for i := 0; i < 50; i++ {
			bump(fmt.Sprintf("/once/%d-%d", round, i), "GPTBot")
			if i%5 == 0 {
				bump("/popular/a", "GPTBot")
				bump("/popular/b", "ClaudeBot")
			}
		}
		r.flushOnce(true)
	}
	if n := aiCount(t, d, `SELECT SUM(cnt) FROM unmask_ai_page_daily`); n != reads {
		t.Errorf("the rows add up to %d reads, want %d", n, reads)
	}
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_page_daily WHERE path <> ''`); n > 10 {
		t.Errorf("%d pages have a row, want at most 10", n)
	}
	for path, crawler := range map[string]string{"/popular/a": "GPTBot", "/popular/b": "ClaudeBot"} {
		if n := aiCount(t, d, `SELECT COALESCE(SUM(cnt), 0) FROM unmask_ai_page_daily WHERE path = ? AND crawler = ?`, path, crawler); n < 34 {
			t.Errorf("%s: %d reads listed, want its 40 or nearly", path, n)
		}
	}
	// How many pages there were: the sketch of the ones that left, and the
	// list.
	var raw []byte
	if err := d.QueryRow(`SELECT paths FROM unmask_ai_page_daily WHERE path = '' AND crawler = ''`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	sk := hll.Load(raw)
	rows, err := d.Query(`SELECT DISTINCT path FROM unmask_ai_page_daily WHERE path <> ''`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		sk.Add([]byte(p))
	}
	if n := sk.Estimate(); n < 180 || n > 225 {
		t.Errorf("about %d pages, want about 202", n)
	}
}

// The lists of all sites together are bounded too.
func TestAIPageListsAreBoundedTogether(t *testing.T) {
	defer func(a, b int) { aiPagesPerSite, aiPagesMax = a, b }(aiPagesPerSite, aiPagesMax)
	aiPagesPerSite, aiPagesMax = 1000, 100
	r, d := aiReader(t)
	now, reads := time.Now().Unix(), 0
	for s := 0; s < 40; s++ {
		for i := 0; i < 50; i++ {
			r.mu.Lock()
			r.bumpAIPageLocked(fmt.Sprintf("s%d.example", s), fmt.Sprintf("/p/%d", i), "GPTBot", now)
			r.mu.Unlock()
			reads++
		}
	}
	held := 0
	for _, b := range r.ai.pages {
		held += len(b.pages)
	}
	if held > 2*aiPagesMax || r.ai.pageCount != held {
		t.Errorf("%d pages held (counted as %d), want at most %d", held, r.ai.pageCount, 2*aiPagesMax)
	}
	r.flushOnce(true)
	if n := aiCount(t, d, `SELECT SUM(cnt) FROM unmask_ai_page_daily`); n != reads {
		t.Errorf("the rows add up to %d reads, want %d", n, reads)
	}
}

// A person an AI service sent: a page the site answered, loaded as a page.
func TestAIVisitsAreThePeopleAnAISent(t *testing.T) {
	for _, c := range []struct {
		what string
		l    aiLine
		want bool
	}{
		{"a link opened", aiLine{why: "name", lp: "/guide/", sfd: "document"}, true},
		{"by somebody with a pass", aiLine{why: "cookie", kind: "pow", lp: "/guide/", sfd: "document"}, true},
		{"a page the browser still has", aiLine{why: "cookie", kind: "pow", lp: "/guide/", sfd: "document", st: "304", rq: ReqFile}, true},
		{"an old Safari with a pass", aiLine{why: "cookie", kind: "captcha", lp: "/guide/"}, true},
		{"over plain HTTP, where a browser says nothing", aiLine{why: "nogate", lp: "/guide/", scheme: "http"}, true},
		{"a client that says nothing and holds nothing", aiLine{why: "nogate", lp: "/guide/"}, false},
		{"a frame", aiLine{why: "name", lp: "/guide/", sfd: "iframe"}, false},
		{"a script's own request", aiLine{why: "name", lp: "/api", sfd: "empty"}, false},
		{"the challenge", aiLine{why: "", sfd: "document"}, false},
		{"a page that is not there", aiLine{why: "name", lp: "/old", sfd: "document", st: "404"}, false},
		{"an image", aiLine{why: "name", lp: "/a.png", sfd: "document", rq: ReqFile}, false},
		{"nobody's link", aiLine{why: "name", lp: "/guide/", sfd: "document", ai: "-"}, false},
	} {
		r, d := aiReader(t)
		c.l.ua, c.l.ip = uaChrome, ipSomeone
		if c.l.ai == "" {
			c.l.ai = "chatgpt"
		} else {
			c.l.ai = ""
		}
		aiFeed(t, r, c.l)
		r.flushOnce(true)
		n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_visit_hourly WHERE service = 'chatgpt' AND path = '/guide/' AND cnt = 1`)
		if (n == 1) != c.want {
			t.Errorf("%s: %d rows, want counted = %v", c.what, n, c.want)
		}
	}
	// A crawler that sends the Referer along is no person.
	r, d := aiReader(t)
	for _, ua := range []string{uaGPT, "Mozilla/5.0 (compatible; Googlebot/2.1)"} {
		aiFeed(t, r, aiLine{why: "name", lp: "/guide/", sfd: "document", ai: "chatgpt", ua: ua})
	}
	r.flushOnce(true)
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_visit_hourly`); n != 0 {
		t.Errorf("%d crawlers counted as people", n)
	}
}

// Once in 24 hours for a site, for the service that sent them first -- across
// a restart too -- and no address in the row.
func TestAIVisitorsCountOnceADay(t *testing.T) {
	r, d := aiReader(t)
	now := time.Now().Unix()
	visit := func(r *Reader, site, ip, service string, at int64) {
		r.bumpAIVisit(site, parsed{ip: ip, ua: uaChrome, ai: service, lp: "/guide/"}, at)
	}
	visit(r, "a.example", ipSomeone, "chatgpt", now)
	visit(r, "a.example", ipSomeone, "chatgpt", now+60)
	visit(r, "a.example", ipSomeone, "perplexity", now+120)
	visit(r, "a.example", "203.0.113.10", "perplexity", now)
	visit(r, "b.example", ipSomeone, "claude", now)
	visit(r, "a.example", ipSomeone, "somebody-new", now)
	r.flushOnce(true)
	next := &Reader{d: d} // knows nobody; the table does
	visit(next, "a.example", ipSomeone, "claude", now+300)
	next.flushOnce(true)
	got := func() string {
		rows, err := d.Query(`SELECT site, service, SUM(cnt) FROM unmask_ai_visit_hourly GROUP BY site, service ORDER BY site, service`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s, v string
			var n int
			if err := rows.Scan(&s, &v, &n); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%s %s %d", s, v, n))
		}
		return strings.Join(out, ", ")
	}
	if g, want := got(), "a.example chatgpt 1, a.example perplexity 1, b.example claude 1"; g != want {
		t.Errorf("rows: %s, want %s", g, want)
	}
	// A day later they are a visitor again.
	visit(r, "a.example", ipSomeone, "claude", now+aiVisitAgain)
	r.flushOnce(true)
	if g, want := got(), "a.example chatgpt 1, a.example claude 1, a.example perplexity 1, b.example claude 1"; g != want {
		t.Errorf("a day later: %s, want %s", g, want)
	}
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_visit_hourly WHERE LENGTH(visitor) <> 16`); n != 0 {
		t.Error("a visitor is kept as something else than a digest")
	}
}

// Past the hour's list the visitors are counted, not listed.
func TestAIVisitsPastTheHoursList(t *testing.T) {
	r, d := aiReader(t)
	now := time.Now().Unix()
	for i := 0; i < aiVisitsPerSite+30; i++ {
		service := "chatgpt"
		if i%10 == 9 {
			service = "claude"
		}
		r.bumpAIVisit("a.example", parsed{ip: fmt.Sprintf("10.0.%d.%d", i/250, i%250), ua: uaChrome, ai: service, lp: "/guide/"}, now)
	}
	r.flushOnce(true)
	if n := aiCount(t, d, `SELECT SUM(cnt) FROM unmask_ai_visit_hourly`); n != aiVisitsPerSite+30 {
		t.Errorf("%d people, want %d", n, aiVisitsPerSite+30)
	}
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_visit_hourly WHERE visitor <> ''`); n != aiVisitsPerSite {
		t.Errorf("%d rows of their own, want %d", n, aiVisitsPerSite)
	}
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_visit_hourly WHERE visitor = ''`); n != 2 {
		t.Errorf("%d rows for the others, want one a service", n)
	}
}

// The rows of an hour have a bound over all sites as well: a catch-all vhost
// takes any Host, and each would have aiVisitsPerSite of them.  A site that is
// on the list keeps the count of the people past it.
func TestAIVisitRowsOfAnHourAreBounded(t *testing.T) {
	defer func(n int) { aiVisitRowsMax = n }(aiVisitRowsMax)
	aiVisitRowsMax = 10
	r, d := aiReader(t)
	now := time.Now().Unix()
	visit := func(site string, i int) {
		r.bumpAIVisit(site, parsed{ip: fmt.Sprintf("10.0.%d.%d", i/250, i%250), ua: uaChrome, ai: "chatgpt", lp: "/guide/"}, now)
	}
	for i := 0; i < 200; i++ {
		visit(fmt.Sprintf("s%d.example", i), i)
		if i%50 == 49 {
			r.flushOnce(true)
		}
	}
	visit("s0.example", 200)
	r.flushOnce(true)
	for _, c := range []struct {
		q    string
		want int
	}{
		{`SELECT SUM(cnt) FROM unmask_ai_visit_hourly`, 201},
		{`SELECT COUNT(*) FROM unmask_ai_visit_hourly WHERE visitor <> ''`, 10},
		{`SELECT COUNT(*) FROM unmask_ai_visit_hourly WHERE visitor = ''`, 2},
		{`SELECT cnt FROM unmask_ai_visit_hourly WHERE visitor = '' AND site = '(other)'`, 190},
		{`SELECT cnt FROM unmask_ai_visit_hourly WHERE visitor = '' AND site = 's0.example'`, 1},
	} {
		if n := aiCount(t, d, c.q); n != c.want {
			t.Errorf("%s: %d, want %d", c.q, n, c.want)
		}
	}
	if n := len(r.ai.visitHour); n > 11 {
		t.Errorf("%d sites counted for the hour, want the 10 with a row and the total", n)
	}
}

// The digest does not give the address away: it is made under the install's
// key.  An IPv6 address counts by its /64, where the same phone has another
// one tomorrow.
func TestAIVisitorDigest(t *testing.T) {
	of := func(ip string) string { return aiVisitorOf("key", ip, uaChrome) }
	bare := sha256.Sum256([]byte("203.0.113.9\x00" + uaChrome))
	if got := of("203.0.113.9"); got == hex.EncodeToString(bare[:8]) || got == aiVisitorOf("another", "203.0.113.9", uaChrome) {
		t.Error("the digest can be made without the key")
	}
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"2001:db8:1:2::1", "2001:db8:1:2:aaaa:bbbb:cccc:dddd", true},
		{"2001:db8:1:2::1", "2001:db8:1:3::1", false},
		{"203.0.113.9", "::ffff:203.0.113.9", true},
		{"203.0.113.9", "203.0.113.10", false},
	} {
		if got := of(c.a) == of(c.b); got != c.same {
			t.Errorf("%s and %s: one visitor %v, want %v", c.a, c.b, got, c.same)
		}
	}
	if of("203.0.113.9") == aiVisitorOf("key", "203.0.113.9", uaChrome+" ") {
		t.Error("two User-Agents on one address are one visitor")
	}

	r, d := aiReader(t)
	r.SetVisitorKey("key")
	r.bumpAIVisit("a.example", parsed{ip: "203.0.113.9", ua: uaChrome, ai: "chatgpt", lp: "/"}, time.Now().Unix())
	r.flushOnce(true)
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_visit_hourly WHERE visitor = ?`, of("203.0.113.9")); n != 1 {
		t.Error("the row's digest is not the one under the key")
	}
}

// The visitors remembered are bounded; past the bound one is still counted,
// and the table still knows them.
func TestAIVisitorMemoryIsBounded(t *testing.T) {
	defer func(n int) { aiVisitorsMax = n }(aiVisitorsMax)
	aiVisitorsMax = 5
	r, d := aiReader(t)
	now := time.Now().Unix()
	for round := 0; round < 2; round++ {
		for i := 0; i < 20; i++ {
			r.bumpAIVisit("a.example", parsed{ip: fmt.Sprintf("10.0.0.%d", i), ua: uaChrome, ai: "chatgpt", lp: "/guide/"}, now)
		}
		r.flushOnce(true)
	}
	if len(r.ai.visitors) > 5 {
		t.Errorf("%d visitors remembered, want at most 5", len(r.ai.visitors))
	}
	if n := aiCount(t, d, `SELECT SUM(cnt) FROM unmask_ai_visit_hourly`); n != 20 {
		t.Errorf("%d people, want 20", n)
	}
}

// A Host is a client's to vary: past the bound its rows go under OtherSite.
func TestAIRowsOfAnHourAreBounded(t *testing.T) {
	defer func(n int) { aiReadKeysMax = n }(aiReadKeysMax)
	aiReadKeysMax = 10
	r, d := aiReader(t)
	now := time.Now().Unix()
	for round := 0; round < 3; round++ {
		for i := 0; i < 40; i++ {
			aiFeed(t, r, aiLine{ts: now, site: fmt.Sprintf("s%d.example", i), why: "name", lp: "/", ua: uaGPT})
		}
		r.flushOnce(true)
	}
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_read_hourly`); n > 22 { // two hours, if one turned meanwhile
		t.Errorf("%d rows, want 11", n)
	}
	if n := aiCount(t, d, `SELECT SUM(page_reads) FROM unmask_ai_read_hourly`); n != 120 {
		t.Errorf("%d reads, want 120", n)
	}
	if n := aiCount(t, d, `SELECT SUM(page_reads) FROM unmask_ai_read_hourly WHERE site = ?`, OtherSite); n != 90 {
		t.Errorf("%d reads under %s, want 90", n, OtherSite)
	}
}

// The lists of pages stay for the day, and each holds a sketch: a client that
// varies its Host gets no more of them than aiPageListsMax, and the reads past
// it are listed together.
func TestAIPageListsOfADayAreBounded(t *testing.T) {
	defer func(n int) { aiPageListsMax = n }(aiPageListsMax)
	aiPageListsMax = 10
	r, d := aiReader(t)
	now := time.Now().Unix()
	const hosts = 200
	for i := 0; i < hosts; i++ {
		aiFeed(t, r, aiLine{ts: now, site: fmt.Sprintf("s%d.example", i), why: "name", lp: "/", ua: uaDiffbot})
		if i%50 == 49 {
			r.flushOnce(true)
		}
	}
	if n := len(r.ai.pages); n > 12 { // OtherSite's, and one more if the day turned
		t.Errorf("%d lists are held, want 11", n)
	}
	if n := aiCount(t, d, `SELECT COUNT(DISTINCT site) FROM unmask_ai_page_daily`); n > 12 {
		t.Errorf("rows of %d sites, want 11", n)
	}
	if n := aiCount(t, d, `SELECT SUM(cnt) FROM unmask_ai_page_daily`); n != hosts {
		t.Errorf("%d reads of pages, want %d", n, hosts)
	}
}

// Where an hour's rows are all taken, the page goes where its read went.
func TestAIPageIsListedUnderTheSiteItsReadCountsFor(t *testing.T) {
	defer func(n int) { aiReadKeysMax = n }(aiReadKeysMax)
	aiReadKeysMax = 10
	r, d := aiReader(t)
	now := time.Now().Unix()
	for i := 0; i < 40; i++ {
		aiFeed(t, r, aiLine{ts: now, site: fmt.Sprintf("s%d.example", i), why: "name", lp: "/", ua: uaDiffbot})
	}
	r.flushOnce(true)
	for _, q := range []string{
		`SELECT SUM(page_reads) FROM unmask_ai_read_hourly WHERE site = ?`,
		`SELECT SUM(cnt) FROM unmask_ai_page_daily WHERE site = ?`,
	} {
		if n := aiCount(t, d, q, OtherSite); n != 30 {
			t.Errorf("%s: %d, want 30", q, n)
		}
	}
}

// A flush that fails loses nothing, and counts nothing twice.
func TestAICountsSurviveAFailedFlush(t *testing.T) {
	r, d := aiReader(t)
	feed := func() {
		aiFeed(t, r, aiLine{why: "name", lp: "/guide/", ua: uaGPT})
		aiFeed(t, r, aiLine{why: "name", lp: "/a.png", rq: ReqFile, ua: uaGPT})
	}
	feed()
	aiFeed(t, r, aiLine{why: "name", lp: "/guide/", sfd: "document", ai: "chatgpt", ua: uaChrome, ip: ipSomeone})
	// The last of the three tables is away: what the flush wrote before it
	// came to it is rolled back.
	if _, err := d.Exec(`ALTER TABLE unmask_ai_visit_hourly RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	r.flushOnce(true)
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_read_hourly`); n != 0 {
		t.Fatalf("%d rows of a flush that failed", n)
	}
	feed()
	if _, err := d.Exec(`ALTER TABLE away RENAME TO unmask_ai_visit_hourly`); err != nil {
		t.Fatal(err)
	}
	r.flushOnce(true)
	r.flushOnce(true)
	for q, want := range map[string]int{
		`SELECT SUM(page_reads) FROM unmask_ai_read_hourly`: 2,
		`SELECT SUM(files) FROM unmask_ai_read_hourly`:      2,
		`SELECT SUM(cnt) FROM unmask_ai_page_daily`:         2,
		`SELECT SUM(cnt) FROM unmask_ai_visit_hourly`:       1,
	} {
		if n := aiCount(t, d, q); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}
}

// Since when the page knows: the first line that carries the fields, kept
// once, and not moved by the next process.
func TestAIRecordKnowsWhenItBegan(t *testing.T) {
	d := handoverDB(t)
	r := Start("", d)
	defer r.Close()
	load := func() int64 {
		var st db.AIReadsRecord
		if _, err := d.LoadMaintState(context.Background(), db.MaintAIReads, &st); err != nil {
			t.Fatal(err)
		}
		return st.Since
	}
	// A line of the configuration before: nothing begins.
	old := letLine(time.Now().Unix(), "shop.example.com", "", ipVendor, "name", "/guide/", uaGPT)
	r.onLine(old)
	r.flushOnce(true)
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_read_hourly`); n != 0 || load() != 0 {
		t.Errorf("a line without the fields: %d rows, since %d", n, load())
	}
	began := time.Now().Unix() - 100
	r.onLine(aiLine{ts: began, why: "name", lp: "/", sfd: "document", ua: uaChrome}.String()) // nobody's read: the record begins all the same
	r.flushOnce(true)
	if got := load(); got != began {
		t.Errorf("since = %d, want %d", got, began)
	}
	next := &Reader{d: d}
	aiFeed(t, next, aiLine{why: "name", lp: "/guide/", ua: uaDiffbot})
	next.flushOnce(true)
	if got := load(); got != began {
		t.Errorf("the next process moved it to %d", got)
	}
}
