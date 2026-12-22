package nginxlog

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestMariaDB_AIReadsFlush: the three upserts of the "read by AI" count in
// MariaDB's dialect, with values as wide as a line can carry: its strict mode
// refuses a wider one than the column, and with it every aggregate of the
// flush.  The counters add up over two flushes, a page's hours are merged,
// two pages that differ in a letter's case are two rows, a page that leaves
// the list goes to the rest with the sketch of its path, and a person counts
// once whichever process saw them.
func TestMariaDB_AIReadsFlush(t *testing.T) {
	r, d := mariadbReader(t)
	r.crawlerInRange = func(_, ip string) bool { return ip == ipVendor }
	const site = "nginxlog-mariadb-ai"
	for _, tb := range []string{"unmask_ai_read_hourly", "unmask_ai_page_daily", "unmask_ai_visit_hourly"} {
		if _, err := d.Exec(`DELETE FROM `+tb+` WHERE site = ?`, site); err != nil {
			t.Fatal(err)
		}
	}
	defer func(n int) { aiPagesPerSite = n }(aiPagesPerSite)
	aiPagesPerSite = 4
	wide := "/" + strings.Repeat("ガ", 400)
	feed := func(r *Reader) {
		t.Helper()
		aiFeed(t, r, aiLine{site: site, why: "name", lp: "/Guide", ua: uaGPT})
		aiFeed(t, r, aiLine{site: site, why: "name", lp: "/guide", ua: uaGPT})
		aiFeed(t, r, aiLine{site: site, why: "name", lp: wide, ua: uaBook})
		aiFeed(t, r, aiLine{site: site, why: "name", lp: "/a.png", rq: ReqFile, ua: uaGPT})
		aiFeed(t, r, aiLine{site: site, why: "name", lp: "/guide", ua: uaGPT, ip: ipSomeone})
		aiFeed(t, r, aiLine{site: site, why: "name", lp: wide, sfd: "document", ai: "perplexity", ua: uaChrome, ip: ipSomeone})
		r.flushOnce(true)
	}
	feed(r)
	feed(r)
	next, _ := mariadbReader(t) // the daemon started again
	next.crawlerInRange = r.crawlerInRange
	feed(next)

	for q, want := range map[string]int{
		`SELECT SUM(page_reads) FROM unmask_ai_read_hourly WHERE site = ? AND ident = 'range'`:                          9,
		`SELECT SUM(files) FROM unmask_ai_read_hourly WHERE site = ? AND ident = 'range'`:                               3,
		`SELECT SUM(page_reads) FROM unmask_ai_read_hourly WHERE site = ? AND ident = 'spoof'`:                          3,
		`SELECT SUM(cnt) FROM unmask_ai_page_daily WHERE site = ? AND path = '/Guide'`:                                  3,
		`SELECT SUM(cnt) FROM unmask_ai_page_daily WHERE site = ? AND path = '/guide'`:                                  3,
		`SELECT MAX(CHAR_LENGTH(path)) FROM unmask_ai_page_daily WHERE site = ?`:                                        aiPathWidth,
		`SELECT SUM(cnt) FROM unmask_ai_visit_hourly WHERE site = ? AND service = 'perplexity'`:                         1,
		`SELECT MAX(CHAR_LENGTH(path)) FROM unmask_ai_visit_hourly WHERE site = ?`:                                      aiPathWidth,
		`SELECT COUNT(*) FROM unmask_ai_read_hourly WHERE site = ? AND page_reads > 0 AND last_read < 1700000000`:       0,
		`SELECT COUNT(*) FROM unmask_ai_page_daily WHERE site = ? AND (hours NOT LIKE '%:%' OR last_read < 1700000000)`: 0,
	} {
		if n := aiCount(t, d, q, site); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}

	// Six more pages on a list of four: no read is lost, and the ones that
	// left are a count and a sketch.
	for i := 0; i < 6; i++ {
		aiFeed(t, r, aiLine{site: site, why: "name", lp: fmt.Sprintf("/p/%d", i), ua: uaGPT})
	}
	r.flushOnce(true)
	if n := aiCount(t, d, `SELECT SUM(cnt) FROM unmask_ai_page_daily WHERE site = ?`, site); n != 15 {
		t.Errorf("the rows add up to %d reads, want 15", n)
	}
	if n := aiCount(t, d, `SELECT COUNT(DISTINCT path) FROM unmask_ai_page_daily WHERE site = ? AND path <> '' AND bucket_day = ?`,
		site, time.Now().Unix()/86400); n > aiPagesPerSite {
		t.Errorf("%d pages have a row, want at most %d", n, aiPagesPerSite)
	}
	if n := aiCount(t, d, `SELECT COUNT(*) FROM unmask_ai_page_daily WHERE site = ? AND path = '' AND LENGTH(paths) > 0`, site); n == 0 {
		t.Error("the pages past the list left no sketch")
	}
	// People past the hour's list, in two flushes: one row, added to.
	r2, _ := mariadbReader(t)
	for i := 0; i < aiVisitsPerSite+20; i++ {
		r2.bumpAIVisit(site, parsed{ip: fmt.Sprintf("10.0.0.%d", i), ua: uaChrome, ai: "claude", lp: "/guide"}, time.Now().Unix())
		if i == aiVisitsPerSite+9 {
			r2.flushOnce(true)
		}
	}
	r2.flushOnce(true)
	if n := aiCount(t, d, `SELECT SUM(cnt) FROM unmask_ai_visit_hourly WHERE site = ? AND service = 'claude'`, site); n != aiVisitsPerSite+20 {
		t.Errorf("%d people, want %d", n, aiVisitsPerSite+20)
	}
	for _, tb := range []string{"unmask_ai_read_hourly", "unmask_ai_page_daily", "unmask_ai_visit_hourly"} {
		if _, err := d.Exec(`DELETE FROM `+tb+` WHERE site = ?`, site); err != nil {
			t.Fatal(err)
		}
	}
}
