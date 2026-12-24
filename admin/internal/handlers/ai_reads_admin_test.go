package handlers

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aiagents"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// aiPage is the page with a database behind it.
type aiPage struct {
	t *testing.T
	d *db.DB
	h *Handler
	s settings.Settings
}

func newAIPage(t *testing.T) *aiPage {
	t.Helper()
	p := &aiPage{t: t, d: migratedDB(t)}
	p.h = &Handler{DB: p.d}
	p.s.Server.BasePath = "/unmask"
	p.s.NginxLog.Enabled = true
	p.h.SetSettings(p.s)
	return p
}

func (p *aiPage) exec(q string, args ...any) {
	p.t.Helper()
	if _, err := p.d.Exec(q, args...); err != nil {
		p.t.Fatalf("%s: %v", q, err)
	}
}

// began says when the record begins.
func (p *aiPage) began(at time.Time) {
	p.t.Helper()
	if err := p.d.SaveMaintState(context.Background(), db.MaintAIReads, db.AIReadsRecord{Since: at.Unix()}); err != nil {
		p.t.Fatal(err)
	}
}

// read puts n reads of a page down, as the log reader does.
func (p *aiPage) read(at time.Time, site, crawler, ident, path string, n int) {
	p.t.Helper()
	h := at.Unix() / 3600
	p.exec(`INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, page_reads, last_read) VALUES (?,?,?,?,?,?)
		ON CONFLICT(bucket_hour, site, crawler, ident) DO UPDATE SET page_reads = page_reads + excluded.page_reads, last_read = MAX(last_read, excluded.last_read)`,
		h, site, crawler, ident, n, at.Unix())
	if ident == aiagents.IdentSpoof {
		return
	}
	var hours string
	_ = p.d.QueryRow(`SELECT hours FROM unmask_ai_page_daily WHERE bucket_day = ? AND site = ? AND path = ? AND crawler = ?`, h/24, site, path, crawler).Scan(&hours)
	hs := aiagents.AddHour(aiagents.ParseHours(hours), int(h%24), n)
	cnt := 0
	for _, x := range hs {
		cnt += x.N
	}
	p.exec(`INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours, last_read) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(bucket_day, site, path, crawler) DO UPDATE SET cnt = excluded.cnt, hours = excluded.hours, last_read = MAX(last_read, excluded.last_read)`,
		h/24, site, path, crawler, cnt, aiagents.FormatHours(hs), at.Unix())
}

func (p *aiPage) visit(at time.Time, site, service, visitor, path string) {
	p.t.Helper()
	p.exec(`INSERT INTO unmask_ai_visit_hourly (bucket_hour, site, service, visitor, cnt, seen_at, path) VALUES (?,?,?,?,1,?,?)`,
		at.Unix()/3600, site, service, visitor, at.Unix(), path)
}

func (p *aiPage) get(role, query string, with ...func(*http.Request)) string {
	p.t.Helper()
	req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/ai-reads/"+query, nil), role)
	req.Header.Set("Accept-Language", "en")
	for _, f := range with {
		f(req)
	}
	rr := httptest.NewRecorder()
	p.h.AdminAIReadsIndex(rr, req)
	if rr.Code != http.StatusOK {
		p.t.Fatalf("GET %s: %d %s", query, rr.Code, rr.Body.String())
	}
	if !strings.HasSuffix(strings.TrimSpace(rr.Body.String()), "</html>") {
		p.t.Fatalf("the page stops in the middle: %.300s", rr.Body.String()[max(0, rr.Body.Len()-300):])
	}
	return rr.Body.String()
}

var htmlTag = regexp.MustCompile(`<[^>]*>`)

// words is the text of the element that starts at the first sign of mark, up
// to end.
func words(t *testing.T, body, mark, end string) string {
	t.Helper()
	i := strings.Index(body, mark)
	if i < 0 {
		t.Fatalf("the page has no %s", mark)
	}
	i += strings.LastIndex(body[:i], "<") - i
	rest := body[i:]
	if j := strings.Index(rest, end); j >= 0 {
		rest = rest[:j]
	}
	return strings.Join(strings.Fields(html.UnescapeString(htmlTag.ReplaceAllString(rest, " "))), " ")
}

func hasWords(t *testing.T, where, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s: %q lacks %q", where, got, w)
		}
	}
}

// The page: how often, for what, by whom, which page, who came, who posed.
func TestAIReadsPage(t *testing.T) {
	p := newAIPage(t)
	now := time.Now().UTC()
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days).Add(-time.Minute) }
	p.began(ago(80))
	const site = "a.example"
	p.read(ago(1), site, "GPTBot", "range", "/guide/", 20)
	p.read(ago(2), site, "GPTBot", "range", "/", 3)
	p.read(ago(2), site, "OAI-SearchBot", "range", "/", 4)
	p.read(ago(3), site, "Claude-User", "own", "/%E3%82%AC%E3%82%A4%E3%83%89/<b>", 2)
	p.read(ago(3), site, "Claude-User", "range", "/guide/", 1)
	p.read(ago(4), site, "CCBot", "claim", "/", 5)
	p.read(ago(5), site, "GPTBot", "spoof", "", 7)
	p.read(ago(5), site, "A-Bot-Of-A-Newer-Version", "claim", "/", 1000)
	p.exec(`UPDATE unmask_ai_read_hourly SET robots = 6, held = 2, missing = 1 WHERE crawler = 'GPTBot' AND ident = 'range' AND page_reads = 20`)
	p.exec(`UPDATE unmask_ai_read_hourly SET held = 30 WHERE ident = 'spoof'`)
	p.read(ago(40), site, "GPTBot", "range", "/guide/", 25)
	p.read(ago(40), site, "Bytespider", "claim", "/old", 3)
	p.visit(ago(1), site, "chatgpt", "v1", "/guide/")
	p.visit(ago(6), site, "copilot", "v2", "/")
	p.visit(ago(41), site, "chatgpt", "v3", "/guide/")

	body := p.get("admin", "")
	tile := func(name string) string {
		return words(t, body, `data-tile="`+name+`"`, `</div>
    </div>`)
	}
	hasWords(t, "reads", tile("reads"), "Times read 35 reads", "The 30 days before: 28 reads (+25%)")
	hasWords(t, "pages", tile("pages"), "Pages read 3 pages", "The 30 days before: 2 pages")
	hasWords(t, "people", tile("people"), "People sent by AI 2 people", "1 person for every 18 reads", "The 30 days before: 1 person")
	hasWords(t, "spoofed", tile("spoofed"), "Posing as an AI 37 requests", "Not in the times read", "The 30 days before: 0 requests")

	legend := words(t, body, `id="ai-legend"`, `<div id="ai-chart"`)
	hasWords(t, "legend", legend, "Training 28 reads", "Search 4 reads", "Answering 3 reads")

	row := func(attr string) string { return words(t, body, attr, "</tr>") }
	hasWords(t, "OpenAI", row(`data-company="OpenAI"`), "OpenAI ChatGPT 27", "GPTBot 23", "OAI-SearchBot 4", "25 reads, 1 person", "1 person")
	hasWords(t, "Microsoft, which has no crawler here", row(`data-company="Microsoft"`), "Microsoft Copilot 0", "0 reads, 0 people", "1 person —")
	hasWords(t, "ByteDance, which read before and not since", row(`data-company="ByteDance"`), "3 reads, 0 people", "0 people —")
	if strings.Contains(body, `data-company="Meta"`) {
		t.Error("a company that neither read nor sent anybody has a row")
	}
	if i, j := strings.Index(body, `data-company="OpenAI"`), strings.Index(body, `data-company="Common Crawl"`); i < 0 || j < 0 || i > j {
		t.Error("the company that read most is not first")
	}
	hasWords(t, "GPTBot", row(`data-crawler="GPTBot"`), "GPTBot Training 23 25", "IP range verified", "/guide/ 20 reads", "Pass Settings")
	hasWords(t, "Claude-User", row(`data-crawler="Claude-User"`), "IP range verified 1 read, From the user", "(Claude Code) 2 reads", "/ガイド/")
	hasWords(t, "CCBot", row(`data-crawler="CCBot"`), "By name only")
	hasWords(t, "Bytespider", row(`data-crawler="Bytespider"`), "Training 0 3 — —")
	quiet := words(t, body, `id="ai-quiet"`, "</p>")
	hasWords(t, "the ones that did not come", quiet, "PerplexityBot", "ClaudeBot")
	if strings.Contains(quiet, "Bytespider") || strings.Contains(quiet, "GPTBot") {
		t.Errorf("a crawler of the period or the one before is said not to have come: %s", quiet)
	}

	pages := words(t, body, `id="ai-pages"`, "</table>")
	hasWords(t, "pages", pages, "/guide/ 21 GPTBot 20 reads", "/ 12 CCBot 5 reads")
	if strings.Contains(body, "/<b>") || !strings.Contains(body, "/ガイド/&lt;b&gt;") {
		t.Error("a path is not escaped")
	}
	visits := words(t, body, `id="ai-visits"`, "</table>")
	hasWords(t, "people", visits, "ChatGPT /guide/", "Copilot /")
	hasWords(t, "posing", row(`data-crawler="GPTBot"><td class="w">GPTBot</td><td class="n"><b>`), "GPTBot 37 30 7")
	hasWords(t, "how it is counted", words(t, body, `id="ai-how"`, "</details>"), "81 requests came under an AI's name; 35 of them count", "Checked robots.txt 6", "Challenged or stopped 2", "Posing as an AI 37")
	if strings.Contains(body, "A-Bot-Of-A-Newer-Version</b>") || strings.Contains(body, "1,0") {
		t.Error("a crawler this version does not know is in the figures")
	}
	if !strings.Contains(body, `class="active">Stats</a>`) {
		t.Error("the menu does not say this is one of the statistics")
	}
	if !strings.Contains(body, `href="/unmask/admin/let-through/"`) {
		t.Error("no link to why a forged name was let through")
	}

	// Who may only look sees the same figures, and no link to a page that
	// would turn them away.
	view := p.get("viewer", "")
	hasWords(t, "a viewer", words(t, view, `data-tile="reads"`, `</div>
    </div>`), "35 reads")
	for _, gone := range []string{"/admin/settings/", "/admin/let-through/"} {
		if strings.Contains(view, gone) {
			t.Errorf("a viewer is shown a link to %s", gone)
		}
	}
	hasWords(t, "a viewer's crawler row", words(t, view, `data-crawler="GPTBot"`, "</tr>"), "Pass")
}

// The period is one of the three on offer, in the reader's own days, and one
// the record does not cover is not held against anything.
func TestAIReadsPagePeriods(t *testing.T) {
	p := newAIPage(t)
	tokyo, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		t.Skip("no time zone data")
	}
	now := time.Now()
	y, m, d := now.In(tokyo).Date()
	midnight := time.Date(y, m, d, 0, 0, 0, 0, tokyo)
	p.began(midnight.AddDate(0, 0, -20))
	p.read(midnight.AddDate(0, 0, -6), "a.example", "GPTBot", "range", "/first-hour-of-the-week", 1)
	p.read(midnight.AddDate(0, 0, -6).Add(-time.Hour), "a.example", "GPTBot", "range", "/hour-before-it", 1)
	p.read(midnight.AddDate(0, 0, -7), "a.example", "GPTBot", "range", "/first-hour-of-the-week-before", 1)
	// The week before is counted up to this time of day.
	before := "The 7 days before: 1 read too"
	if now.In(tokyo).Hour() == 23 {
		before = "The 7 days before: 2 reads"
	}
	in := func(tz string) func(*http.Request) {
		return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: tzCookieName, Value: tz}) }
	}
	reads := func(body string) string {
		return words(t, body, `data-tile="reads"`, `</div>
    </div>`)
	}

	week := p.get("viewer", "?days=7", in("Asia%2FTokyo"))
	hasWords(t, "a week in Tokyo", reads(week), "1 read ", before)
	hasWords(t, "the week's meta", words(t, week, `id="ai-meta"`, "</div>"), midnight.AddDate(0, 0, -6).Format("2006-01-02"), midnight.Format("2006-01-02"), "Asia/Tokyo")
	if strings.Contains(week, `id="ai-since"`) {
		t.Error("a period the record covers says when the record begins")
	}
	days := week[strings.Index(week, `id="ai-days"`):]
	if n := strings.Count(days[:strings.Index(days, "</table>")], "data-day="); n != 7 {
		t.Errorf("%d days in the table, want 7", n)
	}
	month := p.get("viewer", "?days=30", in("Asia%2FTokyo"))
	hasWords(t, "a month", reads(month), "3 reads", "Not enough on record for the 30 days before")
	if !strings.Contains(month, `id="ai-since"`) {
		t.Error("a period that begins before the record does not say so")
	}
	// A day before the record is no day without a read.
	day := func(n int) string {
		return words(t, month, `data-day="`+midnight.AddDate(0, 0, -n).Format("2006-01-02")+`"`, "</tr>")
	}
	hasWords(t, "a day before the record", day(21), ") — — — —")
	hasWords(t, "the day it begins", day(20), ") 0 0 0 0")
	hasWords(t, "the day of the read", day(6), ") 1 0 0 1")
	for _, q := range []string{"?days=7", "?days=30", "?days=90", "?days=8", "?days=-1", "?days=x", ""} {
		body := p.get("viewer", q)
		want := "30"
		if q == "?days=7" || q == "?days=90" {
			want = strings.TrimPrefix(q, "?days=")
		}
		if !strings.Contains(body, `<a href="?days=`+want+`" class="active"`) {
			t.Errorf("%q does not open the %s days", q, want)
		}
	}
}

// One site, by the picker every page has; with more than one in the lists
// each path says whose it is.
func TestAIReadsPageOfOneSite(t *testing.T) {
	p := newAIPage(t)
	at := time.Now().Add(-time.Minute)
	p.began(at.AddDate(0, 0, -80))
	p.read(at, "a.example", "GPTBot", "range", "/only-a", 2)
	p.read(at, "b.example", "CCBot", "claim", "/only-b", 3)
	p.visit(at, "b.example", "claude", "v1", "/only-b")
	all := p.get("viewer", "")
	hasWords(t, "every site", words(t, all, `id="ai-pages"`, "</table>"), "a.example /only-a", "b.example /only-b")
	hasWords(t, "every site", words(t, all, `id="ai-meta"`, "</div>"), "All sites")
	one := p.get("viewer", "", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "unmask_site", Value: "b.example"}) })
	hasWords(t, "one site", words(t, one, `data-tile="reads"`, `</div>
    </div>`), "3 reads")
	if strings.Contains(one, "/only-a") || strings.Contains(words(t, one, `id="ai-pages"`, "</table>"), "b.example") {
		t.Error("the page of one site has another's page, or names its own at every path")
	}
}

// Before the first line that can be counted, and when the database does not
// answer: said, and no zero in its place.
func TestAIReadsPageWithoutFigures(t *testing.T) {
	p := newAIPage(t)
	body := p.get("viewer", "")
	hasWords(t, "nothing yet", words(t, body, `id="ai-empty"`, "</section>"), "Nothing counted yet", "reload")
	if strings.Contains(body, `id="ai-tiles"`) {
		t.Error("zeroes are shown for what has not been counted")
	}
	p.began(time.Now().AddDate(0, 0, -80))
	hasWords(t, "a site nobody read", words(t, p.get("viewer", ""), `data-tile="reads"`, `</div>
    </div>`), "0 reads", "The 30 days before: 0 reads too")

}

// A part the database does not answer for says so, and claims no zero; the
// others keep their figures.
func TestAIReadsPageUnreadParts(t *testing.T) {
	p := newAIPage(t)
	now := time.Now()
	p.began(now.AddDate(0, 0, -80))
	p.read(now.Add(-time.Minute), "a.example", "GPTBot", aiagents.IdentRange, "/one", 3)
	p.read(now.AddDate(0, 0, -40), "a.example", "GPTBot", aiagents.IdentRange, "/one", 41)
	p.read(now.Add(-time.Minute), "a.example", "ClaudeBot", aiagents.IdentSpoof, "", 2)
	p.visit(now.Add(-time.Minute), "a.example", "chatgpt", "0123456789abcdef", "/one")

	const unread = "This part could not be read."
	tile := func(body, name string) string {
		return words(t, body, `data-tile="`+name+`"`, `</div>
    </div>`)
	}
	parts := map[string][2]string{ // what each part of the page is cut out by
		"daily":     {`<h2>Reads by day`, "</section>"},
		"companies": {`id="ai-companies"`, "</section>"},
		"pages":     {`id="ai-pages"`, "</section>"},
		"people":    {`id="ai-visits"`, "</section>"},
		"spoofs":    {`id="ai-spoofs"`, "</section>"},
		"how":       {`id="ai-how"`, "</details>"},
	}
	for _, c := range []struct {
		table  string
		tiles  map[string]string // what each figure reads
		unread []string          // the parts that say they could not be read
	}{
		{"unmask_ai_page_daily", map[string]string{
			"reads": "3 reads The 30 days before: 41 reads", "pages": "— The 30 days before could not be read", "people": "1 person", "spoofed": "2 requests",
		}, []string{"pages"}},
		{"unmask_ai_read_hourly", map[string]string{
			"reads": "— The 30 days before could not be read", "pages": "1 page", "people": "1 person", "spoofed": "—",
		}, []string{"daily", "companies", "spoofs", "how"}},
		{"unmask_ai_visit_hourly", map[string]string{
			"reads": "3 reads", "pages": "1 page", "people": "— The 30 days before could not be read", "spoofed": "2 requests",
		}, []string{"people"}},
	} {
		p.exec(`ALTER TABLE ` + c.table + ` RENAME TO away`)
		body := p.get("viewer", "")
		p.exec(`ALTER TABLE away RENAME TO ` + c.table)
		hasWords(t, c.table+": the banner", words(t, body, `id="ai-query-err"`, "</div>"), "could not be read")
		for name, want := range c.tiles {
			hasWords(t, c.table+": the figure "+name, tile(body, name), want)
		}
		for name, cut := range parts {
			got, want := words(t, body, cut[0], cut[1]), slices.Contains(c.unread, name)
			if strings.Contains(got, unread) != want {
				t.Errorf("%s: the part %s says it could not be read: %v, want %v:\n%s", c.table, name, !want, want, got)
			}
			for _, none := range []string{"0 reads in this period", "0 people in this period", "0 requests in this period"} {
				if strings.Contains(got, none) {
					t.Errorf("%s: the part %s claims there was nothing:\n%s", c.table, name, got)
				}
			}
		}
		if c.table == "unmask_ai_visit_hourly" {
			hasWords(t, "the company that sent somebody", words(t, body, `id="ai-companies"`, "</section>"), "OpenAI", "—")
		}
	}
	if body := p.get("viewer", ""); strings.Contains(body, unread) || strings.Contains(body, `id="ai-query-err"`) {
		t.Error("with every table back the page still says a part could not be read")
	}
}

// Both languages have every text the page can ask for.
func TestAIReadsTextsExist(t *testing.T) {
	var keys []string
	for _, p := range aiagents.Purposes {
		keys = append(keys, "purpose."+string(p), "purpose."+string(p)+".why")
	}
	for _, k := range []string{aiagents.IdentRange, aiagents.IdentClaim, aiagents.IdentOwn} {
		keys = append(keys, "ident."+k)
	}
	for _, k := range append([]string{"page"}, aiHowOrder...) {
		keys = append(keys, "how."+k)
	}
	for _, k := range []string{"reads", "pages", "people", "requests"} {
		keys = append(keys, "n."+k, "n."+k+".one", "unit."+k, "unit."+k+".one")
	}
	for _, lang := range i18n.SupportedLangs {
		for _, k := range keys {
			if v := i18n.T(lang, "ai_reads."+k); v == "ai_reads."+k {
				t.Errorf("%s: no text for ai_reads.%s", lang, k)
			}
		}
	}
}

func TestReadablePath(t *testing.T) {
	for in, want := range map[string]string{
		"/plain/path":                     "/plain/path",
		"/%E3%82%AC%E3%82%A4%E3%83%89/":   "/ガイド/",
		"/caf%c3%a9":                      "/café",
		"/a%2Fb%20c%25":                   "/a%2Fb%20c%25", // part of how it is written
		"/%0d%0aX":                        "/%0d%0aX",
		"/%E2%80%AEgnp.exe":               "/%E2%80%AEgnp.exe", // turns the text around it
		"/%E3%82%AC%E3%82":                "/ガ%E3%82",          // cut
		"/%E3%82%AC%E3%8":                 "/ガ%E3%8",
		"/%FF%FE%zz%":                     "/%FF%FE%zz%",
		"/%F0%9F%98%80":                   "/😀",
		"/100%":                           "/100%",
		"/%E3%82%AC" + "/%C2%A0" + "/%7F": "/ガ/%C2%A0/%7F",
	} {
		if got := readablePath(in); got != want {
			t.Errorf("readablePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAIAgainstThePeriodBefore(t *testing.T) {
	for _, c := range []struct {
		n, prev int
		known   bool
		want    string
	}{
		{149, 124, true, "前の 30 日は 124 回 (+20%)"},
		{46, 619, true, "前の 30 日は 619 回 (−93%)"},
		{35, 35, true, "前の 30 日も 35 回"},
		{3, 19, true, "前の 30 日は 19 回"}, // too few for a percentage
		{12345, 1000, true, "前の 30 日は 1,000 回 (+1,135%)"},
		{5, 0, true, "前の 30 日は 0 回"},
		{5, 0, false, "前の 30 日は記録が足りない"},
	} {
		if got := aiAgainst(i18n.LangJA, 30, "reads", aiFigure{N: c.n, Prev: c.prev, PrevKnown: c.known}); got != c.want {
			t.Errorf("%d against %d: %q, want %q", c.n, c.prev, got, c.want)
		}
	}
	// A number of pages can be an estimate, and says so on either side.
	now := time.Now()
	span := dashboard.NewAISpan(30, now, time.UTC)
	v := buildAIReadsView(i18n.LangJA, span, "", settings.Nginx{}, aiReadsData{
		since:     now.AddDate(0, 0, -80).Unix(),
		pages:     dashboard.AIPages{Count: 900},
		prevPages: dashboard.AIPages{Count: 800, Estimated: true},
	})
	if got, want := v.Pages.Against, "前の 30 日は約 800 ページ (+13%)"; got != want || v.Pages.Estimated {
		t.Errorf("against an estimate: %q (now estimated: %v), want %q", got, v.Pages.Estimated, want)
	}
	if got, want := aiAgainst(i18n.LangEN, 30, "pages", aiFigure{N: 800, Prev: 800, PrevKnown: true, PrevAbout: true}), "The 30 days before: about 800 pages too"; got != want {
		t.Errorf("the same as an estimate: %q, want %q", got, want)
	}
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567"} {
		if got := aiComma(n); got != want {
			t.Errorf("aiComma(%d) = %s", n, got)
		}
	}
}

// How the site treats a crawler is what its operator set, for the crawler or
// for its group; one the crawler list does not name gets the usual checks.
func TestAICrawlerMode(t *testing.T) {
	groups := aiPatternGroups()
	mode := func(name string, sb settings.SearchBotsConfig) string {
		return aiCrawlerMode(aiagents.ByName(name), groups, sb)
	}
	var none settings.SearchBotsConfig
	if got := mode("GPTBot", none); got != "white" {
		t.Errorf("GPTBot as shipped: %s, want white", got)
	}
	if got := mode("MistralAI-Training", none); got != "none" {
		t.Errorf("a crawler the list has no entry for: %s, want none", got)
	}
	cat := groups[aiagents.ByName("GPTBot").Pattern]
	set := settings.SearchBotsConfig{UpstreamGroupMode: map[string]string{cat: "black"}}
	if got := mode("GPTBot", set); got != "black" {
		t.Errorf("GPTBot with its group %s stopped: %s", cat, got)
	}
	set.UpstreamPatternMode = map[string]string{aiagents.ByName("GPTBot").Pattern: "none"}
	if got := mode("GPTBot", set); got != "none" {
		t.Errorf("GPTBot set by itself: %s", got)
	}
}

// A page with more in it than its lists open with has the rest behind a
// button, and says how many it does not list.
func TestAIReadsPageLongLists(t *testing.T) {
	p := newAIPage(t)
	at := time.Now().Add(-time.Minute)
	p.began(at.AddDate(0, 0, -80))
	for i := 0; i < aiPagesListed+7; i++ {
		p.read(at, "a.example", "GPTBot", "range", fmt.Sprintf("/p/%03d", i), 1)
	}
	for i := 0; i < aiVisitsShown+4; i++ {
		p.visit(at, "a.example", "chatgpt", fmt.Sprint("v", i), "/")
	}
	body := p.get("viewer", "")
	pages := body[strings.Index(body, `id="ai-pages"`):strings.Index(body, `id="ai-visits"`)]
	if n, hidden := strings.Count(pages, "<tr"), strings.Count(pages, `<tr class="extra" hidden`); n != 1+aiPagesListed || hidden != aiPagesListed-aiPagesShown {
		t.Errorf("%d rows of pages, %d of them hidden; want %d and %d", n-1, hidden, aiPagesListed, aiPagesListed-aiPagesShown)
	}
	hasWords(t, "the rest of the pages", pages, "Show 185 more", "And 7 more pages.")
	visits := body[strings.Index(body, `id="ai-visits"`):]
	hasWords(t, "the rest of the people", visits, "Show 4 more")
	hasWords(t, "ties", words(t, body, `data-crawler="GPTBot"`, "</tr>"), "207 pages, 1 each")
}

// "default" in the site picker is every site, to the pages as to the reads.
func TestAIReadsOfTheDefaultSite(t *testing.T) {
	p := newAIPage(t)
	at := time.Now().Add(-time.Minute)
	p.began(at.AddDate(0, 0, -80))
	p.read(at, "a.example", "GPTBot", "range", "/only-a", 2)
	body := p.get("viewer", "", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "unmask_site", Value: "default"})
	})
	const end = "</div>\n    </div>"
	hasWords(t, "reads", words(t, body, `data-tile="reads"`, end), "2 reads")
	hasWords(t, "pages", words(t, body, `data-tile="pages"`, end), "1 page")
	hasWords(t, "the heading", words(t, body, `id="ai-meta"`, "</div>"), "All sites")
	// The pages of several sites are told apart, as without a site picked.
	p.read(at, "b.example", "GPTBot", "range", "/only-b", 1)
	body = p.get("viewer", "", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "unmask_site", Value: "default"})
	})
	for _, site := range []string{"a.example", "b.example"} {
		if !strings.Contains(body, `<span class="cp-site cellpop">`+site+`</span>`) {
			t.Errorf("the pages do not say which are %s's", site)
		}
	}
}

// With the access log turned off nothing is counted, and no reload of nginx
// changes that: the page says so, before the first line and after.
func TestAIReadsSaysThatTheLogIsOff(t *testing.T) {
	p := newAIPage(t)
	p.s.NginxLog.Enabled = false
	p.h.SetSettings(p.s)
	const off, set = "it is turned off", `href="/unmask/admin/settings/retention/"`
	body := p.get("admin", "")
	empty := words(t, body, `id="ai-empty"`, "</section>")
	hasWords(t, "nothing yet", empty, off)
	if strings.Contains(empty, "reload") || strings.Contains(body, `id="ai-feed-off"`) {
		t.Errorf("before the first line: %q", empty)
	}
	p.began(time.Now().AddDate(0, 0, -80))
	body = p.get("admin", "")
	hasWords(t, "counted once", words(t, body, `id="ai-feed-off"`, "</p>"), off, "Settings")
	if !strings.Contains(body, set) {
		t.Error("no way to where it is turned on")
	}
	if strings.Contains(p.get("viewer", ""), set) {
		t.Error("a viewer is sent to a page they may not open")
	}
	p.s.NginxLog.Enabled = true
	p.h.SetSettings(p.s)
	if strings.Contains(p.get("viewer", ""), `id="ai-feed-off"`) {
		t.Error("it is on, and the page says that it is off")
	}
}

// The sites that are counted together have no address: no path of theirs
// opens https://(other)/.
func TestAIReadsLinkNoPageOfTheOtherSites(t *testing.T) {
	p := newAIPage(t)
	at := time.Now().Add(-time.Minute)
	p.began(at.AddDate(0, 0, -80))
	for i, site := range []string{"(other)", "default", "a.example"} {
		p.read(at, site, "GPTBot", "range", fmt.Sprintf("/p%d", i), 2)
	}
	body := p.get("viewer", "")
	for site, linked := range map[string]bool{"(other)": false, "default": false, "a.example": true} {
		if got := strings.Contains(body, `cellpop url" data-site="`+site+`"`); got != linked {
			t.Errorf("%s: linked %v, want %v", site, got, linked)
		}
	}
}

// A crawler that came and was stopped is not one that stayed away: the list
// under the table says that no page went to it.
func TestAIReadsSaysOfAStoppedCrawlerThatItGotNoPage(t *testing.T) {
	p := newAIPage(t)
	at := time.Now().Add(-time.Minute)
	p.began(at.AddDate(0, 0, -80))
	p.exec(`INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, held) VALUES (?,?,?,?,?)`,
		at.Unix()/3600, "a.example", "Amzn-SearchBot", "claim", 132)
	for lang, want := range map[string]string{"ja": "ページを渡さなかった", "en": "No page went to these"} {
		body := p.get("viewer", "", func(r *http.Request) { r.Header.Set("Accept-Language", lang) })
		hasWords(t, lang, words(t, body, `id="ai-quiet"`, "</p>"), want, "Amzn-SearchBot")
	}
}
