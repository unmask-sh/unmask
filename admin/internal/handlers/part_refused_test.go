package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// refused is one request nginx hands the daemon because it has no pass that
// will do, from an address of its own.
type refused struct {
	name    string
	method  string
	target  string // where nginx sent it; "" is the challenge
	uri     string // what the visitor asked for
	headers map[string]string
	want    events.Phase
	reason  string
}

// refuse sends each request to the daemon and returns the answers and what was
// recorded for each: its phase and payload, by the name of the request.
func refuse(t *testing.T, h *Handler, reqs []refused) (answers map[string]*httptest.ResponseRecorder, phases map[string]events.Phase, payloads map[string]map[string]any) {
	t.Helper()
	answers = map[string]*httptest.ResponseRecorder{}
	byIP := map[string]string{}
	for i, c := range reqs {
		method, target := c.method, c.target
		if method == "" {
			method = http.MethodGet
		}
		if target == "" {
			target = "/unmask/challenge/"
		}
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		byIP[string(events.PackIP(ip))] = c.name
		r := httptest.NewRequest(method, "http://shop.example.com"+target, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Real-IP", ip)
		r.Header.Set("X-Original-Host", "shop.example.com")
		r.Header.Set("X-Original-URI", c.uri)
		r.Header.Set("User-Agent", pageTestUA)
		for k, v := range c.headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		answers[c.name] = w
	}
	phases, payloads = map[string]events.Phase{}, map[string]map[string]any{}
	waitFor(t, "a record of every request", 10*time.Second, func() bool {
		var n int
		return h.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM unmask_event`).Scan(&n) == nil && n >= len(reqs)
	})
	rows, err := h.DB.QueryContext(context.Background(), `SELECT ip_address, phase, COALESCE(payload_json, '{}') FROM unmask_event`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var ip []byte
		var phase, raw string
		if err := rows.Scan(&ip, &phase, &raw); err != nil {
			t.Fatal(err)
		}
		name := byIP[string(ip)]
		if was, twice := phases[name]; twice {
			t.Errorf("%s: recorded twice, as %s and %s", name, was, phase)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			t.Fatalf("%s: payload %q: %v", name, raw, err)
		}
		phases[name], payloads[name] = events.Phase(phase), payload
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return answers, phases, payloads
}

// A visitor with a pass opens one page, and two of its parts come without the
// pass: the web app manifest, which a browser asks for without cookies, and
// an image on another host name of the site.  Both get the 403 in JSON.  They
// were recorded as challenges served, and a serve whose script never starts is
// what the statistics call practically a bot: the visitor's page read as two
// bots stopped.
func TestAPagesPartsAreNoChallengesServed(t *testing.T) {
	h := newTestHandler(t)
	answers, phases, payloads := refuse(t, h, []refused{
		{name: "the manifest", uri: "/site.webmanifest", headers: map[string]string{
			"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "manifest", "Accept": "*/*"}},
		{name: "the image", uri: "/x.gif", headers: map[string]string{
			"X-Original-Host": "img.example.com",
			"Sec-Fetch-Site":  "same-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image", "Accept": "image/avif,image/webp,*/*;q=0.8"}},
	})
	for name, uri := range map[string]string{"the manifest": "%2Fsite.webmanifest", "the image": "%2Fx.gif"} {
		// The answer is the one a refused fetch has always had.
		w := answers[name]
		body := `{"challenge_url":"/unmask/challenge/?_orig=` + uri + `","error":"challenge_required","reason":"none","retry_after":600}` + "\n"
		if w.Code != http.StatusForbidden || w.Body.String() != body {
			t.Errorf("%s: answered %d %s, want 403 %s", name, w.Code, w.Body.String(), body)
		}
		if want := (http.Header{"Content-Type": {"application/json; charset=utf-8"}, "Cache-Control": {"no-store, no-cache, must-revalidate"},
			"Retry-After": {"600"}, "X-Robots-Tag": {"noindex, nofollow, noarchive"}}); !reflect.DeepEqual(w.Header(), want) {
			t.Errorf("%s: the headers are %v, want %v", name, w.Header(), want)
		}
		if phases[name] != events.PhasePartRefused {
			t.Errorf("%s: recorded as %q, want %q", name, phases[name], events.PhasePartRefused)
		}
	}
	// What the record says of it is what it said as a serve.
	if want := map[string]any{"force_reason": "none", "rl": float64(0), "non_html_client": float64(1), "method": "GET", "orig_path": "/x.gif"}; !reflect.DeepEqual(payloads["the image"], want) {
		t.Errorf("the image: the payload is %v, want %v", payloads["the image"], want)
	}

	// The page the visitor was challenged on, and passed.
	now := time.Now().Unix()
	for _, phase := range []events.Phase{events.PhaseServe, events.PhaseLoad, events.PhaseBVPowOnly} {
		if err := events.Insert(context.Background(), h.DB, &events.Event{
			Site: "shop.example.com", IPPacked: events.PackIP("203.0.113.1"), UserAgent: pageTestUA, Phase: string(phase),
			Payload: map[string]any{"force_reason": "none", "orig_path": "/"}, OccurredAt: time.Unix(now, 0),
		}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := dashboard.WithWindow(context.Background(), dashboard.Window{Start: now - 86400, End: now + 60})
	rows, err := dashboard.Funnel(ctx, h.DB, "", nil, 24, nil, (*nginxconf.VerdictRegistry)(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, f := range rows {
		if f.Silent != 0 {
			t.Errorf("%s: the funnel says that %d never ran the script; the one page that was served did", f.Verdict, f.Silent)
		}
		if f.Verdict != "TOTAL" {
			continue
		}
		seen = true
		if f.Serve != 1 || f.Load != 1 || f.PartsRefused != 2 {
			t.Errorf("one challenge page was served and two parts were refused; the funnel says serve %d, load %d, parts %d", f.Serve, f.Load, f.PartsRefused)
		}
	}
	if !seen {
		t.Fatalf("the funnel has no TOTAL row: %+v", rows)
	}
	days, err := dashboard.DailyBlockedByDay(ctx, h.DB, "", nil, 1, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if len(days) == 0 {
		t.Fatal("no day in the chart")
	}
	for _, d := range days {
		if n := d.Serves - d.PoW - d.Captcha - d.Abandon; n != 0 {
			t.Errorf("the chart of blocked bots counts %d for this visitor's page", n)
		}
	}
}

// Which requests a page makes for its own parts, by their headers.  The access
// log makes the same split of the same requests in nginx's maps, and the list
// is read there too (TestNginxTellsAPagesPartsAsTheDaemonDoes): a rule that
// changes on one side alone has the two counts disagree.
func TestAPagesPartsByTheirHeaders(t *testing.T) {
	raw, err := os.ReadFile("../nginxconf/testdata/page_parts.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []struct {
		Name    string
		Method  string
		Headers map[string]string
		Part    bool
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	reqs := make([]refused, 0, len(list))
	for _, c := range list {
		want := events.PhaseServe
		if c.Part {
			want = events.PhasePartRefused
		}
		reqs = append(reqs, refused{name: c.Name, method: c.Method, uri: "/list", headers: c.Headers, want: want})
	}
	h := newTestHandler(t)
	_, phases, _ := refuse(t, h, reqs)
	for _, c := range reqs {
		if phases[c.name] != c.want {
			t.Errorf("%s: recorded as %q, want %q (%v)", c.name, phases[c.name], c.want, c.headers)
		}
	}
}

// A refused image stays a serve where the statistics count the refusal by what
// it was about: the rate limit it went over, or the client itself -- a ban, a
// trap, a bot's fingerprint (and a shared list: TestNonHTMLServeNamesAFeedHit).
// Any other reason is about the request, or about how browsers of its kind
// look, and the image is a page's part.
func TestWhichRefusedPartsStayServes(t *testing.T) {
	image := map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}
	with := func(kv ...string) map[string]string {
		out := map[string]string{}
		for k, v := range image {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	h := newTestHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	s.Nginx.ChallengeTargets.Extra = []string{"acme-fetcher"}
	h.SetSettings(s)
	reqs := []refused{
		{name: "over a rate limit", target: "/unmask/_rl/x.gif", headers: with(), want: events.PhaseServe, reason: "rate_limit"},
		{name: "a bot's fingerprint", headers: with("X-JA4-Action", "bot"), want: events.PhaseServe, reason: "ja4_bot"},
		{name: "a trap", headers: with("X-Honeypot-Hit", "1"), want: events.PhaseServe, reason: "honeypot"},
		{name: "a ban", headers: with("X-Banned", "1"), want: events.PhaseServe, reason: "banned"},

		{name: "no rule", headers: with(), want: events.PhasePartRefused, reason: "none"},
		{name: "a protected path", headers: with("X-Protected-Mode", nginxconf.ProtectedModeCaptcha), want: events.PhasePartRefused, reason: "protected"},
		{name: "a protected path, which is the reason before a ban", headers: with("X-Protected-Mode", nginxconf.ProtectedModeCaptcha, "X-Banned", "1"), want: events.PhasePartRefused, reason: "protected"},
		{name: "a custom rule", headers: with("X-Unmask-Rule-Action", settings.RateChallengeCaptchaOnly), want: events.PhasePartRefused, reason: "custom_rule"},
		{name: "a UA rule", headers: with("User-Agent", "acme-fetcher/1.0"), want: events.PhasePartRefused, reason: "ua_target"},
	}
	for i := range reqs {
		reqs[i].uri = "/x.gif"
	}
	answers, phases, payloads := refuse(t, h, reqs)
	for _, c := range reqs {
		if phases[c.name] != c.want || payloads[c.name]["force_reason"] != c.reason {
			t.Errorf("%s: recorded as %q for %v, want %q for %s", c.name, phases[c.name], payloads[c.name]["force_reason"], c.want, c.reason)
		}
		if body := answers[c.name].Body.String(); !strings.Contains(body, `"reason":"`+c.reason+`"`) {
			t.Errorf("%s: answered %s, want the reason %s", c.name, body, c.reason)
		}
	}
}

// The burst alert compares the challenges of five minutes with the hour before
// (notifier.ChallengeServed): the parts of a page left open, refused by the
// dozen, are neither a burst nor what a burst is measured against.
func TestRefusedPartsAreNoBurst(t *testing.T) {
	h := newTestHandler(t)
	h.Notifier = notifier.New(notifier.Config{})
	counted := func() int64 {
		return reflect.ValueOf(h.Notifier).Elem().FieldByName("burst").FieldByName("count").Int()
	}
	send := func(headers map[string]string) {
		r := httptest.NewRequest(http.MethodPost, "http://shop.example.com/unmask/challenge/", nil)
		r.Header.Set("X-Real-IP", "203.0.113.7")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		h.ServeChallengeOrJSON(httptest.NewRecorder(), r)
	}
	for range 12 {
		send(map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"})
	}
	if n := counted(); n != 0 {
		t.Errorf("twelve refused fetches of a page count as %d challenges", n)
	}
	send(map[string]string{"Accept": "application/json"})
	if n := counted(); n != 1 {
		t.Errorf("a script that was challenged counts as %d challenges, want 1", n)
	}
	waitFor(t, "the records", 10*time.Second, func() bool {
		var n int
		return h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_event`).Scan(&n) == nil && n == 13
	})
}

// The statistics page has the refused parts in a line under the funnel, for
// the period and the site it shows, and the number leads to their rows in the
// bot hunt, which has periods of its own.
func TestStatisticsPageNamesTheRefusedParts(t *testing.T) {
	h := withAllTables(t, newTestHandler(t))
	s := h.snapshotSettings()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	now := time.Now().UTC()
	if left := now.Truncate(24 * time.Hour).Add(24 * time.Hour).Sub(now); left < time.Minute {
		time.Sleep(left) // some of the links name days: not across midnight
		now = time.Now().UTC()
	}
	for _, c := range []struct {
		site, phase string
		ago         time.Duration
		n           int
	}{
		{"a.example", "part_refused", 30 * time.Minute, 3},
		{"b.example", "part_refused", 30 * time.Minute, 2},
		{"a.example", "part_refused", 4 * time.Hour, 5},
		{"a.example", "part_refused", 60 * time.Hour, 7},
		{"a.example", "serve", 30 * time.Minute, 4},
	} {
		for i := range c.n {
			if err := events.Insert(context.Background(), h.DB, &events.Event{
				Site: c.site, IPPacked: []byte{192, 0, 2, byte(i + 1)}, Phase: c.phase, OccurredAt: now.Add(-c.ago),
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	day := func(ago time.Duration) string { return now.Add(-ago).Format("2006-01-02") }
	line := regexp.MustCompile(`(?s)<p class="funnel-parts">.*?data-help-key="phase\.part_refused".*?<b>(.*?)</b></p>`)
	hunt := `<a href="/unmask/admin/hunt/?`
	for _, c := range []struct {
		query, want string // the page's own query, and the number under its funnel
		rows        int    // the parts the bot hunt has at the link
	}{
		{"range=1h", hunt + `range=1h&phase=part_refused">5</a>`, 5},
		{"range=1h&site=b.example", hunt + `range=1h&phase=part_refused&site=b.example">2</a>`, 2},
		{"range=3h", hunt + `range=6h&phase=part_refused">5</a>`, 10},
		{"range=6h", hunt + `range=6h&phase=part_refused">10</a>`, 10},
		{"range=12h", hunt + `range=24h&phase=part_refused">10</a>`, 10},
		{"range=24h", hunt + `range=24h&phase=part_refused">10</a>`, 10},
		{"range=7d", hunt + `range=custom&from=` + day(7*24*time.Hour) + `&to=` + day(0) + `&phase=part_refused">17</a>`, 17},
		{"range=custom&from=" + day(60*time.Hour) + "&to=" + day(60*time.Hour),
			hunt + `range=custom&from=` + day(60*time.Hour) + `&to=` + day(60*time.Hour) + `&phase=part_refused">7</a>`, 7},
		{"range=24h&site=c.example", "0", 0},
	} {
		body := pickedHostPage(t, h.AdminSiteList, "/unmask/admin/stats/?"+c.query, "")
		m := line.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("%s: no line for the refused parts under the funnel", c.query)
		}
		if got := html.UnescapeString(m[1]); got != c.want {
			t.Errorf("%s: under the funnel: %s, want %s", c.query, got, c.want)
			continue
		}
		link := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(m[1])
		if link == nil {
			continue
		}
		log := pickedHostPage(t, h.AdminHuntIndex, html.UnescapeString(link[1]), "")
		if got := renderedPhases(log); len(got) != 1 || !got["part_refused"] {
			t.Errorf("%s: the link leads to rows of %v, want the refused parts alone", c.query, got)
		}
		if got := len(regexp.MustCompile(`<tr[^>]*data-phase="part_refused"`).FindAllString(log, -1)); got != c.rows {
			t.Errorf("%s: the link leads to %d rows, want %d", c.query, got, c.rows)
		}
		if !strings.Contains(log, `<option value="part_refused"        selected>`) {
			t.Errorf("%s: the bot hunt's phase filter does not show the phase it was opened with", c.query)
		}
	}
	// The bot hunt knows the phase as it knows the others: a colour, a place in
	// a session's timeline, an explanation, and its filter's group of what was
	// turned away.
	log := pickedHostPage(t, h.AdminHuntIndex, "/unmask/admin/hunt/?range=1h", "")
	for _, want := range []string{".ph-part_refused{", "'part_refused':1", i18n.T("ja", "help.phase.part_refused")} {
		if !strings.Contains(log, want) {
			t.Errorf("the bot hunt has no %q", want)
		}
	}
	group := regexp.MustCompile(`<option value="([^"]*,verify_ng,[^"]*)"`).FindStringSubmatch(log)
	if group == nil {
		t.Fatal("the bot hunt's phase filter has no group with verify_ng in it")
	}
	log = pickedHostPage(t, h.AdminHuntIndex, "/unmask/admin/hunt/?range=1h&phase="+group[1], "")
	if got := renderedPhases(log); len(got) != 1 || !got["part_refused"] {
		t.Errorf("the group %s shows rows of %v, want the refused parts", group[1], got)
	}
	// The 30-day chart, which is made of the access log, has them in its total,
	// and a name and a colour for each kind it is given.
	for kind, n := range map[string]int{"total": 1000, "challenge_served": 100, "pow": 200, "part_refused": 50} {
		if _, err := h.DB.Exec(`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'a.example', ?, ?)`, now.Unix()/60, kind, n); err != nil {
			t.Fatal(err)
		}
	}
	body := pickedHostPage(t, h.AdminSiteList, "/unmask/admin/stats/?range=24h", "")
	total := regexp.MustCompile(`(?s)>` + regexp.QuoteMeta(i18n.T("ja", "kpi.total")) + `</div>.*?tabular-nums">(.*?)</div>`).FindStringSubmatch(body)
	if total == nil || total[1] != "1,000" {
		t.Errorf("the 30 days' total says %q, want 1,000", total)
	}
	for _, field := range []string{"KIND_LABEL", "KIND_COLOR"} {
		m := regexp.MustCompile(`(?s)canvasId: 'chart',.*?` + field + `: \{(.*?)\}`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("the 30-day chart has no %s", field)
		}
		for kind := dashboard.KindWhitePass; kind <= dashboard.KindPartRefused; kind++ {
			if !regexp.MustCompile(fmt.Sprintf(`\b%d:["'][^"']`, kind)).MatchString(m[1]) {
				t.Errorf("the 30-day chart has no %s for kind %d: %s", field, kind, m[1])
			}
		}
	}
}
