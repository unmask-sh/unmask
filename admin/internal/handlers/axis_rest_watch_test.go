package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// axisRestLook is a handler whose two filters are in use, with the files they
// go by, and the watch's memory of them.
type axisRestLook struct {
	h            *Handler
	country, asn string // the paths; a file is there when the test puts one
	seen         map[string]*axisRestSeen
	renders      int
	render       func() // what a render does besides being counted; nil for nothing
}

func newAxisRestLook(t *testing.T) *axisRestLook {
	t.Helper()
	dir := t.TempDir()
	l := &axisRestLook{h: failsafeHandler(t, dir), country: filepath.Join(dir, "country.mmdb"), asn: filepath.Join(dir, "asn.mmdb")}
	st := *l.h.cfg()
	st.IPGeo.MMDBPath, st.IPGeo.MMDBASNPath = l.country, l.asn
	st.Nginx.Geo = settings.GeoConfig{DefaultAction: settings.GeoActionDeny, Rules: []settings.GeoRule{{Country: "JP", Action: settings.GeoActionSkip, Enabled: true}}}
	st.Nginx.Asn = settings.AsnConfig{Rules: []settings.AsnRule{{ASN: 64500, Action: settings.GeoActionDeny, Enabled: true}}}
	l.h.SetSettings(st)
	l.start()
	return l
}

// start is what a start of the daemon leaves of the watch's memory: nothing.
func (l *axisRestLook) start() {
	l.seen = newAxisRestSeen()
}

func (l *axisRestLook) at(now time.Time) {
	l.h.axisRestTick(context.Background(), l.seen, func() {
		l.renders++
		if l.render != nil {
			l.render()
		}
	}, now)
}

func (l *axisRestLook) rows(t *testing.T) []notice.Entry {
	t.Helper()
	rows, err := l.h.Notices.List(context.Background(), 1, notice.KindAxisRest, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// put copies a database to where the settings say one is.
func put(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The list hears of a filter that has rules and no database: once, when it
// has been so for a while, and once more when it is back.
func TestTheListHearsOfAFilterAtRest(t *testing.T) {
	l := newAxisRestLook(t)
	country := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"})
	put(t, asn, l.asn)
	t0 := time.Unix(1_800_000_000, 0)
	min := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Minute) }

	// A first run fetches its databases within minutes: nothing yet.
	for n := 0; n < 10; n++ {
		l.at(min(n))
	}
	if rows := l.rows(t); len(rows) != 0 {
		t.Fatalf("at rest for less than ten minutes: %+v", rows)
	}
	l.at(min(10))
	l.at(min(11))
	rows := l.rows(t)
	if len(rows) != 1 || rows[0].Str("axis") != axisGeo || !rows[0].Bool("resting") || rows[0].Severity != notice.SeverityWarn ||
		!strings.Contains(rows[0].Str("reason"), l.country) || int64(rows[0].Int("since")) != t0.Unix() {
		t.Fatalf("ten minutes at rest: %+v", rows)
	}
	if l.renders != 0 {
		t.Errorf("rendered %d time(s) while nothing was back", l.renders)
	}

	// A restart of the daemon says nothing again.
	l.start()
	for n := 12; n < 30; n++ {
		l.at(min(n))
	}
	if rows := l.rows(t); len(rows) != 1 {
		t.Fatalf("a restart repeated it: %+v", rows)
	}

	// The other filter is its own.
	if err := os.Remove(l.asn); err != nil {
		t.Fatal(err)
	}
	l.at(min(30))
	l.at(min(40))
	if rows = l.rows(t); len(rows) != 2 || rows[0].Str("axis") != axisASN || !rows[0].Bool("resting") {
		t.Fatalf("the ASN database gone as well: %+v", rows)
	}

	// Back: a row, and nginx's configuration written with the rules again.
	put(t, country, l.country)
	l.at(min(41))
	l.at(min(42))
	if rows = l.rows(t); len(rows) != 3 || rows[0].Str("axis") != axisGeo || rows[0].Bool("resting") || rows[0].Severity != notice.SeverityInfo {
		t.Fatalf("the country database is back: %+v", rows)
	}
	if l.renders != 1 {
		t.Errorf("rendered %d time(s) for one database that came back", l.renders)
	}

	// The rules taken away end it without a word.
	st := *l.h.cfg()
	st.Nginx.Asn = settings.AsnConfig{}
	l.h.SetSettings(st)
	l.at(min(43))
	if rows = l.rows(t); len(rows) != 3 || l.renders != 1 {
		t.Fatalf("no rule left: %d render(s), %+v", l.renders, rows)
	}
}

// A database that is away for less than the list waits, or comes back while
// the daemon is down, is still written into nginx's configuration: by the
// watch, and by the start's own render.
func TestADatabaseBackWithinMinutesIsRendered(t *testing.T) {
	l := newAxisRestLook(t)
	country := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	put(t, testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"}), l.asn)
	put(t, country, l.country)
	t0 := time.Unix(1_800_000_000, 0)
	l.at(t0)
	if err := os.Remove(l.country); err != nil {
		t.Fatal(err)
	}
	l.at(t0.Add(time.Minute))
	if l.renders != 0 {
		t.Fatal("a database that went was rendered: nginx still had its ranges")
	}
	put(t, country, l.country)
	l.at(t0.Add(2 * time.Minute))
	l.at(t0.Add(3 * time.Minute))
	if rows := l.rows(t); len(rows) != 0 || l.renders != 1 {
		t.Fatalf("away for a minute: %d render(s), %+v", l.renders, rows)
	}
}

// A database that was being replaced while the configuration was written, and
// is back before the next look: the configuration has no rules, and nothing on
// disk but itself says so.
func TestARenderThatMetNoDatabaseIsRepeated(t *testing.T) {
	l := newAxisRestLook(t)
	country := testutil.CountryDB(t, "198.51.100.0/24", "US", "203.0.113.0/24", "JP") // BreakMMDB takes the last, which has to be the last a walk meets
	put(t, testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"}), l.asn)
	put(t, country, l.country)
	dir := l.h.cfg().Nginx.OutputDir
	l.render = func() {
		if err := nginxconf.Render(*l.h.cfg(), dir, "test"); err != nil {
			t.Fatal(err)
		}
	}
	denies := func() bool {
		inc, err := os.ReadFile(filepath.Join(dir, "http.inc"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(inc), "map $unmask_country $unmask_geo_action {\n    default \"deny\";")
	}
	t0 := time.Unix(1_800_000_000, 0)
	l.at(t0)
	if err := os.Remove(l.country); err != nil {
		t.Fatal(err)
	}
	l.render() // a save of anything
	put(t, country, l.country)
	if denies() {
		t.Fatal("precondition: the configuration was written without the filter")
	}
	l.at(t0.Add(time.Minute))
	l.at(t0.Add(2 * time.Minute))
	if rows := l.rows(t); len(rows) != 0 || l.renders != 1 || !denies() {
		t.Fatalf("away for the moment of a render: %d render(s), the filter back: %v, %+v", l.renders, denies(), rows)
	}

	// A database that breaks off midway looks like one, and the render that
	// walks it leaves the filter out every time: written once more, not once a
	// minute, and told to the operator with what is the matter with the file.
	testutil.BreakMMDB(t, l.country)
	l.render()
	for n := 3; n <= 20; n++ {
		l.at(t0.Add(time.Duration(n) * time.Minute))
	}
	rows := l.rows(t)
	if len(rows) != 1 || rows[0].Str("axis") != axisGeo || !rows[0].Bool("resting") || !strings.Contains(rows[0].Str("reason"), l.country) || l.renders != 2 {
		t.Fatalf("a damaged database: %d render(s), want one more, and %+v", l.renders, rows)
	}
	put(t, country, l.country)
	if err := os.Chtimes(l.country, t0, t0); err != nil {
		t.Fatal(err)
	}
	l.at(t0.Add(21 * time.Minute))
	l.at(t0.Add(22 * time.Minute))
	if rows = l.rows(t); len(rows) != 2 || rows[0].Bool("resting") || l.renders != 3 || !denies() {
		t.Fatalf("a whole one in its place: %d render(s), the filter back: %v, %+v", l.renders, denies(), rows)
	}
}

// rulesByCountryAndNetwork: custom rules that go by the two databases.
var rulesByCountryAndNetwork = []settings.CustomRule{
	{ID: "crjp", Enabled: true, Action: settings.GeoActionPoWOnly, Conditions: []settings.CustomCondition{{Kind: settings.CustomCondCountry, Values: []string{"JP"}}}},
	{ID: "crcloud", Enabled: true, Action: settings.GeoActionCaptchaOnly, Conditions: []settings.CustomCondition{{Kind: settings.CustomCondHosting, Values: []string{settings.CustomHostingAny}}}},
}

// A custom rule goes by the same databases, whether the filters are in use or
// not: without one it holds for nobody, and nothing said so, nor wrote nginx's
// configuration again when the database came.
func TestTheListHearsOfCustomRulesAtRest(t *testing.T) {
	l := newAxisRestLook(t)
	st := *l.h.cfg()
	st.Nginx.Geo, st.Nginx.Asn, st.Nginx.CustomRules = settings.GeoConfig{}, settings.AsnConfig{}, rulesByCountryAndNetwork
	l.h.SetSettings(st)
	dir := st.Nginx.OutputDir
	l.render = func() {
		if err := nginxconf.Render(*l.h.cfg(), dir, "test"); err != nil {
			t.Fatal(err)
		}
	}
	networks := func() (n int) {
		inc, err := os.ReadFile(filepath.Join(dir, "http.inc"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{"203.0.113.0/24 JP;", "203.0.113.0/24 \"amazon\";"} {
			if strings.Contains(string(inc), line) {
				n++
			}
		}
		return n
	}
	t0 := time.Unix(1_800_000_000, 0)
	min := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Minute) }
	l.render()
	for n := 0; n <= 11; n++ {
		l.at(min(n))
	}
	rows := l.rows(t)
	if len(rows) != 2 || rows[0].Str("axis") != axisRulesASN || rows[1].Str("axis") != axisRulesGeo || !rows[0].Bool("resting") || !rows[1].Bool("resting") ||
		!strings.Contains(rows[0].Str("reason"), l.asn) || !strings.Contains(rows[1].Str("reason"), l.country) || l.renders != 0 || networks() != 0 {
		t.Fatalf("neither database: %d render(s), %d network(s), %+v", l.renders, networks(), rows)
	}
	put(t, testutil.CountryDB(t, "203.0.113.0/24", "JP"), l.country)
	put(t, testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 16509, Org: "Amazon.com, Inc."}), l.asn)
	l.at(min(12))
	l.at(min(13))
	if rows = l.rows(t); len(rows) != 4 || rows[0].Bool("resting") || rows[1].Bool("resting") || l.renders != 1 || networks() != 2 {
		t.Fatalf("both databases are there: %d render(s), %d network(s), %+v", l.renders, networks(), rows)
	}
}

// Several nodes may write into one list: each reads its own last word.
func TestANodeReadsItsOwnWordOnAFilterAtRest(t *testing.T) {
	row := func(axis, host string, resting bool) notice.Entry {
		return notice.Entry{Kind: notice.KindAxisRest, Detail: map[string]any{"axis": axis, "host": host, "resting": resting}}
	}
	rows := []notice.Entry{row(axisGeo, "b", false), row(axisASN, "a", true), row(axisGeo, "a", true)}
	for _, c := range []struct {
		axis, host string
		shared     bool
		want       bool
	}{
		{axisGeo, "a", true, true},
		{axisGeo, "b", true, false},
		{axisASN, "a", true, true},
		{axisASN, "b", true, false},
		// One node's own list: a host that was renamed is still the one.
		{axisGeo, "renamed", false, false},
		{axisASN, "renamed", false, true},
	} {
		if got := axisRestWord(rows, c.axis, c.host, c.shared); got != c.want {
			t.Errorf("%s on %s (shared %v): %v, want %v", c.axis, c.host, c.shared, got, c.want)
		}
	}
}

// The rows in the operator's words, on the page.
func TestTheNoticesOfAFilterAtRestRead(t *testing.T) {
	l := newAxisRestLook(t)
	l.h.HostID = "web1"
	st := *l.h.cfg()
	st.Nginx.CustomRules = rulesByCountryAndNetwork
	l.h.SetSettings(st)
	t0 := time.Unix(1_800_000_000, 0)
	l.at(t0)
	l.at(t0.Add(axisRestSettle))
	put(t, testutil.CountryDB(t, "203.0.113.0/24", "JP"), l.country)
	put(t, testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"}), l.asn)
	l.at(t0.Add(axisRestSettle + time.Minute))
	if rows := l.rows(t); len(rows) != 8 {
		t.Fatalf("all four at rest and back: %+v", rows)
	}
	for lang, want := range map[string][]string{
		"en": {
			"The country filter is at rest: its database cannot be used", "The ASN filter is at rest: its database cannot be used",
			"The country filter is back", "The ASN filter is back",
			"Cause: open " + l.country + ": no such file or directory", "web1",
			">Country / ASN rules at rest<",
			"Custom rules by country are at rest: their database cannot be used", "Custom rules by ASN or hosting company are at rest: their database cannot be used",
			"The custom rules by country are back", "The custom rules by ASN or hosting company are back", "written with the networks they go by",
		},
		"ja": {
			"国別フィルタが休んでいます", "ASN フィルタが休んでいます", "国別フィルタが戻りました", "ASN フィルタが戻りました",
			"原因: open " + l.country, ">国・ASN のルールの休止<",
			"国を条件にしたカスタムルールが休んでいます", "ASN かホスティング業者を条件にしたカスタムルールが休んでいます",
			"国を条件にしたカスタムルールが戻りました", "ASN かホスティング業者を条件にしたカスタムルールが戻りました", "ルールが当てはまる nginx の設定を書き出しました",
		},
	} {
		req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/notices/?kind=axis_rest", nil), user.RoleAdmin)
		req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: lang})
		rr := httptest.NewRecorder()
		l.h.AdminNoticesIndex(rr, req)
		page := rr.Body.String()
		if rr.Code != http.StatusOK {
			t.Fatalf("notices page (%s): %d %s", lang, rr.Code, page)
		}
		for _, w := range append(want, `href="/unmask/admin/settings/network/"`, `href="/unmask/admin/settings/geo/"`, `href="/unmask/admin/settings/asn/"`, `href="/unmask/admin/settings/custom-rules/"`, `class="sev sev-warn"`, `class="sev sev-info"`) {
			if !strings.Contains(page, w) {
				t.Errorf("the notices page (%s) lacks %q", lang, w)
			}
		}
		for _, raw := range []string{"notice.axis_rest.", "notice.kind.axis_rest", "%!", "settings.axis_db."} {
			if strings.Contains(page, raw) {
				t.Errorf("the notices page (%s) shows %q", lang, raw)
			}
		}
	}
}
