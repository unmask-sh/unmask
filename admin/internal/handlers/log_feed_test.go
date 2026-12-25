package handlers

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/sockperm"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// logFeedHandler: a handler as serve builds one, with a trap, the check of
// crawler names and the automatic bans' probe rule on, and a reader started
// on socket ("" as serve starts it with the setting off).
func logFeedHandler(t *testing.T, socket string) *Handler {
	t.Helper()
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	s.NginxLog = settings.NginxLog{Enabled: true, SocketPath: "/run/unmask/log.sock"}
	s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "^/trap"}}
	s.Nginx.CrawlerVerify.Enabled = true
	s.AutoBan.Probe4xx.Mode = settings.AutoBanBan
	h.SetSettings(s)
	h.HostID = "web1"
	h.Notices = notice.New(h.DB)
	h.AutoBan = autoban.New(nil, autoban.NewProbe4xx(h.AutoBanProbe4xx), autoban.NewProbeAPI(h.AutoBanProbeAPI),
		autoban.NewPassNoPage(h.AutoBanPassNoPage), autoban.NewPassRate(h.AutoBanPassRate))
	h.NginxLog = nginxlog.StartWith(socket, h.DB, sockperm.Spec{})
	t.Cleanup(func() { h.NginxLog.Close() })
	return h
}

// aLogSocket is a path a socket can be opened at, noLogSocket one where it
// cannot: its directory is a file.
func aLogSocket(t *testing.T) string {
	dir, err := os.MkdirTemp("", "lf") // short: a socket's path is
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "log.sock")
}

func noLogSocket(t *testing.T) string {
	file := aLogSocket(t)
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(file, "log.sock")
}

func (h *Handler) switchLog(on bool) {
	s := *h.cfg()
	s.NginxLog.Enabled = on
	h.SetSettings(s)
}

// needsNoLog switches off all that takes its bans from nginx's access log.
func (h *Handler) needsNoLog() {
	s := *h.cfg()
	s.Nginx.Honeypot.URLs, s.Nginx.Honeypot.EnabledPresets, s.Nginx.Honeypot.DisabledPresets = nil, nil, nil
	for _, g := range nginxconf.HoneypotPresetGroups {
		s.Nginx.Honeypot.DisabledPresets = append(s.Nginx.Honeypot.DisabledPresets, g.ID)
	}
	s.Nginx.CrawlerVerify.Enabled, s.AutoBan.Probe4xx.Mode, s.RateLimit.PassBudget.Disabled = false, "", true
	h.SetSettings(s)
}

// logFeedPages is where the feed is spoken of: the pages of what needs it, and
// the setting's own.
var logFeedPages = []struct{ tab, id string }{
	{"auto-ban", "ab-no-log"},
	{"honeypot", "hp-no-log"},
	{"bypass-ips", "rdns-no-log"},
	{"rate-limit", "rl-pass-budget-no-log"},
	{"retention", "nginx-log-stopped"},
}

func logFeedPage(t *testing.T, h *Handler, tab, lang string) string {
	t.Helper()
	if tab == "auto-ban" {
		return renderAs(t, h.AdminAutoBanIndex, "/unmask/admin/auto-ban/", user.RoleAdmin, lang)
	}
	index := func(w http.ResponseWriter, r *http.Request) { r.SetPathValue("tab", tab); h.AdminSettingsIndex(w, r) }
	return renderAs(t, index, "/unmask/admin/settings/"+tab+"/", user.RoleAdmin, lang)
}

// logFeedBar is the notice of a page, "" where it has none.
func logFeedBar(body, id string) string {
	i := strings.Index(body, `id="`+id+`"`)
	if i < 0 {
		return ""
	}
	i = strings.LastIndex(body[:i], "<div")
	return body[i : i+strings.Index(body[i:], "</div>")]
}

// With nginx's access log switched off, or its socket not opened, the honeypot,
// the check of crawler names, the automatic bans' probe rule and part of the
// pass budget stop.  Each of their pages says so, and why; the automatic bans'
// page asked whether there was a reader, which there always is, and said
// nothing.  While the lines arrive, no page says anything.
func TestLogFeedIsSaidWhereItStopsSomething(t *testing.T) {
	h := logFeedHandler(t, aLogSocket(t))
	for _, p := range logFeedPages {
		if bar := logFeedBar(logFeedPage(t, h, p.tab, "en"), p.id); bar != "" {
			t.Errorf("%s: while the log is received: %s", p.tab, bar)
		}
	}

	stopped := map[string][2]string{
		"auto-ban":   {"存在しない path の規則は何も数えません", "The rule for paths that are not there counts nothing"},
		"honeypot":   {"罠を踏んだ相手は BAN されません", "An address that trips a trap is not banned"},
		"bypass-ips": {"偽物も BAN されません", "a forgery is not banned"},
		"rate-limit": {"報告を送らない相手", "a client that reports nothing"},
		"retention":  {"いま止まっているもの", "On, and stopped now"},
	}
	link := `<a href="/unmask/admin/settings/retention/#nginx-log">`
	check := func(name string, whyJA, whyEN string) {
		t.Helper()
		for _, p := range logFeedPages {
			for i, lang := range []string{"ja", "en"} {
				bar, why := logFeedBar(logFeedPage(t, h, p.tab, lang), p.id), [2]string{whyJA, whyEN}[i]
				if p.tab == "retention" && name == "off" {
					why = "" // the switch is right below
				}
				if !strings.Contains(bar, why) || !strings.Contains(bar, stopped[p.tab][i]) || !strings.Contains(bar, `class="banner bad"`) {
					t.Errorf("%s, %s in %s: %q\nwant %q and %q", name, p.tab, lang, bar, why, stopped[p.tab][i])
				}
			}
		}
	}

	h.switchLog(false)
	check("off", link+"設定 → ログ管理</a> で OFF になっています", "switched off under "+link+"Settings")
	bar := logFeedBar(logFeedPage(t, h, "retention", "en"), "nginx-log-stopped")
	for _, need := range LogFeedNeeds(*h.cfg()) {
		if !strings.Contains(strings.ReplaceAll(bar, "&#39;", "'"), need) {
			t.Errorf("the setting does not say that it stops %q: %s", need, bar)
		}
	}
	if body := logFeedPage(t, h, "retention", "en"); !strings.Contains(body, `id="nginx-log"`) {
		t.Error("the setting has no anchor for the links to it")
	}

	// Switched on again with a daemon that started without it.
	h.NginxLog.Close()
	h.NginxLog = nginxlog.StartWith("", h.DB, sockperm.Spec{})
	h.switchLog(true)
	check("restart", "unmask を再起動すると始まります", "starts when unmask is restarted")

	// And one that could not open the socket: what the system said is there.
	h.NginxLog.Close()
	h.NginxLog = nginxlog.StartWith(noLogSocket(t), h.DB, sockperm.Spec{})
	check("socket", "受け口のソケットを開けませんでした", "the socket for it could not be opened")
	if bar := logFeedBar(logFeedPage(t, h, "honeypot", "en"), "hp-no-log"); !strings.Contains(bar, "not a directory") {
		t.Errorf("the cause is not named: %s", bar)
	}

	// Switched off where nothing needs it: nothing is stopped, and the pages of
	// what would not work say so without alarm.
	h.needsNoLog()
	h.switchLog(false)
	if needs := LogFeedNeeds(*h.cfg()); len(needs) != 0 {
		t.Fatalf("still on: %v", needs)
	}
	if bar := logFeedBar(logFeedPage(t, h, "retention", "en"), "nginx-log-stopped"); bar != "" {
		t.Errorf("nothing is stopped, and the setting says: %s", bar)
	}
	if bar := logFeedBar(logFeedPage(t, h, "honeypot", "en"), "hp-no-log"); !strings.Contains(bar, `class="banner warn"`) {
		t.Errorf("a trap set now would ban nobody, and the page says: %q", bar)
	}
}

// What needs the feed, by what is on.
func TestLogFeedNeeds(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "config.yml") // the default of everything
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := settings.Load(empty)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{}
	h.SetSettings(settings.Settings{})
	h.needsNoLog()
	none := *h.cfg()
	with := func(set func(*settings.Settings)) settings.Settings { s := none; set(&s); return s }
	for _, c := range []struct {
		name string
		s    settings.Settings
		want []string
	}{
		{"nothing", none, nil},
		{"the default", fresh, []string{logFeedHoneypot, logFeedPassBudget}},
		{"a trap of the operator's", with(func(s *settings.Settings) { s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/x"}} }), []string{logFeedHoneypot}},
		{"one that is switched off", with(func(s *settings.Settings) {
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/x", Disabled: true}}
		}), nil},
		{"crawler names", with(func(s *settings.Settings) { s.Nginx.CrawlerVerify.Enabled = true }), []string{logFeedCrawler}},
		{"missing paths, observed", with(func(s *settings.Settings) { s.AutoBan.Probe4xx.Mode = settings.AutoBanObserve }), []string{logFeedAutoBan}},
		{"a pass rule", with(func(s *settings.Settings) { s.AutoBan.PassRate.Mode = settings.AutoBanBan }), []string{logFeedAutoBanPass}},
		{"the endpoints' rule, which the daemon feeds itself", with(func(s *settings.Settings) { s.AutoBan.ProbeAPI.Mode = settings.AutoBanBan }), nil},
		{"the pass budget", with(func(s *settings.Settings) { s.RateLimit.PassBudget.Disabled = false }), []string{logFeedPassBudget}},
	} {
		if got := logFeedNeeds(c.s); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	for _, key := range []string{logFeedHoneypot, logFeedCrawler, logFeedAutoBan, logFeedAutoBanPass, logFeedPassBudget} {
		for _, lang := range []i18n.Lang{i18n.LangJA, i18n.LangEN} {
			if got := i18n.T(lang, "logfeed.use."+key); strings.Contains(got, "logfeed.") {
				t.Errorf("%s has no words in %s", key, lang)
			}
		}
	}
}

func logFeedRows(t *testing.T, h *Handler) []notice.Entry {
	t.Helper()
	rows, err := h.Notices.List(context.Background(), 1, notice.KindLogFeed, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// The notification list has a row when the lines stop arriving while something
// needs them, and one when they are back: never one per look, none after a
// restart in either state, and none on an install where they arrive.
func TestLogFeedNotice(t *testing.T) {
	h := logFeedHandler(t, aLogSocket(t))
	ctx := context.Background()
	look := func(h *Handler, want int) []notice.Entry {
		t.Helper()
		h.noticeLogFeed(ctx)
		h.noticeLogFeed(ctx)
		rows := logFeedRows(t, h)
		if len(rows) != want {
			t.Fatalf("%d row(s), want %d: %+v", len(rows), want, rows)
		}
		return rows
	}
	look(h, 0)

	h.switchLog(false)
	rows := look(h, 1)
	if !rows[0].Bool("active") || rows[0].Severity != notice.SeverityWarn || rows[0].Str("why") != logFeedOff || rows[0].Str("host") != "web1" {
		t.Errorf("switched off: %+v", rows[0])
	}
	// A daemon started in that state.
	h2 := logFeedHandler(t, "")
	h2.DB, h2.Notices = h.DB, h.Notices
	h2.switchLog(false)
	look(h2, 1)
	// Nothing needs it any more: that is not its return.
	h2.needsNoLog()
	look(h2, 1)

	h.switchLog(true)
	rows = look(h, 2)
	if rows[0].Bool("active") || rows[0].Severity != notice.SeverityInfo {
		t.Errorf("received again: %+v", rows[0])
	}

	// A socket that cannot be opened, at a start.
	h3 := logFeedHandler(t, noLogSocket(t))
	h3.DB, h3.Notices = h.DB, h.Notices
	rows = look(h3, 3)
	if !rows[0].Bool("active") || rows[0].Str("why") != logFeedNoSocket || !strings.Contains(rows[0].Str("reason"), "not a directory") {
		t.Errorf("no socket: %+v", rows[0])
	}

	// The rows in words, on the page.
	for lang, want := range map[string][]string{
		"ja": {">アクセスログの停止<", "止まっている BAN があります", "罠 (honeypot) の BAN、逆引きで見つけた偽クローラーの BAN、", "設定 → ログ管理 で OFF", "ソケットを開けませんでした: ", "受け取りを再開しました"},
		"en": {">Access log off<", "some bans are stopped", "the honeypot&#39;s bans; the bans of forged crawlers", "switched off under Settings", "could not be opened: ", "receives nginx&#39;s access log again"},
	} {
		page := renderAs(t, h.AdminNoticesIndex, "/unmask/admin/notices/?kind=log_feed", user.RoleAdmin, lang)
		for _, w := range append(want, `href="/unmask/admin/settings/retention/#nginx-log"`, "not a directory") {
			if !strings.Contains(page, w) {
				t.Errorf("the notices page in %s lacks %q", lang, w)
			}
		}
		if strings.Contains(page, "logfeed.") || strings.Contains(page, "notice.kind.log_feed") {
			t.Errorf("a key without its words on the page in %s", lang)
		}
	}
}

// In a database several nodes share, a node goes by its own rows; in one
// daemon's own, by the newest, whatever name the container had.
func TestLogFeedWord(t *testing.T) {
	row := func(host string, active bool) notice.Entry {
		return notice.Entry{Detail: map[string]any{"host": host, "active": active}}
	}
	rows := []notice.Entry{row("web2", true), row("web1", false), row("web1", true)}
	if logFeedWord(rows, "web1", true) || !logFeedWord(rows, "web2", true) || logFeedWord(rows, "web3", true) {
		t.Error("another node's row is read as this one's")
	}
	if !logFeedWord(rows, "web1", false) || logFeedWord(nil, "web1", false) {
		t.Error("the newest row does not count in one daemon's own list")
	}
}

// The setting said that switching the feed off costs charts only, and so did
// the mark on the statistics made of it.  They name what stops.
func TestLogFeedTextsNameWhatStops(t *testing.T) {
	stops := map[i18n.Lang][]string{
		i18n.LangJA: {"罠 (honeypot) の BAN", "偽クローラーの BAN", "「存在しない path」の規則"},
		i18n.LangEN: {"the honeypot's bans", "the bans of forged crawlers", "the auto-ban rule for missing paths"},
	}
	for lang, all := range stops {
		for _, key := range []string{"settings.retention.nginx_log_desc", "src_badge.unix_desc"} {
			for _, want := range all {
				if got := i18n.T(lang, key); !strings.Contains(got, want) {
					t.Errorf("%s in %s does not name %q", key, lang, want)
				}
			}
		}
	}
	for _, want := range []struct {
		lang i18n.Lang
		key  string
		has  string
	}{
		{i18n.LangJA, "settings.retention.nginx_log_desc", "PoW 通過回数の上限"},
		{i18n.LangEN, "settings.retention.nginx_log_desc", "The pass budget"},
		{i18n.LangJA, "settings.retention.nginx_log_intro", "罠 (honeypot) の BAN や自動 BAN も止まる"},
		{i18n.LangEN, "settings.retention.nginx_log_intro", "stops the honeypot's and the automatic bans"},
	} {
		if got := i18n.T(want.lang, want.key); !strings.Contains(got, want.has) {
			t.Errorf("%s in %s does not say %q: %s", want.key, want.lang, want.has, got)
		}
	}
	for _, lang := range []i18n.Lang{i18n.LangJA, i18n.LangEN} {
		for _, key := range []string{"settings.retention.nginx_log_h", "settings.retention.nginx_log_enabled"} {
			if got := i18n.T(lang, key); strings.Contains(got, "dashboard") {
				t.Errorf("%s in %s: the log is the dashboard's: %s", key, lang, got)
			}
		}
	}
}
