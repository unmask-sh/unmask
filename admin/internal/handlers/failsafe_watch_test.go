package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/banfile"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// failsafeHandler: an installed handler with a notification store, rendering
// into a scratch dir.
func failsafeHandler(t *testing.T, dir string) *Handler {
	t.Helper()
	h := installedHandler(t)
	st := *h.cfg()
	st.Server.BasePath = "/unmask"
	st.Nginx.OutputDir = dir
	h.SetSettings(st)
	h.Notices = notice.New(h.DB)
	return h
}

func failsafeRows(t *testing.T, h *Handler) []notice.Entry {
	t.Helper()
	rows, err := h.Notices.List(context.Background(), 1, notice.KindFailsafe, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// The watch writes a row when the plugin's fail-safe marker appears (crit,
// with the cause place-module wrote) and one when it goes (info) -- never
// one per look, and nothing on a healthy install.  A daemon restart in
// either state adds nothing: the list's last row already says it.
func TestFailsafeWatchNoticesTheMarkerComingAndGoing(t *testing.T) {
	dir := t.TempDir()
	h := failsafeHandler(t, dir)
	ctx := context.Background()
	marker := filepath.Join(dir, nginxconf.FailsafeMarker)

	h.failsafeTick(ctx)
	h.failsafeTick(ctx)
	if rows := failsafeRows(t, h); len(rows) != 0 {
		t.Fatalf("a healthy install got %d row(s): %+v", len(rows), rows)
	}

	if err := os.WriteFile(marker, []byte("native wiring stripped by place-module fail-safe\nreason: no bundled module for host nginx 1.99.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.failsafeTick(ctx)
	h.failsafeTick(ctx)
	rows := failsafeRows(t, h)
	if len(rows) != 1 || !rows[0].Bool("active") || rows[0].Severity != notice.SeverityCrit ||
		rows[0].Str("reason") != "no bundled module for host nginx 1.99.0" || rows[0].Int("since") == 0 {
		t.Fatalf("after the marker appeared: %+v", rows)
	}

	// A restart while the marker is there: the last row says active, so
	// nothing is added.
	h2 := failsafeHandler(t, dir)
	h2.DB, h2.Notices = h.DB, h.Notices
	h2.failsafeTick(ctx)
	if rows := failsafeRows(t, h2); len(rows) != 1 {
		t.Fatalf("a restart under the marker added a row: %+v", rows)
	}

	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	h.failsafeTick(ctx)
	h.failsafeTick(ctx)
	rows = failsafeRows(t, h)
	if len(rows) != 2 || rows[0].Bool("active") || rows[0].Severity != notice.SeverityInfo || !rows[1].Bool("active") {
		t.Fatalf("after the marker went: %+v", rows)
	}

	// A restart on the healthy install with a cleared row on record: nothing.
	h3 := failsafeHandler(t, dir)
	h3.DB, h3.Notices = h.DB, h.Notices
	h3.failsafeTick(ctx)
	if rows := failsafeRows(t, h3); len(rows) != 2 {
		t.Fatalf("a restart after the clearing added a row: %+v", rows)
	}

	// The rows read in the operator's words, on the page and in the panel.
	req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/notices/?kind=native_failsafe", nil), user.RoleAdmin)
	req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
	rr := httptest.NewRecorder()
	h.AdminNoticesIndex(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("notices page: %d %s", rr.Code, rr.Body.String())
	}
	page := rr.Body.String()
	for _, want := range []string{
		"The unmask module was taken out of nginx&#39;s configuration",
		"Cause: no bundled module for host nginx 1.99.0",
		"The unmask nginx module is back; protection resumes",
		`href="/unmask/admin/settings/about/"`,
		`class="sev sev-crit"`, `class="sev sev-info"`,
		">nginx module off<",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the notices page lacks %q", want)
		}
	}
	if strings.Contains(page, "notice.failsafe.") || strings.Contains(page, "notice.kind.native_failsafe") {
		t.Error("the notices page shows a raw key")
	}
}

// The three state gauges: the fail-safe marker, the reload marker, and the
// ban list nginx's worker reads -- each from the install's own files, so an
// alert rule can watch them.
func TestMetricsStateGauges(t *testing.T) {
	dir := t.TempDir()
	h := newTestHandler(t)
	st := *h.cfg()
	st.Nginx.OutputDir = dir
	h.SetSettings(st)
	h.BanFileCheck = func() banfile.Verdict { return banfile.Verdict{OK: true} }

	scrape := func() string {
		t.Helper()
		h.banFileMu.Lock()
		h.banFileAt = time.Time{} // the notice keeps a verdict for a while; read it again
		h.banFileMu.Unlock()
		r := httptest.NewRequest(http.MethodGet, "/unmask/metrics", nil)
		r.RemoteAddr = "127.0.0.1:5555"
		rr := httptest.NewRecorder()
		h.Metrics(rr, r)
		if rr.Code != http.StatusOK {
			t.Fatalf("metrics: %d", rr.Code)
		}
		return rr.Body.String()
	}
	want := func(body string, lines ...string) {
		t.Helper()
		for _, ln := range lines {
			if !strings.Contains(body, ln+"\n") {
				t.Errorf("metrics lack %q", ln)
			}
		}
	}

	body := scrape()
	want(body,
		"# TYPE unmask_native_failsafe_active gauge", "unmask_native_failsafe_active 0",
		"# TYPE unmask_nginx_config_stale gauge", "unmask_nginx_config_stale 0",
		"# TYPE unmask_ban_file_worker_readable gauge", "unmask_ban_file_worker_readable 1",
		"# TYPE unmask_nginxlog_dropped_total counter", "unmask_nginxlog_dropped_total 0",
		"# TYPE unmask_events_bad_rows_total counter", "unmask_events_bad_rows_total 0",
		"# TYPE unmask_events_dropped_total counter", "unmask_events_dropped_total 0")

	if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker), []byte("reason: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, nginxconf.ReloadNeededMarker), []byte("0123456789ab\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.BanFileCheck = func() banfile.Verdict {
		return banfile.Verdict{User: "nginx", Blocker: "/var/lib/unmask", Need: "x"}
	}
	// Under the fail-safe what is on disk is the render without the module:
	// no alert rule is to reload nginx for that.
	want(scrape(), "unmask_native_failsafe_active 1", "unmask_nginx_config_stale 0", "unmask_ban_file_worker_readable 0")

	// While an nginx is being built neither is on: the one that runs has the
	// module, and the render on disk is not one to load.
	if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker), []byte("reason: test\ninert: x\nbuilding: /opt/nginx/src\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want(scrape(), "unmask_native_failsafe_active 0", "unmask_nginx_config_stale 0")
	if err := os.Remove(filepath.Join(dir, nginxconf.FailsafeMarker)); err != nil {
		t.Fatal(err)
	}
	want(scrape(), "unmask_native_failsafe_active 0", "unmask_nginx_config_stale 1")

	if !nginxconf.ClearReloadNeeded(dir, "0123456789ab") {
		t.Fatal("the reload marker was not cleared")
	}
	want(scrape(), "unmask_nginx_config_stale 0")
}

// A marker that is there for a build of nginx is no alarm: the nginx that
// runs has the module, and the marker goes when the build is over.  When it
// stays without the line -- nginx was reloaded in between, or the new build
// is one the plugin has no module for -- it is the alarm it always is.
func TestFailsafeWatchIsSilentDuringABuild(t *testing.T) {
	dir := t.TempDir()
	h := failsafeHandler(t, dir)
	ctx := context.Background()
	marker := filepath.Join(dir, nginxconf.FailsafeMarker)
	put := func(body string) {
		t.Helper()
		if err := os.WriteFile(marker, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	building := "reason: an nginx is being built in /opt/nginx/src\ninert: x\nbuilding: /opt/nginx/src\n"

	// The daemon's first look falls into a build.
	put(building)
	h.failsafeTick(ctx)
	if rows := failsafeRows(t, h); len(rows) != 0 {
		t.Fatalf("a build at the first look got %d row(s): %+v", len(rows), rows)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	h.failsafeTick(ctx)
	// One comes and goes while it runs.
	put(building)
	h.failsafeTick(ctx)
	h.failsafeTick(ctx)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	h.failsafeTick(ctx)
	if rows := failsafeRows(t, h); len(rows) != 0 {
		t.Fatalf("a build that came and went got %d row(s): %+v", len(rows), rows)
	}
	// And one after which the module stays out.
	put(building)
	h.failsafeTick(ctx)
	put("reason: no bundled module for host nginx 1.99.0\ninert: x\n")
	h.failsafeTick(ctx)
	rows := failsafeRows(t, h)
	if len(rows) != 1 || !rows[0].Bool("active") || rows[0].Severity != notice.SeverityCrit ||
		rows[0].Str("reason") != "no bundled module for host nginx 1.99.0" {
		t.Fatalf("the module staying out after a build: %+v", rows)
	}
}

// The marker appearing is also the webhook's and the mail's business: the
// watch hands the change to the notifier, critical while the module is out.
func TestFailsafeWatchAlertsTheWebhook(t *testing.T) {
	dir := t.TempDir()
	h := failsafeHandler(t, dir)
	posts := make(chan map[string]any, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		posts <- m
	}))
	defer srv.Close()
	h.Notifier = notifier.New(notifier.Config{URL: srv.URL, Format: notifier.FormatGeneric})
	ctx := context.Background()

	h.failsafeTick(ctx)
	if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker), []byte("reason: no bundled module for host nginx 1.99.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.failsafeTick(ctx)
	h.failsafeTick(ctx)
	sent := func(why, protection string) {
		t.Helper()
		select {
		case m := <-posts:
			if m["event"] != notifier.EventNativeFailsafe || m["active"] != true || m["severity"] != notifier.SeverityCrit ||
				m["protection"] != protection || m["reason"] != "no bundled module for host nginx 1.99.0" {
				t.Errorf("%s: payload %v, want protection %q", why, m, protection)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: no webhook", why)
		}
		select {
		case m := <-posts:
			t.Errorf("%s: a second look sent again: %v", why, m)
		case <-time.After(200 * time.Millisecond):
		}
	}
	sent("the marker appears", notifier.ProtectionUnknown)
	if rows := failsafeRows(t, h); len(rows) != 1 {
		t.Fatalf("the list has %d row(s)", len(rows))
	}
	// nginx then runs without the module: one alert more.
	h.RenderWatch = renderwatch.New(func() string { return dir })
	h.RenderWatch.SawModule("", "", time.Now().Add(time.Second))
	h.failsafeTick(ctx)
	h.failsafeTick(ctx)
	sent("the protection has ended", notifier.ProtectionOff)
	if rows := failsafeRows(t, h); len(rows) != 2 {
		t.Fatalf("the list has %d row(s) after the protection ended", len(rows))
	}
}

// Where nginx was running when the fail-safe took the module out, it has the
// module loaded still, and "protection is off" would be the wrong thing to
// say: the alert says what ends it, waits for nginx's own log lines to tell,
// and says so once more when it has ended.
func TestFailsafeWatchKnowsWhetherNginxStillHasTheModule(t *testing.T) {
	dir := t.TempDir()
	h := failsafeHandler(t, dir)
	h.RenderWatch = renderwatch.New(func() string { return dir })
	ctx := context.Background()
	marker := filepath.Join(dir, nginxconf.FailsafeMarker)
	out := func(ago time.Duration) time.Time {
		t.Helper()
		if err := os.WriteFile(marker, []byte("reason: nginx -t failed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-ago)
		if err := os.Chtimes(marker, at, at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	page := func(h *Handler, lang string) string {
		t.Helper()
		req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/notices/?kind=native_failsafe", nil), user.RoleAdmin)
		req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: lang})
		rr := httptest.NewRecorder()
		h.AdminNoticesIndex(rr, req)
		return rr.Body.String()
	}

	h.failsafeTick(ctx)
	// Nothing heard yet, half a minute after: the watch waits for a line.
	since := out(30 * time.Second)
	h.RenderWatch.SawModule("0123456789abcdef", "", since.Add(-time.Minute))
	h.failsafeTick(ctx)
	if rows := failsafeRows(t, h); len(rows) != 0 {
		t.Fatalf("before nginx has said anything: %+v", rows)
	}
	// nginx goes on logging its module.
	h.RenderWatch.SawModule("0123456789abcdef", "", since.Add(20*time.Second))
	h.failsafeTick(ctx)
	h.failsafeTick(ctx)
	rows := failsafeRows(t, h)
	if len(rows) != 1 || !rows[0].Bool("active") || rows[0].Str("protection") != "until_reload" || rows[0].Severity != notice.SeverityCrit {
		t.Fatalf("nginx still has the module: %+v", rows)
	}
	for lang, want := range map[string]string{
		"en": "protection ends with the next reload or restart",
		"ja": "次の reload・restart で保護が切れます",
	} {
		body := page(h, lang)
		if !strings.Contains(body, want) || strings.Contains(body, "notice.failsafe.") {
			t.Errorf("%s: the row does not say what ends the protection, or shows a raw key", lang)
		}
		if strings.Contains(body, "is not loaded; protection is off") || strings.Contains(body, "保護が止まっています") {
			t.Errorf("%s: the row says protection is off while nginx has the module", lang)
		}
	}
	// A restart of the daemon in that state adds nothing, and knows it: the
	// end is told by whichever daemon sees it.
	h2 := failsafeHandler(t, dir)
	h2.DB, h2.Notices, h2.RenderWatch = h.DB, h.Notices, h.RenderWatch
	h2.failsafeTick(ctx)
	if rows := failsafeRows(t, h2); len(rows) != 1 {
		t.Fatalf("a daemon started in between added a row: %+v", rows)
	}
	// Somebody reloads nginx: the first line without a module.
	h.RenderWatch.SawModule("", "", since.Add(25*time.Second))
	h2.failsafeTick(ctx)
	h2.failsafeTick(ctx)
	rows = failsafeRows(t, h2)
	if len(rows) != 2 || !rows[0].Bool("active") || rows[0].Str("protection") != "off" || rows[0].Severity != notice.SeverityCrit {
		t.Fatalf("after nginx read the configuration without the module: %+v", rows)
	}
	if body := page(h2, "en"); !strings.Contains(body, "The unmask nginx module is not loaded; protection is off") {
		t.Error("the end of the protection is not told")
	}

	// nginx starts without the module: off from the first line on.
	h3 := failsafeHandler(t, dir)
	h3.RenderWatch = renderwatch.New(func() string { return dir })
	since = out(20 * time.Second)
	h3.RenderWatch.SawModule("", "", since.Add(time.Second))
	h3.failsafeTick(ctx)
	if rows := failsafeRows(t, h3); len(rows) != 1 || rows[0].Str("protection") != "off" {
		t.Fatalf("nginx started without the module: %+v", rows)
	}
	// No line at all: the alert does not wait longer than failsafeHearFor,
	// and then says what it knows and no more.  A line without the module
	// later on is the end of the protection, if there was any.
	h4 := failsafeHandler(t, dir)
	h4.RenderWatch = renderwatch.New(func() string { return dir })
	since = out(failsafeHearFor + time.Second)
	h4.failsafeTick(ctx)
	if rows := failsafeRows(t, h4); len(rows) != 1 || !rows[0].Bool("active") || rows[0].Str("protection") != "unknown" {
		t.Fatalf("nothing heard for %s: %+v", failsafeHearFor, rows)
	}
	for lang, want := range map[string]string{
		"en": "The unmask module was taken out of nginx&#39;s configuration",
		"ja": "nginx の unmask モジュールが設定から外れました",
	} {
		body := page(h4, lang)
		if !strings.Contains(body, want) || strings.Contains(body, "notice.failsafe.") ||
			strings.Contains(body, "is not loaded; protection is off") || strings.Contains(body, "保護が止まっています") {
			t.Errorf("%s: the row for an nginx nothing was heard from: want %q and no claim that protection is off", lang, want)
		}
	}
	h4.RenderWatch.SawModule("0123456789abcdef", "", since.Add(3*time.Minute))
	h4.failsafeTick(ctx)
	if rows := failsafeRows(t, h4); len(rows) != 1 {
		t.Fatalf("nginx has the module still, which the row allowed for: %+v", rows)
	}
	h4.RenderWatch.SawModule("", "", since.Add(4*time.Minute))
	h4.failsafeTick(ctx)
	if rows := failsafeRows(t, h4); len(rows) != 2 || rows[0].Str("protection") != "off" {
		t.Fatalf("nginx runs without the module now: %+v", rows)
	}

	// A row from before the rows told the difference said that protection is
	// off: a daemon that starts over such a row has nothing to add.
	h5 := failsafeHandler(t, dir)
	h5.RenderWatch = h4.RenderWatch
	if err := h5.Notices.Put(ctx, notice.Entry{Kind: notice.KindFailsafe, Severity: notice.SeverityCrit, Detail: map[string]any{"active": true}}); err != nil {
		t.Fatal(err)
	}
	h5.failsafeTick(ctx)
	if rows := failsafeRows(t, h5); len(rows) != 1 {
		t.Fatalf("over a row from an earlier version: %+v", rows)
	}
	if body := page(h5, "en"); !strings.Contains(body, "The unmask nginx module is not loaded; protection is off") {
		t.Error("a row from an earlier version no longer reads as it did")
	}
}

// Several nodes may write into one list, and each has an nginx of its own.  A
// node whose module was in place read another's "taken out" as its own at its
// start, and told everyone that the module was back.
func TestFailsafeWordIsTheNodesOwn(t *testing.T) {
	row := func(host string, active bool, protection string) notice.Entry {
		return notice.Entry{Kind: notice.KindFailsafe, Detail: map[string]any{"host": host, "active": active, "protection": protection}}
	}
	rows := []notice.Entry{ // the newest first
		row("web-1", true, notifier.ProtectionOff),
		row("web-3", false, ""),
		row("web-2", true, notifier.ProtectionUntilReload),
		row("web-3", true, notifier.ProtectionOff),
	}
	for _, tc := range []struct {
		host        string
		shared      bool
		active, off bool
	}{
		{"web-1", true, true, true},
		{"web-2", true, true, false},
		{"web-3", true, false, false}, // its newest: the module is back
		{"web-4", true, false, false}, // healthy all along, or new
		{"0f3a6c", false, true, true}, // one daemon's own database: the same host under a new name
	} {
		if active, off := failsafeWord(rows, tc.host, tc.shared); active != tc.active || off != tc.off {
			t.Errorf("%s (shared %v): active %v, off %v; want %v, %v", tc.host, tc.shared, active, off, tc.active, tc.off)
		}
	}
	if active, off := failsafeWord(nil, "web-1", true); active || off {
		t.Error("an empty list says the module is out")
	}
}

// The database of one daemon: a container that comes back under another name
// still says that the module is back, and the row and the page name the host.
func TestFailsafeEndsForAHostWithAnotherName(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, nginxconf.FailsafeMarker)
	h := failsafeHandler(t, dir)
	h.HostID = "0f3a6c"
	if err := os.WriteFile(marker, []byte("reason: nginx -t failed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.failsafeTick(context.Background())
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	h2 := failsafeHandler(t, dir)
	h2.DB, h2.Notices, h2.HostID = h.DB, h.Notices, "9b21d4"
	h2.failsafeTick(context.Background())
	rows := failsafeRows(t, h2)
	if len(rows) != 2 || rows[0].Bool("active") || rows[0].Str("host") != "9b21d4" || rows[1].Str("host") != "0f3a6c" {
		t.Fatalf("after the restart under another name: %+v", rows)
	}
	for lang, want := range map[i18n.Lang]string{"en": "Host: 0f3a6c.", "ja": "ホスト: 0f3a6c。"} {
		if _, body, _ := noticeText(rows[1], lang, "/unmask"); !strings.HasPrefix(body, want) {
			t.Errorf("%s: the row does not begin with its host: %q", lang, body)
		}
	}
}

// Two nodes on one MariaDB: the one that is healthy says nothing of the other
// at its start, and the one that has just lost its module says so although the
// other has.
func TestMariaDB_FailsafeOfTwoNodes(t *testing.T) {
	shared := openMariaDB(t)
	ctx := context.Background()
	clear := func() {
		if _, err := shared.Exec(`DELETE FROM unmask_notice WHERE kind = ?`, notice.KindFailsafe); err != nil {
			t.Fatal(err)
		}
	}
	clear()
	t.Cleanup(clear)
	node := func(host, dir string) *Handler {
		h := failsafeHandler(t, dir)
		h.DB, h.Notices, h.HostID = shared, notice.New(shared), host
		return h
	}
	strip := func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker), []byte("reason: nginx -t failed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dirA, dirB := t.TempDir(), t.TempDir()
	strip(dirA)
	node("web-1", dirA).failsafeTick(ctx)
	node("web-2", dirB).failsafeTick(ctx)
	if rows := failsafeRows(t, node("web-1", dirA)); len(rows) != 1 || !rows[0].Bool("active") || rows[0].Str("host") != "web-1" {
		t.Fatalf("a healthy node's start changed the list: %+v", rows)
	}
	strip(dirB)
	node("web-2", dirB).failsafeTick(ctx)
	if rows := failsafeRows(t, node("web-1", dirA)); len(rows) != 2 || !rows[0].Bool("active") || rows[0].Str("host") != "web-2" {
		t.Fatalf("the second node's own is not in the list: %+v", rows)
	}
	node("web-1", dirA).failsafeTick(ctx) // a restart under its own marker
	if rows := failsafeRows(t, node("web-1", dirA)); len(rows) != 2 {
		t.Errorf("a restart repeated what the list says already: %+v", rows)
	}
}
