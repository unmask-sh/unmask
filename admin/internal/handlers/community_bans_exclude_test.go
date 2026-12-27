package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/communitybans"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// Excluding a shared ban is done for a visitor who is being stopped, and
// nginx goes on stopping that visitor until its next reload.  The page said
// "excluded" and no more.  The row is out of the file nginx reads by the time
// the click is answered, the hub reached or not, and the page asks for the
// reload that applies it.
func TestExcludedSharedBanWaitsForTheReloadOnly(t *testing.T) {
	h, hub := newCommunityBansSaveHarness(t)
	const good = `{"generated_at":1,"version":2,"entries":[
		{"match":"ip_only","ip":"203.0.113.9","score":4,"promoted":true,"reason":"one"},
		{"match":"ip_only","ip":"203.0.113.10","score":4,"promoted":true,"reason":"two"}]}`
	hub.body = good
	mode := func(m string) {
		t.Helper()
		if _, err := h.mutateSettings(func(s *settings.Settings) error { s.CommunityBans.SubscribeMode = m; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	page := func() string {
		t.Helper()
		return renderAs(t, h.AdminCommunityBansIndex, "/unmask/admin/community-bans/", user.RoleAdmin, "en")
	}
	const waiting = `<div class="banner ok" id="saved-reload" role="status" style="display:none">`
	if b := page(); strings.Contains(b, `id="saved-reload"`) {
		t.Error("the list is off: nothing waits for a reload, and the page has the banner for it")
	}
	mode(settings.SubscribeFetchApply)
	if _, err := h.CommunityBans.Pull(t.Context()); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(h.CommunityBans.MapDir, communitybans.MapFileIP)
	holds := func(ip string) bool {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), `"`+ip+`" 1;`)
	}
	if !holds("203.0.113.9") || !holds("203.0.113.10") {
		t.Fatal("the pull did not write both rows")
	}
	b := page()
	i := strings.Index(b, waiting)
	if i < 0 {
		t.Fatalf("no banner for the script to show: %.200q", b)
	}
	if line, _, _ := strings.Cut(b[i:], "\n"); !strings.Contains(line, "sudo nginx -t &amp;&amp; sudo nginx -s reload") {
		t.Errorf("the banner hands over no reload command: %q", line)
	}
	if n := strings.Count(b, `data-mute-action="mute"`); n != 2 {
		t.Fatalf("%d rows to exclude, want 2", n)
	}

	toggle := func(action string) {
		t.Helper()
		form := url.Values{"key": {"ip_only:203.0.113.9"}, "action": {action}}
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/community-bans/mute-toggle", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminCommunityBansMuteToggle(rr, asRole(r, "admin"))
		if rr.Code != http.StatusFound {
			t.Fatalf("%s: %d %s", action, rr.Code, rr.Body.String())
		}
	}
	// The hub answers with nothing usable from here on.
	hub.body = "the hub is away"
	asked := atomic.LoadInt32(&hub.hits)
	toggle("mute")
	if holds("203.0.113.9") {
		t.Error("the click is answered, and nginx's file still has the row: the reload would change nothing")
	}
	if !holds("203.0.113.10") {
		t.Error("the other row went with it")
	}
	if n := atomic.LoadInt32(&hub.hits) - asked; n != 0 {
		t.Errorf("the exclusion asked the hub %d time(s)", n)
	}
	b = page()
	if n := strings.Count(b, `data-mute-action="unmute"`); n != 1 {
		t.Errorf("%d excluded rows on the page, want 1", n)
	}
	if !strings.Contains(b, "nginx drops the row at its next reload") {
		t.Error("the excluded row does not say when nginx follows")
	}

	// Back: the hub's row again, by a pull that is started at once.
	hub.body = good
	toggle("unmute")
	for deadline := time.Now().Add(5 * time.Second); !holds("203.0.113.9"); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the resumed row did not come back")
		}
	}
	// Let that pull end before the test's directory goes.
	for deadline := time.Now().Add(5 * time.Second); h.snapshotSettings().CommunityBans.Entries != 2 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	mode(settings.SubscribeFetch)
	if b := page(); strings.Contains(b, `id="saved-reload"`) {
		t.Error("the list is only fetched: nothing waits for a reload, and the page has the banner for it")
	}
}

// The colour of a row says what its badge says: green is a ban in force here.
// An excluded row stayed green, and the legend had it as "applied".
func TestExcludedSharedBanIsNotDrawnAsApplied(t *testing.T) {
	h, hub := newCommunityBansSaveHarness(t)
	hub.body = `{"generated_at":1,"version":2,"entries":[
		{"match":"ip_only","ip":"203.0.113.9","score":4,"promoted":true,"reason":"one"},
		{"match":"ip_only","ip":"203.0.113.10","score":4,"promoted":true,"reason":"two"},
		{"match":"ip_only","ip":"203.0.113.11","score":2,"reason":"three"}]}`
	set := func(mode string) {
		t.Helper()
		if _, err := h.mutateSettings(func(s *settings.Settings) error {
			s.CommunityBans.SubscribeMode = mode
			s.CommunityBans.LocalMutes = []string{"ip_only:203.0.113.9"}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	set(settings.SubscribeFetchApply)
	if _, err := h.CommunityBans.Pull(t.Context()); err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile(`(?s)<tr class="feed-row ([^"]*)" data-ip="([^"]*)".*?</tr>`)
	badge := regexp.MustCompile(`<(button|span)[^>]*class="(?:[^" ]+ )*([\w-]+-badge)"[^>]*>([^<]*)<`)
	rows := func(role string) map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, m := range row.FindAllStringSubmatch(renderAs(t, h.AdminCommunityBansIndex, "/unmask/admin/community-bans/", role, "en"), -1) {
			// The badge of the status cell is the one that is no count.
			for _, b := range badge.FindAllStringSubmatch(m[0], -1) {
				if b[2] != "reports-badge" {
					out[m[2]] = m[1] + " / " + b[1] + " " + b[2]
					break
				}
			}
		}
		return out
	}
	same := func(what string, got, want map[string]string) {
		t.Helper()
		if len(got) != len(want) {
			t.Errorf("%s: %d rows, want %d", what, len(got), len(want))
		}
		for ip, w := range want {
			if got[ip] != w {
				t.Errorf("%s: %s is %q, want %q", what, ip, got[ip], w)
			}
		}
	}
	same("applied", rows(user.RoleAdmin), map[string]string{
		"203.0.113.9":  "row-reports / button muted-badge",
		"203.0.113.10": "row-enforced / button enforced-badge",
		"203.0.113.11": "row-reports not-promoted / span not-applied-badge",
	})
	// An account that may only read sees the same, with nothing to press: the
	// server refuses its click.
	same("applied, for a viewer", rows(user.RoleViewer), map[string]string{
		"203.0.113.9":  "row-reports / span muted-badge",
		"203.0.113.10": "row-enforced / span enforced-badge",
		"203.0.113.11": "row-reports not-promoted / span not-applied-badge",
	})
	for role, want := range map[string]string{user.RoleAdmin: "true", user.RoleViewer: "false"} {
		b := renderAs(t, h.AdminCommunityBansIndex, "/unmask/admin/community-bans/", role, "en")
		if m := regexp.MustCompile(`var CAN_WRITE =\s*(\w+)\s*;`).FindStringSubmatch(b); m == nil || m[1] != want {
			t.Errorf("the page for %s tells its script %q, want %s", role, m, want)
		}
	}
	// A list that is only fetched applies none of them.
	set(settings.SubscribeFetch)
	same("only fetched", rows(user.RoleAdmin), map[string]string{
		"203.0.113.9":  "row-reports / button muted-badge",
		"203.0.113.10": "row-reports / span not-applied-badge",
		"203.0.113.11": "row-reports not-promoted / span not-applied-badge",
	})
}
