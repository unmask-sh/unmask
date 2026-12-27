package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/communitybans"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// feedRoundTripper: stub http.RoundTripper that answers every request with a
// canned community-bans feed and counts how many times it was hit.
type feedRoundTripper struct {
	body string
	hits int32
	auth atomic.Value // string: the Authorization header of the most recent request
	path atomic.Value // string: its path
}

func (f *feedRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	atomic.AddInt32(&f.hits, 1)
	f.auth.Store(r.Header.Get("Authorization"))
	f.path.Store(r.URL.Path)
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(f.body)),
		Header:     make(http.Header),
	}, nil
}

// newCommunityBansSaveHarness wires a Handler whose AdminSettingsSave can run
// end-to-end: a temp config.yml on disk (so the fresh-disk-read save path
// works), a writable OutputDir/MapDir (so nginxconf.Render + the pull's
// WriteMapFiles succeed), and a community-bans Client backed by a stub hub.
// subscribe_mode starts off.
func newCommunityBansSaveHarness(t *testing.T) (*Handler, *feedRoundTripper) {
	t.Helper()
	h := newTestHandler(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")

	s := h.snapshotSettings()
	s.Nginx.OutputDir = dir
	s.CommunityBans.MapDir = dir
	s.CommunityBans.SubscribeMode = settings.SubscribeOff
	// Seed a token so the independent post-save register goroutine (which
	// fires when subscribe goes active with an empty token) does not also hit
	// the stub hub and inflate the feed-fetch count.  The feed itself is still
	// a public GET; the token only rides along so the hub can count running
	// installs, which is what TestCommunityBansPullCarriesTheToken covers.
	s.CommunityBans.Token = "seeded-token"
	if err := settings.Save(s, cfgPath); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	h.ConfigPath = cfgPath
	h.SetSettings(s)

	const feed = `{"generated_at":1,"version":2,"entries":[{"match":"ip_only","ip":"203.0.113.9","reason":"test"}]}`
	rt := &feedRoundTripper{body: feed}
	h.CommunityBans = &communitybans.Client{
		UserAgent:      "unmask-test",
		SettingsGetter: h.SnapshotSettings,
		SettingsUpdate: h.UpdateSettings,
		MapDir:         dir,
		HTTPClient:     &http.Client{Transport: rt},
	}
	// Likewise: the hub has this install's name.
	known := s
	known.CommunityBans.SubscribeMode = settings.SubscribeFetch
	h.SetSettings(known)
	if err := h.CommunityBans.TellHN(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.SetSettings(s)
	atomic.StoreInt32(&rt.hits, 0)
	return h, rt
}

// postCommunityBansSave drives AdminSettingsSave for the community-bans tab with
// the given subscribe_mode and returns the recorder.
func postCommunityBansSave(t *testing.T, h *Handler, mode string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"subscribe_mode": {mode}}
	req := httptest.NewRequest(http.MethodPost,
		"/unmask/admin/settings/save?section=community-bans",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.AdminSettingsSave(rr, req)
	return rr
}

// TestCommunityBansSubscribeOnTriggersPull locks the off -> on immediate pull:
// flipping subscribe_mode from off to fetch must kick an out-of-band feed pull
// so the "共有 BAN" browse list (GetCachedDoc) populates right away instead of
// waiting for the next hourly tick.
func TestCommunityBansSubscribeOnTriggersPull(t *testing.T) {
	h, rt := newCommunityBansSaveHarness(t)

	if d := h.CommunityBans.GetCachedDoc(); len(d.Entries) != 0 {
		t.Fatalf("precondition: cached doc should be empty, got %d", len(d.Entries))
	}

	rr := postCommunityBansSave(t, h, settings.SubscribeFetch)
	if rr.Code != http.StatusFound {
		t.Fatalf("save: want 302, got %d body=%s", rr.Code, rr.Body.String())
	}
	// The success path carries saved=1; a render failure would carry an err
	// flash and return before the pull is ever scheduled.
	if loc := rr.Header().Get("Location"); !strings.Contains(loc, "saved=1") {
		t.Fatalf("save did not reach the success path: Location=%q", loc)
	}

	// The pull runs in a goroutine. LastPulledAt is the last thing Pull writes
	// (after WriteMapFiles), so polling it confirms the pull fully completed.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.snapshotSettings().CommunityBans.LastPulledAt > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.snapshotSettings().CommunityBans.LastPulledAt; got == 0 {
		t.Fatal("subscribe off->on did not trigger a feed pull (LastPulledAt still 0)")
	}
	if n := atomic.LoadInt32(&rt.hits); n != 1 {
		t.Fatalf("expected exactly 1 hub fetch, got %d", n)
	}
	doc := h.CommunityBans.GetCachedDoc()
	if len(doc.Entries) != 1 || doc.Entries[0].IP != "203.0.113.9" {
		t.Fatalf("browse doc not populated by the immediate pull: %+v", doc.Entries)
	}
}

// TestCommunityBansSubscribeStaysOffNoPull is the negative: a community-bans
// save that leaves subscribe off must NOT fetch the hub (no off -> on edge).
func TestCommunityBansSubscribeStaysOffNoPull(t *testing.T) {
	h, rt := newCommunityBansSaveHarness(t)

	rr := postCommunityBansSave(t, h, settings.SubscribeOff)
	if rr.Code != http.StatusFound {
		t.Fatalf("save: want 302, got %d body=%s", rr.Code, rr.Body.String())
	}

	// Give any (erroneously) spawned pull goroutine time to run, then assert
	// the hub was never contacted and nothing got cached / stamped.
	time.Sleep(150 * time.Millisecond)
	if n := atomic.LoadInt32(&rt.hits); n != 0 {
		t.Fatalf("off->off save must not fetch the hub, got %d fetches", n)
	}
	if got := h.snapshotSettings().CommunityBans.LastPulledAt; got != 0 {
		t.Fatalf("off->off save must not pull (LastPulledAt=%d)", got)
	}
	if d := h.CommunityBans.GetCachedDoc(); len(d.Entries) != 0 {
		t.Fatalf("off->off save must not populate the browse doc, got %d entries", len(d.Entries))
	}
}

// lastAuth: the Authorization header the stub hub saw, "" when there was none.
func (f *feedRoundTripper) lastAuth() string {
	v, _ := f.auth.Load().(string)
	return v
}

func (f *feedRoundTripper) lastPath() string {
	v, _ := f.path.Load().(string)
	return v
}

// The pull identifies the install so the hub can count deployments that are
// actually running -- without it last_seen_at only moves at register and at
// submit, and a subscriber of many months is indistinguishable from a
// registration thrown away at once.  It is the operator's call, so the two
// states both need locking down: sending it when asked, and sending nothing
// at all when not.  The feed comes back the same either way.
func TestCommunityBansPullCarriesTheToken(t *testing.T) {
	for _, tc := range []struct {
		name     string
		liveness bool
		token    string
		want     string
	}{
		{"opted in", true, "seeded-token", "Bearer seeded-token"},
		{"opted out", false, "seeded-token", ""},
		{"no token yet", true, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, rt := newCommunityBansSaveHarness(t)
			h.updateSettingsInMemory(func(s *settings.Settings) {
				s.CommunityBans.PublishLiveness = tc.liveness
				s.CommunityBans.Token = tc.token
				s.CommunityBans.SubscribeMode = settings.SubscribeFetch
			})
			if _, err := h.CommunityBans.Pull(t.Context()); err != nil {
				t.Fatalf("pull: %v", err)
			}
			if got := rt.lastAuth(); got != tc.want {
				t.Errorf("Authorization header %q, want %q", got, tc.want)
			}
			// Whatever the choice, the feed still arrives.
			if d := h.CommunityBans.GetCachedDoc(); len(d.Entries) != 1 {
				t.Errorf("feed not applied: %d entries, want 1", len(d.Entries))
			}
		})
	}
}

// A handle name that is saved goes to the hub right away, a blanked one too:
// the page says that an empty override goes back to the derived name, and the
// hub kept the old one, on votes and comments and on the next reports.
func TestCommunityBansSaveTellsTheHubTheName(t *testing.T) {
	h, _ := newCommunityBansSaveHarness(t)
	var mu sync.Mutex
	var told []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/feed/me" {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			told = append(told, string(raw))
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"generated_at":1,"version":2,"entries":[]}`))
	}))
	defer srv.Close()
	h.CommunityBans.HTTPClient = srv.Client()
	if err := h.UpdateSettings(func(s *settings.Settings) {
		s.CommunityBans.SubscribeMode = settings.SubscribeFetch
		s.CommunityBans.RegisterURL = srv.URL + "/api/feed/register"
		s.CommunityBans.FeedURL = srv.URL + "/api/feed/list.json"
	}); err != nil {
		t.Fatal(err)
	}
	save := func(name, want string) {
		t.Helper()
		mu.Lock()
		told = nil
		mu.Unlock()
		form := url.Values{"subscribe_mode": {settings.SubscribeFetch}, "hn_override": {name}}
		req := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=community-bans", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminSettingsSave(rr, req)
		if loc := rr.Header().Get("Location"); !strings.Contains(loc, "saved=1") {
			t.Fatalf("the save did not go through: %d %q", rr.Code, loc)
		}
		got := func() string { mu.Lock(); defer mu.Unlock(); return strings.Join(told, " ") }
		for deadline := time.Now().Add(3 * time.Second); got() == "" && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		if got() != want {
			t.Errorf("saved %q: the hub was told %q, want %q", name, got(), want)
		}
		// Waits for the one the save started, which notes what it told, and
		// has nothing to tell itself.
		if err := h.CommunityBans.TellHN(t.Context()); err != nil || got() != want {
			t.Errorf("saved %q: asked again, the hub was told %q (%v)", name, got(), err)
		}
	}
	save("night-owl", `{"override_hn":"night-owl"}`)
	save("", `{"override_hn":""}`)
}

// A name saved while the install neither reports nor fetches goes nowhere, and
// to the hub when fetching is switched on, from the list page as well.
func TestSwitchingTheListOnTellsTheHubTheName(t *testing.T) {
	h, rt := newCommunityBansSaveHarness(t)
	form := url.Values{"subscribe_mode": {settings.SubscribeOff}, "hn_override": {"night-owl"}}
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=community-bans", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.AdminSettingsSave(httptest.NewRecorder(), req)
	if err := h.CommunityBans.TellHN(t.Context()); err != nil || atomic.LoadInt32(&rt.hits) != 0 {
		t.Fatalf("switched off: the hub was asked %d time(s) (%v)", atomic.LoadInt32(&rt.hits), err)
	}
	form = url.Values{"op": {"subscribe-toggle"}, "subscribe_mode": {settings.SubscribeFetch}}
	req = httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), 0)
	h.UserRepo = &user.Repository{DB: h.DB}
	rr := httptest.NewRecorder()
	h.AdminBansSave(rr, asRole(req, "admin"))
	if !h.snapshotSettings().CommunityBans.SubscribeActive() {
		t.Fatalf("the switch did not go through: %d %s", rr.Code, rr.Body)
	}
	for deadline := time.Now().Add(3 * time.Second); atomic.LoadInt32(&rt.hits) == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	// Waits for the one that is running, and has nothing to tell itself.
	if err := h.CommunityBans.TellHN(t.Context()); err != nil || atomic.LoadInt32(&rt.hits) != 1 || rt.lastPath() != "/api/feed/me" {
		t.Errorf("switched on: the hub was asked %d time(s), last for %q (%v)", atomic.LoadInt32(&rt.hits), rt.lastPath(), err)
	}
}

// So does a name that comes back with the state before a save: the restore put
// the note of what the hub had been told back as well, and the hub kept the
// name of the save on whatever this install sent.
func TestARestoreTellsTheHubTheName(t *testing.T) {
	h, _, uid := auditHandler(t)
	var mu sync.Mutex
	hub := "nothing yet" // the last the hub was told
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/feed/me" {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			hub = string(raw)
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"generated_at":1,"version":2,"entries":[]}`))
	}))
	defer srv.Close()
	h.CommunityBans = &communitybans.Client{
		UserAgent:      "unmask-test",
		HTTPClient:     srv.Client(),
		MapDir:         t.TempDir(),
		SettingsGetter: h.SnapshotSettings,
		SettingsUpdate: h.UpdateSettings,
	}
	if err := h.UpdateSettings(func(s *settings.Settings) {
		s.CommunityBans.Token = "seeded-token"
		s.CommunityBans.SubscribeMode = settings.SubscribeFetch
		s.CommunityBans.RegisterURL = srv.URL + "/api/feed/register"
		s.CommunityBans.FeedURL = srv.URL + "/api/feed/list.json"
	}); err != nil {
		t.Fatal(err)
	}
	has := func(what, want string) {
		t.Helper()
		got := func() string { mu.Lock(); defer mu.Unlock(); return hub }
		for deadline := time.Now().Add(3 * time.Second); got() != want && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		if got() != want {
			t.Errorf("%s: the hub was last told %s, want %s", what, got(), want)
		}
		if err := h.CommunityBans.TellHN(t.Context()); err != nil { // waits for the one that is running
			t.Error(err)
		}
	}
	if err := h.CommunityBans.TellHN(t.Context()); err != nil {
		t.Fatal(err)
	}
	has("before", `{"override_hn":""}`)

	form := url.Values{"subscribe_mode": {settings.SubscribeFetch}, "hn_override": {"night-owl"}}
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=community-bans", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.AdminSettingsSave(httptest.NewRecorder(), asSuperadmin(req, uid))
	has("after the save", `{"override_hn":"night-owl"}`)

	row, _ := latestAudit(t, h, "settings_save")
	if rr := restore(h, uid, row.ID); rr.Code != http.StatusFound || h.snapshotSettings().CommunityBans.HNOverride != "" {
		t.Fatalf("the restore did not go through: %d, name %q", rr.Code, h.snapshotSettings().CommunityBans.HNOverride)
	}
	has("after the restore", `{"override_hn":""}`)
}
