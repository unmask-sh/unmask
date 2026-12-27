package communitybans

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The hub puts the name it was last told on an install's reports, votes and
// comments.  Only a report carried a name, and only one that was set: a name
// the operator blanked stayed in public use.
func TestTellHNGivesTheHubTheNameTheSettingsAskFor(t *testing.T) {
	var names []string
	var status atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/feed/me" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("asked for %s %s (%q)", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]string
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("body %s: %v", raw, err)
		}
		name, sent := body["override_hn"]
		if !sent {
			t.Errorf("body %s names no override_hn, which the hub cannot tell from a blank one", raw)
		}
		names = append(names, name)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	var cur settings.Settings
	cur.CommunityBans.SubscribeMode = settings.SubscribeFetch
	cur.CommunityBans.RegisterURL = srv.URL + "/api/feed/register"
	c := &Client{
		UserAgent:      "unmask-test",
		SettingsGetter: func() settings.Settings { return cur },
		SettingsUpdate: func(f func(*settings.Settings)) error { f(&cur); return nil },
		MapDir:         t.TempDir(),
	}
	tell := func(wantErr bool) {
		t.Helper()
		if err := c.TellHN(t.Context()); (err != nil) != wantErr {
			t.Errorf("TellHN: %v, want an error: %v", err, wantErr)
		}
	}
	want := func(what string, w ...string) {
		t.Helper()
		if !slices.Equal(names, w) {
			t.Errorf("%s: the hub was told %q, want %q", what, names, w)
		}
	}

	cur.CommunityBans.HNOverride = "first-name"
	tell(false)
	want("without a token")

	cur.CommunityBans.Token = "tok"
	tell(false)
	tell(false)
	want("a name, asked twice", "first-name")

	// The hub is down: the name stays to be told.
	status.Store(http.StatusBadGateway)
	cur.CommunityBans.HNOverride = ""
	tell(true)
	status.Store(http.StatusOK)
	tell(false)
	tell(false)
	want("a name blanked while the hub was down", "first-name", "", "")

	// The hub refuses the name: that is its answer, not a reason to ask on.
	status.Store(http.StatusBadRequest)
	cur.CommunityBans.HNOverride = "refused"
	tell(false)
	tell(false)
	want("a refused name", "first-name", "", "", "refused")
}

// What the settings say goes to the hub once, a blanked name included: not
// again after a restart, and again under another token -- a config.yml that was
// copied to a second host, whose hub entry has no such name.
func TestTheHubIsToldANameOnce(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/feed/me" {
			asked = append(asked, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		}
		_, _ = w.Write([]byte(`{"generated_at":1,"version":2,"entries":[]}`))
	}))
	defer srv.Close()
	var cur settings.Settings
	cur.CommunityBans.Token = "tok"
	cur.CommunityBans.HN = "swift-otter-a3f7"
	cur.CommunityBans.SubscribeMode = settings.SubscribeFetch
	cur.CommunityBans.RegisterURL = srv.URL + "/api/feed/register"
	cur.CommunityBans.FeedURL = srv.URL + "/api/feed/list.json"
	dir := t.TempDir()
	daemon := func() *Client {
		return &Client{
			UserAgent:      "unmask-test",
			SettingsGetter: func() settings.Settings { return cur },
			SettingsUpdate: func(f func(*settings.Settings)) error { f(&cur); return nil },
			MapDir:         dir,
		}
	}
	daemon().start(t.Context())
	daemon().start(t.Context())
	cur.CommunityBans.Token = "the other host's"
	daemon().start(t.Context())
	if want := []string{"tok", "the other host's"}; !slices.Equal(asked, want) {
		t.Errorf("the hub was told under %q, want %q", asked, want)
	}
	// The file is world-readable: what it says of the token is a mark.
	if b, err := os.ReadFile(filepath.Join(dir, "community-bans-state.json")); err != nil || !strings.Contains(string(b), `"told"`) || strings.Contains(string(b), "other host") {
		t.Errorf("the state file: %s (%v)", b, err)
	}
}

// Reporting is on under terms that have changed since, and fetching is off: the
// settings page shows both off, and nothing goes to the hub.
func TestTheHubHearsNothingUnderOldTerms(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
	}))
	defer srv.Close()
	var cur settings.Settings
	cur.CommunityBans.SubmitEnabled, cur.CommunityBans.TermsAcceptedAt = true, 1
	cur.CommunityBans.TermsAcceptedVersion = settings.CurrentCommunityBansTermsVersion - 1
	cur.CommunityBans.Token, cur.CommunityBans.HNOverride = "tok", "night-owl"
	cur.CommunityBans.RegisterURL = srv.URL + "/api/feed/register"
	cur.CommunityBans.FeedURL = srv.URL + "/api/feed/list.json"
	c := &Client{
		UserAgent:      "unmask-test",
		SettingsGetter: func() settings.Settings { return cur },
		SettingsUpdate: func(f func(*settings.Settings)) error { f(&cur); return nil },
		MapDir:         t.TempDir(),
	}
	c.start(t.Context())
	if err := c.TellHN(t.Context()); err != nil || len(asked) != 0 {
		t.Errorf("the hub was asked %q (%v)", asked, err)
	}
}

// A report carries the name, and the hub keeps it.  One that was under way
// while the name was changed brought the old one back, for good: the hub had
// been told the new one, and was not told again.
func TestAReportUnderWayDoesNotBringTheOldNameBack(t *testing.T) {
	arrived, answer := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var hub string // the name the hub has
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/feed/submit" {
			close(arrived)
			<-answer
		}
		var body struct {
			OverrideHN string `json:"override_hn"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		mu.Lock()
		hub = body.OverrideHN
		mu.Unlock()
	}))
	defer srv.Close()
	var cur settings.Settings
	cur.CommunityBans.SubmitEnabled, cur.CommunityBans.TermsAcceptedAt = true, 1
	cur.CommunityBans.TermsAcceptedVersion = settings.CurrentCommunityBansTermsVersion
	cur.CommunityBans.Token, cur.CommunityBans.HNOverride = "tok", "old-name"
	cur.CommunityBans.RegisterURL = srv.URL + "/api/feed/register"
	cur.CommunityBans.SubmitURL = srv.URL + "/api/feed/submit"
	c := &Client{
		UserAgent:      "unmask-test",
		SettingsGetter: func() settings.Settings { mu.Lock(); defer mu.Unlock(); return cur },
		SettingsUpdate: func(f func(*settings.Settings)) error { mu.Lock(); defer mu.Unlock(); f(&cur); return nil },
		MapDir:         t.TempDir(),
	}
	if err := c.TellHN(t.Context()); err != nil {
		t.Fatal(err)
	}
	sent := make(chan error)
	go func() { sent <- c.Submit(t.Context(), SubmitRequest{IP: "203.0.113.9"}) }()
	<-arrived
	mu.Lock()
	cur.CommunityBans.HNOverride = ""
	mu.Unlock()
	if err := c.TellHN(t.Context()); err != nil {
		t.Fatal(err)
	}
	close(answer)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if hub != "" {
		t.Errorf("the hub has %q, and the settings a blank name", hub)
	}
}
