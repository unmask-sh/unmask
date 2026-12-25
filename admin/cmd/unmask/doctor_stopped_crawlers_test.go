package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// stoppedCrawlers: a configuration with every published list the package turns
// on, and the crawlers named set as modes says.
func stoppedCrawlers(t *testing.T, modes map[string]string) settings.Settings {
	t.Helper()
	s, err := settings.LoadFromYAML("")
	if err != nil {
		t.Fatal(err)
	}
	s.Nginx.SearchBots.UpstreamPatternMode = modes
	return s
}

// Doctor says what became of the published lists of the crawlers that are
// stopped, and nothing where none is.
func TestDescribeListStops(t *testing.T) {
	if stops := nginxconf.BypassListStops(stoppedCrawlers(t, nil).Nginx); len(stops) != 0 {
		t.Fatalf("nothing stopped: %+v", stops)
	}
	got := describeListStops(nginxconf.BypassListStops(stoppedCrawlers(t, map[string]string{
		"[cC]laude[bB]ot": "black", "GPTBot": "black", "BingPreview\\/": "black",
	}).Nginx))
	for _, want := range []string{
		"claude rests for ClaudeBot, and Claude-SearchBot, Claude-User",
		"pass from its addresses by name",
		"openai-gptbot rests for GPTBot;",
		"bing stays on for its search engine and does not let BingPreview through",
	} {
		if !strings.Contains(got+";", want) {
			t.Errorf("the line lacks %q:\n%s", want, got)
		}
	}

	// A whole group is counted, not listed.
	many := []string{"GPTBot", "CCBot", "PerplexityBot", "Amzn-User", "Claude-User", "Claude-Web"}
	if got := describeListStops([]nginxconf.ListStops{{ID: "x", Stopped: many, Rests: true}}); !strings.HasSuffix(got, "x rests for GPTBot, CCBot, PerplexityBot, Amzn-User and 2 more") {
		t.Errorf("six stopped crawlers: %q", got)
	}
}

// A search engine on Stop is a warning, by name: the genuine one is stopped
// too.  While that waits for the review of the upgrade it is not, and doctor's
// line on the review stands for both.
func TestDoctorWarnsOfAStoppedSearchEngine(t *testing.T) {
	const ads, bing = "AdsBot-Google([^-]|$)", "bingbot"
	for _, c := range []struct {
		what     string
		modes    map[string]string
		reviewed string
		ok       int
		warn     string
	}{
		{"nothing stopped", nil, "v0.1.64", 0, ""},
		{"an AI trainer and an ad crawler", map[string]string{"GPTBot": "black", ads: "black"}, "v0.1.64", 1, ""},
		{"a search engine among them", map[string]string{"GPTBot": "black", bing: "black"}, "v0.1.64", 1, "stopped search engines | bingbot: "},
		{"not reviewed", map[string]string{"GPTBot": "black", bing: "black"}, "v0.1.63", 0, ""},
	} {
		s := stoppedCrawlers(t, c.modes)
		s.Nginx.UpgradeReviewPolicy, s.Nginx.EnforcementReviewedVersion = settings.UpgradeReviewReview, c.reviewed
		got, addOK, addWarn, _ := newCaptures()
		checkStoppedCrawlers(s, addOK, addWarn)
		if len(got.ok) != c.ok || (len(got.warn) == 1) != (c.warn != "") || c.warn != "" && !strings.HasPrefix(got.warn[0], c.warn) {
			t.Errorf("%s: ok=%v warn=%v, want %d line(s) and the warning %q", c.what, got.ok, got.warn, c.ok, c.warn)
		}
	}
}

// A crawler at normal checks passes from its vendor's addresses, or is named
// here.  One whose list rests for another crawler of it still does.
func TestUnrescuedCrawlers(t *testing.T) {
	const user, bot = "Claude-User", "[cC]laude[bB]ot"
	if got := unrescuedCrawlers(stoppedCrawlers(t, map[string]string{user: "none"}).Nginx); len(got) != 0 {
		t.Errorf("its list is on: %v", got)
	}
	if got := unrescuedCrawlers(stoppedCrawlers(t, map[string]string{user: "none", bot: "black"}).Nginx); len(got) != 0 {
		t.Errorf("its list rests, and it is held to the addresses: %v", got)
	}
	s := stoppedCrawlers(t, map[string]string{user: "none"})
	s.Nginx.BypassIPEnabledPresets = slices.DeleteFunc(s.Nginx.BypassIPEnabledPresets, func(id string) bool { return id == "claude" })
	s.Nginx.BypassIPAutoExcluded = []string{"claude"}
	if got := unrescuedCrawlers(s.Nginx); !slices.Equal(got, []string{user}) {
		t.Errorf("its list is off: %v, want %s", got, user)
	}
}

// A published list that was turned off stays in the list nginx's module reads
// until nginx is reloaded.  That file is the one config.yml asks for, and the
// line says what is in it.
func TestBypassListFreshnessNamesAKeptList(t *testing.T) {
	root := t.TempDir()
	s := stoppedCrawlers(t, nil)
	s.Secret.BVSecret = "0123456789abcdef0123456789abcdef"
	s.Nginx.OutputDir = filepath.Join(root, "out")
	s.Nginx.ConfPath = filepath.Join(root, "nginx.conf")
	s.Nginx.Honeypot.BanFilePath = filepath.Join(root, "ban", "banned.txt")
	if err := nginxconf.Render(s, "", "test"); err != nil {
		t.Fatal(err)
	}
	s.Nginx.BypassIPEnabledPresets = slices.DeleteFunc(slices.Clone(s.Nginx.BypassIPEnabledPresets), func(id string) bool { return id == "bing" })
	s.Nginx.BypassIPAutoExcluded = []string{"bing"}
	if err := nginxconf.Render(s, "", "test"); err != nil {
		t.Fatal(err)
	}

	dry := t.TempDir()
	if err := nginxconf.Render(s, dry, "test"); err != nil {
		t.Fatal(err)
	}
	live := nginxconf.BypassRuntimePathOf(s)
	check := func() *checks {
		c, ok, warn, _ := newCaptures()
		checkBypassListFreshness(nginxconf.PreviewBypassPath(s, dry), live,
			func(cur []byte) ([]byte, []string) { return nginxconf.BypassListInUse(s, cur) }, warn, ok)
		return c
	}
	if c := check(); len(c.ok) != 1 || len(c.warn) != 0 || !strings.Contains(c.ok[0], "kept in it until nginx has loaded the configuration without: bing") {
		t.Errorf("Bing's list was turned off and nginx not reloaded: ok=%v warn=%v", c.ok, c.warn)
	}

	// An entry that is nobody's is still found beside it.
	b, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live, append(b, "203.0.113.0/24\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := check(); len(c.warn) != 1 || len(c.ok) != 0 {
		t.Errorf("a stray entry: ok=%v warn=%v, want one warning", c.ok, c.warn)
	}
}
