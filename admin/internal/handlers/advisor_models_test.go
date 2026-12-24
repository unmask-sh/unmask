package handlers

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// logOf keeps the log entries that hold a word.  The log is the process's: what
// a test before this one left running writes to it as well.
type logOf struct {
	word string
	mu   sync.Mutex
	kept bytes.Buffer
}

func (l *logOf) Write(entry []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if bytes.Contains(entry, []byte(l.word)) {
		l.kept.Write(entry)
	}
	return len(entry), nil
}

func (l *logOf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.kept.String()
}

// The provider's model list keeps itself: fetched once the advisor is on with
// a provider saved, again a day later, and an hour after a try that failed --
// or at once when what was saved changed.  Off, there is no request at all.
func TestModelListKeepsItself(t *testing.T) {
	orig := ModelCachePath
	ModelCachePath = filepath.Join(t.TempDir(), "ai-models.json")
	t.Cleanup(func() { ModelCachePath = orig })
	said := &logOf{word: "ai-models:"}
	log.SetOutput(said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	var calls int32
	answer := `{"data":[{"id":"claude-opus-77","display_name":"Claude Opus 77"}],"has_more":false}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if r.Header.Get("x-api-key") == "bad" {
			http.Error(w, "{\n  \"error\": {\n    \"message\": \"invalid x-api-key\"\n  }\n}", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	other := httptest.NewServer(srv.Config.Handler)
	defer other.Close()

	h := newTestHandler(t)
	save := func(c settings.AIAdvisorConfig) {
		s := h.snapshotSettings()
		s.AIAdvisor = c
		h.SetSettings(s)
	}
	var last modelListTry
	now := time.Now()
	step := func(name string, after time.Duration, want int32) {
		t.Helper()
		now = now.Add(after)
		atomic.StoreInt32(&calls, 0)
		h.keepModelList(context.Background(), now, &last)
		if got := atomic.LoadInt32(&calls); got != want {
			t.Errorf("%s: %d requests, want %d", name, got, want)
		}
	}
	// The kept list's own date is the wall clock's: aged by hand.
	age := func(d time.Duration) {
		t.Helper()
		c := h.loadModelCache()
		if c == nil {
			t.Fatal("no kept list")
		}
		c.FetchedAt = now.Add(-d).Unix()
		if err := saveModelCache(*c); err != nil {
			t.Fatal(err)
		}
	}

	cfg := settings.AIAdvisorConfig{Provider: "anthropic", APIKey: "bad", Endpoint: srv.URL}
	save(cfg)
	step("advisor off", 0, 0)
	cfg.Enabled, cfg.APIKey = true, ""
	save(cfg)
	step("on without a key", 0, 0)

	cfg.APIKey = "bad"
	save(cfg)
	step("a refused key", 0, 1)
	step("a minute later", time.Minute, 0)
	step("an hour later", time.Hour, 1)
	if n := strings.Count(said.String(), "invalid x-api-key"); n != 1 || strings.Count(said.String(), "\n") != 1 {
		t.Errorf("the same failure was logged %d times, want once and on one line:\n%s", n, said.String())
	}
	if strings.Contains(said.String(), `"bad"`) || h.loadModelCache() != nil {
		t.Errorf("the key was logged, or a list kept: %s", said.String())
	}

	cfg.APIKey = "good"
	save(cfg)
	step("a new key, at once", time.Minute, 1)
	if c := h.loadModelCache(); c == nil || len(c.Models) != 1 || c.Models[0].ID != "claude-opus-77" {
		t.Fatalf("the list was not kept: %+v", c)
	}
	step("a list of today", time.Minute, 0)
	age(23 * time.Hour)
	step("not a day old yet", 0, 0)
	age(24 * time.Hour)
	step("a day old", 2*time.Hour, 1)
	age(-3 * time.Hour)
	step("a list from the future", 2*time.Hour, 1)

	// What one endpoint offers is not offered for another.
	cfg.Endpoint = other.URL
	save(cfg)
	if c := h.loadModelCache(); c != nil {
		t.Errorf("another endpoint opens on the kept list: %+v", c)
	}
	step("another endpoint, at once", time.Minute, 1)
	if h.loadModelCache() == nil {
		t.Error("its own list was not kept")
	}

	// An endpoint that lists nothing does not empty the pickers.
	answer = `{"data":[],"has_more":false}`
	age(48 * time.Hour)
	step("an empty answer", 2*time.Hour, 1)
	if c := h.loadModelCache(); c == nil || len(c.Models) != 1 {
		t.Errorf("an empty answer took the kept list's place: %+v", c)
	}
}

// The hub's prices are asked for only by an advisor that uses them.
func TestWantsAICatalog(t *testing.T) {
	h := newTestHandler(t)
	for name, c := range map[string]struct {
		cfg  settings.AIAdvisorConfig
		want bool
	}{
		"off":              {settings.AIAdvisorConfig{Provider: "anthropic", APIKey: "k"}, false},
		"on without a key": {settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic"}, false},
		"anthropic":        {settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k"}, true},
		"openai":           {settings.AIAdvisorConfig{Enabled: true, Provider: "openai", APIKey: "k"}, true},
		"a local model":    {settings.AIAdvisorConfig{Enabled: true, Provider: "ollama", Endpoint: "http://127.0.0.1:11434"}, false},
	} {
		s := h.snapshotSettings()
		s.AIAdvisor = c.cfg
		h.SetSettings(s)
		if got := h.WantsAICatalog(); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// The AI tab says where the prices and default efforts come from and as of
// when, in both languages; and offers the models of the catalog in use.
func TestAITabNamesItsCatalog(t *testing.T) {
	t.Cleanup(func() { aicatalog.Set(nil) })
	h := newTestHandler(t)
	tab := func(lang string) string {
		req := httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/ai-advisor/", nil)
		req.Header.Set("Accept-Language", lang)
		req.SetPathValue("tab", "ai-advisor")
		rr := httptest.NewRecorder()
		h.AdminSettingsIndex(rr, req)
		body := rr.Body.String()
		if !strings.Contains(body, "</html>") {
			t.Fatalf("%s: the page was cut short", lang)
		}
		i := strings.Index(body, `id="ai_catalog"`)
		if i < 0 {
			t.Fatalf("%s: no catalog note", lang)
		}
		return body[i : i+strings.Index(body[i:], "</div>")]
	}
	aicatalog.Set(nil)
	for lang, want := range map[string]string{"ja": "この版に組み込みの一覧", "en": "the list this version ships"} {
		note := tab(lang)
		if !strings.Contains(note, want) || !strings.Contains(note, `data-ts="1`) {
			t.Errorf("%s, built-in: %s", lang, note)
		}
	}
	tb, err := aicatalog.Compile(aicatalog.Doc{SchemaVersion: aicatalog.SchemaVersion, GeneratedAt: "2027-01-02T03:04:05Z", Models: map[string]aicatalog.Model{
		"claude-opus-77": {Provider: "anthropic", Name: "Claude Opus 77", In: 1, Out: 2, Offered: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	aicatalog.Set(tb)
	for lang, want := range map[string]string{"ja": "unmask.sh の一覧", "en": "unmask.sh&#39;s list"} {
		note := tab(lang)
		if !strings.Contains(note, want) || !strings.Contains(note, `data-ts="1798859045"`) {
			t.Errorf("%s, pulled: %s", lang, note)
		}
	}
}
