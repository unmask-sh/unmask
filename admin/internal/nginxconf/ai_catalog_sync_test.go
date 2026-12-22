package nginxconf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
)

func aiCatalogDoc(t *testing.T, at time.Time, n int) []byte {
	t.Helper()
	models := map[string]aicatalog.Model{}
	for i := range n {
		models[fmt.Sprintf("claude-test-%d", i)] = aicatalog.Model{Provider: "anthropic", In: 1, Out: 5, Effort: "medium"}
	}
	b, err := json.Marshal(aicatalog.Doc{SchemaVersion: aicatalog.SchemaVersion, GeneratedAt: at.UTC().Format(time.RFC3339), Models: models})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The AI providers' prices come from beside the hub document like the relay
// list, held to the same signature, and only while something asks for them:
// an install with the AI advisor off makes no request for them.
func TestAICatalogPull(t *testing.T) {
	priv, restore := testFeedKey(t)
	defer restore()
	defer aicatalog.Set(nil)
	aicatalog.Set(nil)

	// What the hub serves, and how often the catalog was asked for.
	var body []byte
	var sig string
	var asked int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed/" + aicatalog.FileName:
			atomic.AddInt32(&asked, 1)
			if body == nil {
				http.NotFound(w, r)
				return
			}
			if r.Header.Get("If-Modified-Since") != "" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Last-Modified", "Tue, 22 Dec 2026 06:17:00 GMT")
			_, _ = w.Write(body)
		case "/feed/" + aicatalog.FileName + FeedSigSuffix:
			if sig == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(sig + "\n"))
		default:
			http.Error(w, "no", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	saved := publishedHubURL
	publishedHubURL = srv.URL + "/feed/bypass-iprange-all.json"
	defer func() { publishedHubURL = saved }()

	var said bytes.Buffer
	on := false
	s := &Sync{Dir: t.TempDir(), Logger: log.New(&said, "", 0), PullAICatalog: func() bool { return on },
		RenderFunc: func(what string) error { t.Errorf("rendered for %s: nginx reads no prices", what); return nil }}
	kept := filepath.Join(s.Dir, aicatalog.FileName)
	pull := func() string {
		said.Reset()
		_ = s.PullOnce(context.Background())
		return said.String()
	}
	n := aicatalog.Snapshot().Len()
	base := aicatalog.Snapshot().GeneratedAt

	body, sig = aiCatalogDoc(t, base.Add(time.Hour), n), ""
	pull()
	(&Sync{Dir: s.Dir, Logger: s.Logger}).PullOnce(context.Background())
	if atomic.LoadInt32(&asked) != 0 {
		t.Fatal("the catalog was asked for with the advisor off")
	}

	on = true
	for name, bad := range map[string]struct {
		body      []byte
		sig, want string
	}{
		"not on this hub": {nil, "", "the catalog built into this binary stays in use"},
		"unsigned":        {body, "", "signature required"},
		"badly signed":    {body, SignFeed(priv, []byte("other bytes")), "feed signature"},
		"not a catalog":   {[]byte("{}"), SignFeed(priv, []byte("{}")), "ai catalog"},
	} {
		good := body
		body, sig = bad.body, bad.sig
		if out := pull(); !strings.Contains(out, bad.want) {
			t.Errorf("%s: logged %q, want %q", name, out, bad.want)
		}
		if _, err := os.Stat(kept); !os.IsNotExist(err) || aicatalog.Current() != nil {
			t.Errorf("%s: installed", name)
		}
		// Its date is not kept either: the hub would answer 304 to it.
		if _, err := os.Stat(filepath.Join(s.Dir, aiCatalog.marker)); !os.IsNotExist(err) {
			t.Errorf("%s: its date was kept", name)
		}
		body = good
	}

	sig = SignFeed(priv, body)
	if out := pull(); !strings.Contains(out, fmt.Sprintf("ai catalog: %d models", n)) {
		t.Errorf("a good one: logged %q", out)
	}
	if b, err := os.ReadFile(kept); err != nil || !bytes.Equal(b, body) || aicatalog.Current() == nil {
		t.Fatalf("a good one is not in use: %v", err)
	}
	if m, ok := aicatalog.Lookup("claude-test-0"); !ok || m.Out != 5 {
		t.Errorf("its models are not found: %+v %v", m, ok)
	}

	// Unchanged on the hub: a 304, nothing installed, nothing said.
	if got, err := s.pullSibling(context.Background(), aiCatalog); got || err != nil {
		t.Errorf("a conditional re-pull: installed %v, err %v", got, err)
	}
	// A restart that found no copy on disk asks for it whole again.
	aicatalog.Set(nil)
	if got, err := s.pullSibling(context.Background(), aiCatalog); !got || err != nil || aicatalog.Current() == nil {
		t.Errorf("with none in use: installed %v, err %v", got, err)
	}
	// An older one, correctly signed, does not go back over it.
	if err := os.Remove(filepath.Join(s.Dir, aiCatalog.marker)); err != nil {
		t.Fatal(err)
	}
	was := aicatalog.Current()
	body = aiCatalogDoc(t, base.Add(time.Minute), n)
	sig = SignFeed(priv, body)
	if out := pull(); !strings.Contains(out, "older") || aicatalog.Current() != was {
		t.Errorf("an older one: logged %q", out)
	}
}
