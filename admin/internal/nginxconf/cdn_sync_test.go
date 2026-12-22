package nginxconf

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/relay"
)

// The CDN list and the relay list lie side by side on the hub.  Each is asked
// for by its own name, dated by a marker of its own and rendered when it is
// new, and a hub without the one still delivers the other.
func TestCDNPullBesideTheRelayList(t *testing.T) {
	priv, restore := testFeedKey(t)
	defer restore()
	for _, clear := range []func(){func() { relay.Set(nil) }, func() { cdn.Set(nil) }} {
		clear()
		defer clear()
	}

	// As many ranges as the built-in list, and newer: a list of half the size
	// or an older one is refused.
	ranges := make([]string, cdn.Snapshot().Prefixes)
	for i := range ranges {
		ranges[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	cdnBody, err := json.Marshal(cdn.Doc{SchemaVersion: 1, GeneratedAt: cdn.Snapshot().GeneratedAt.Add(time.Hour).Format(time.RFC3339),
		CDNs: map[string]cdn.Entry{"cloudfront": {Name: "CloudFront", Ranges: ranges}}})
	if err != nil {
		t.Fatal(err)
	}
	const cdnDate, relayDate = "Tue, 22 Dec 2026 06:17:00 GMT", "Mon, 21 Dec 2026 06:17:00 GMT"
	type doc struct {
		body []byte
		date string
	}
	hub := map[string]doc{cdn.FileName: {cdnBody, cdnDate}}
	var asked []string // name@If-Modified-Since, of the two lists
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/feed/")
		d, ok := hub[strings.TrimSuffix(name, FeedSigSuffix)]
		since := r.Header.Get("If-Modified-Since")
		if name == cdn.FileName || name == relay.FileName {
			asked = append(asked, name+"@"+since)
		}
		switch {
		case !ok:
			http.NotFound(w, r)
		case strings.HasSuffix(name, FeedSigSuffix):
			_, _ = w.Write([]byte(SignFeed(priv, d.body) + "\n"))
		case since == d.date:
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("Last-Modified", d.date)
			_, _ = w.Write(d.body)
		}
	}))
	defer srv.Close()
	saved := publishedHubURL
	publishedHubURL = srv.URL + "/feed/bypass-iprange-all.json"
	defer func() { publishedHubURL = saved }()

	var rendered []string
	s := &Sync{Dir: t.TempDir(), PullRelay: true, PullCDN: true,
		RenderFunc: func(what string) error { rendered = append(rendered, what); return nil }}
	pull := func(name string, wantAsked, wantRendered []string) {
		t.Helper()
		asked, rendered = nil, nil
		_ = s.PullOnce(context.Background()) // fails for the bypass-IP document, which this hub does not have
		if !slices.Equal(asked, wantAsked) || !slices.Equal(rendered, wantRendered) {
			t.Errorf("%s: asked %q, rendered %q; want %q and %q", name, asked, rendered, wantAsked, wantRendered)
		}
	}

	pull("the relay list is not there", []string{relay.FileName + "@", cdn.FileName + "@"}, []string{"cdn"})
	if c := cdn.Current(); c == nil || c.Prefixes != len(ranges) || relay.Current() != nil {
		t.Fatalf("in use: cdn %+v, relay %+v", c, relay.Current())
	}
	if b, err := os.ReadFile(filepath.Join(s.Dir, cdn.FileName)); err != nil || string(b) != string(cdnBody) {
		t.Errorf("the list kept on disk: %v", err)
	}
	hub[relay.FileName] = doc{relayDoc(t, "2026-12-21T06:17:00Z"), relayDate}
	pull("the relay list comes", []string{relay.FileName + "@", cdn.FileName + "@" + cdnDate}, []string{"relay"})
	pull("nothing new", []string{relay.FileName + "@" + relayDate, cdn.FileName + "@" + cdnDate}, nil)
	if relay.Current() == nil || cdn.Current() == nil {
		t.Error("a 304 took a list out of use")
	}
}
