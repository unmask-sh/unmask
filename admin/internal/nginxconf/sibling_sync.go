package nginxconf

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/relay"
)

// sibling is a document the hub keeps beside the bypass-IP one -- same
// directory, same signing step -- and PullOnce pulls after it.
type sibling struct {
	file   string // its name on the hub
	marker string // the file its Last-Modified is kept in, in the sync dir
	limit  int64  // the most that is read of it
	// inUse reports whether a pulled copy is.  Only then is the hub asked for
	// a newer one: a restart that found none on disk must not be answered 304.
	inUse func() bool
	// without is what serves on a hub that does not carry the document, for
	// the log.
	without string
	// install checks the body, keeps it in dir and puts it in use (no older
	// document, none that lost half of what it holds), and returns what the
	// log says of it.
	install func(dir string, body []byte) (string, error)
}

// relayList: the relay egress list.  With none pulled the relay bindings are
// off: it is never compiled in.
var relayList = sibling{
	file: relay.FileName, marker: ".relay-last-modified", limit: 32 << 20,
	inUse: func() bool { return relay.Current() != nil },
	install: func(dir string, body []byte) (string, error) {
		t, err := relay.Ingest(dir, body)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("relay list: %d prefixes in %d countries (generated %s)", t.Prefixes, t.Countries, t.GeneratedAt.Format("2006-01-02 15:04Z")), nil
	},
}

// cdnList: the CDN egress list.
var cdnList = sibling{
	file: cdn.FileName, marker: ".cdn-last-modified", limit: 8 << 20,
	inUse:   func() bool { return cdn.Current() != nil },
	without: "the list built into this binary stays in use",
	install: func(dir string, body []byte) (string, error) {
		t, err := cdn.Ingest(dir, body)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("cdn list: %d prefixes of %d CDNs (generated %s)", t.Prefixes, t.Vendors, t.GeneratedAt.Format("2006-01-02 15:04Z")), nil
	},
}

// aiCatalog: the AI providers' prices and default efforts.
var aiCatalog = sibling{
	file: aicatalog.FileName, marker: ".ai-catalog-last-modified", limit: 4 << 20,
	inUse:   func() bool { return aicatalog.Current() != nil },
	without: "the catalog built into this binary stays in use",
	install: func(dir string, body []byte) (string, error) {
		t, err := aicatalog.Ingest(dir, body)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("ai catalog: %d models (generated %s)", t.Len(), t.GeneratedAt.Format("2006-01-02 15:04Z")), nil
	},
}

// siblingURL is where the hub keeps a sibling.
func (s *Sync) siblingURL(d sibling) string {
	u := s.hubURL()
	i := strings.LastIndex(u, "/")
	if i < 0 {
		return ""
	}
	return u[:i+1] + d.file
}

// pullSibling fetches a sibling, checks its detached signature by the rule
// the bypass-IP document is held to (required from the published hub), and
// installs it.  Reports whether a new one went in.  A hub that does not carry
// it answers 404: an error for the caller to log, and what is in use stays.
func (s *Sync) pullSibling(ctx context.Context, d sibling) (bool, error) {
	url := s.siblingURL(d)
	if url == "" {
		return false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	if s.UserAgent != "" {
		req.Header.Set("User-Agent", s.UserAgent)
	}
	marker := filepath.Join(s.dir(), d.marker)
	if d.inUse() {
		if b, err := os.ReadFile(marker); err == nil && len(b) > 0 {
			req.Header.Set("If-Modified-Since", string(b))
		}
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return false, fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return false, nil
	case http.StatusOK:
	case http.StatusNotFound:
		if d.without != "" {
			return false, fmt.Errorf("%s: not on this hub (%s)", url, d.without)
		}
		return false, fmt.Errorf("%s: not on this hub", url)
	default:
		return false, fmt.Errorf("%s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, d.limit))
	if err != nil {
		return false, fmt.Errorf("read body: %w", err)
	}
	if _, err := s.verifyDetachedSigAt(ctx, url, body); err != nil {
		return false, err
	}
	what, err := d.install(s.dir(), body)
	if err != nil {
		return false, err
	}
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		_ = os.WriteFile(marker, []byte(lm), 0o644)
	}
	s.logf("%s", what)
	return true, nil
}
