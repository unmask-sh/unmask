//go:build ignore

// gen brings snapshot.json, the catalog built into the binary, up to the
// document the hub publishes; "make update-iprange-embed" runs it before a
// release.  A document that says the same of every model leaves the file
// alone: a new date is no reason for a commit.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

const snapshot = "internal/aicatalog/snapshot.json" // from admin/

func main() {
	log.SetFlags(0)
	log.SetPrefix("ai catalog: ")
	if err := refresh(nginxconf.SyncDefaultHubURL[:strings.LastIndex(nginxconf.SyncDefaultHubURL, "/")+1] + aicatalog.FileName); err != nil {
		log.Fatal(err)
	}
}

func refresh(url string) error {
	body, err := get(url)
	if err != nil {
		return err
	}
	sig, err := get(url + nginxconf.FeedSigSuffix)
	if err != nil {
		return err
	}
	if err := nginxconf.VerifyFeedSignature(body, sig); err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	have, err := os.ReadFile(snapshot)
	if err != nil {
		return err
	}
	var was, now aicatalog.Doc
	if err := json.Unmarshal(have, &was); err != nil {
		return err
	}
	if err := json.Unmarshal(body, &now); err != nil {
		return err
	}
	if maps.Equal(was.Models, now.Models) {
		log.Printf("unchanged (%d models)", len(was.Models))
		return nil
	}
	// The checks a daemon makes: no older document, none that lost models.
	dir, err := os.MkdirTemp("", "ai-catalog-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if _, err := aicatalog.Ingest(dir, body); err != nil {
		return err
	}
	log.Printf("%d models -> %d", len(was.Models), len(now.Models))
	return os.WriteFile(snapshot, body, 0o644)
}

func get(url string) ([]byte, error) {
	c := http.Client{Timeout: 30 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}
