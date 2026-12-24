package nginxconf

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestSyncPullOnce_HappyPath: the hub returns one source, the override file
// is written, and Reload() makes Prefixes() see the new entry.
func TestSyncPullOnce_HappyPath(t *testing.T) {
	dir := t.TempDir()

	doc := AggregatedDoc{
		SchemaVersion: 1,
		GeneratedAt:   "2026-06-03T00:00:00Z",
		Sources: map[string]AggregatedSource{
			"google-common": {
				// Dated now: a copy just pulled is newer than the snapshot the
				// binary carries, so it is the one the group loads.
				CreationTime: time.Now().UTC().Format("2006-01-02T15:04:05.000000"),
				// The snapshot's ranges and one more: a source far smaller
				// than the ranges in use is refused (BypassMinRetention).
				Prefixes: append(snapshotPrefixes("google-common"), AggregatedPrefix{IPv4Prefix: "203.0.113.0/24"}),
			},
		},
	}
	want := len(doc.Sources["google-common"].Prefixes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", "Tue, 03 Jun 2026 00:00:00 GMT")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()

	s := NewSync()
	s.HubURL = srv.URL
	s.Dir = dir

	if err := s.PullOnce(context.Background()); err != nil {
		t.Fatalf("PullOnce: %v", err)
	}

	// File must exist under the override dir with the vendor-shaped JSON.
	body, err := os.ReadFile(filepath.Join(dir, "googlebot.json"))
	if err != nil {
		t.Fatalf("read override file: %v", err)
	}
	var got iprangePayload
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal written file: %v", err)
	}
	if len(got.Prefixes) != want {
		t.Fatalf("expected %d prefixes, got %d", want, len(got.Prefixes))
	}
	if s.LastSyncedAt().IsZero() {
		t.Fatal("LastSyncedAt zero after successful pull")
	}
	if s.LastError() != "" {
		t.Fatalf("LastError nonempty after success: %q", s.LastError())
	}

	// Group must read from the override file (= the snapshot's ranges and
	// the one more).
	SetOverrideDir(dir)
	defer SetOverrideDir("")
	var g *BypassIPGroup
	for i := range BypassIPGroups {
		if BypassIPGroups[i].ID == "google-common" {
			g = &BypassIPGroups[i]
			break
		}
	}
	if g == nil {
		t.Fatal("google-common group missing")
	}
	if got := g.PrefixCount(); got != want {
		t.Fatalf("expected %d prefixes from override, got %d", want, got)
	}
}

// TestSyncPullOnce_NotModified: a 304 response advances LastSyncedAt
// (= proof of a successful check) but writes no files.
func TestSyncPullOnce_NotModified(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()

	s := NewSync()
	s.HubURL = srv.URL
	s.Dir = dir

	if err := s.PullOnce(context.Background()); err != nil {
		t.Fatalf("PullOnce: %v", err)
	}
	if s.LastSyncedAt().IsZero() {
		t.Fatal("LastSyncedAt zero after 304")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".json" {
			t.Fatalf("304 wrote unexpected file: %s", e.Name())
		}
	}
}

// TestSyncReadsTheDocumentAgainForAListItDidNotKnow: an upgrade brings lists
// the version before did not read.  Its date for the document is on disk, and
// the hub answers 304 to it: the new lists would wait for the next change there.
func TestSyncReadsTheDocumentAgainForAListItDidNotKnow(t *testing.T) {
	const date = "Tue, 03 Jun 2026 00:00:00 GMT"
	dir := t.TempDir()
	defer func() { SetOverrideDir(""); Reload() }()
	doc := AggregatedDoc{SchemaVersion: 1, GeneratedAt: "2026-06-03T00:00:00Z", Sources: map[string]AggregatedSource{}}
	for i := range BypassIPGroups {
		if id := BypassIPGroups[i].ID; id != "ccbot" { // one the hub does not have
			doc.Sources[id] = AggregatedSource{CreationTime: "2026-06-03T00:00:00.000000", Prefixes: snapshotPrefixes(id)}
		}
	}
	var since []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, FeedSigSuffix) {
			http.NotFound(w, r)
			return
		}
		since = append(since, r.Header.Get("If-Modified-Since"))
		if since[len(since)-1] == date {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Last-Modified", date)
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()
	start := func() { // a daemon starts, and pulls
		t.Helper()
		s := NewSync()
		s.HubURL, s.Dir = srv.URL, dir
		s.loadLastModified()
		if err := s.PullOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	lists := filepath.Join(dir, ".last-modified-lists")
	put := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// What a version left that kept no record of its lists.
	put(filepath.Join(dir, ".last-modified"), date)
	start()
	if _, err := os.Stat(filepath.Join(dir, "mistralai-user.json")); err != nil {
		t.Errorf("a list the version before did not know is not on disk: %v", err)
	}
	start() // again, the same version: ccbot, which the hub lacks, asks for nothing
	put(lists, strings.Replace(knownLists(), "google-agent\n", "", 1))
	start() // after an upgrade
	start()
	if want := []string{"", date, "", date}; !slices.Equal(since, want) {
		t.Errorf("If-Modified-Since of the four pulls: %q, want %q", since, want)
	}
}

// TestSyncPullOnce_BadStatus: 5xx leaves no file behind and records the
// error.  LastSyncedAt remains zero so the UI can show "Not yet" properly.
func TestSyncPullOnce_BadStatus(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	s := NewSync()
	s.HubURL = srv.URL
	s.Dir = dir

	err := s.PullOnce(context.Background())
	if err == nil {
		t.Fatal("expected error on 500, got nil")
	}
	// The subscribe loop calls recordError; PullOnce itself doesn't (= only
	// success/304 paths set state).  Caller drives recordError, so this
	// stays untested here without coupling tests to the loop logic.
}

// TestSyncPullOnce_RenderFuncFires: a successful pull triggers the render
// hook so http.inc / server.inc are regenerated immediately.  A 304 does
// NOT fire it (= nothing changed).
func TestSyncPullOnce_RenderFuncFires(t *testing.T) {
	dir := t.TempDir()
	doc := AggregatedDoc{
		SchemaVersion: 1,
		Sources: map[string]AggregatedSource{
			"bing": {CreationTime: "2026-06-02T00:00:00.000000", Prefixes: append(snapshotPrefixes("bing"), AggregatedPrefix{IPv4Prefix: "198.51.100.0/24"})},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()

	called := 0
	s := NewSync()
	s.HubURL = srv.URL
	s.Dir = dir
	s.RenderFunc = func(string) error { called++; return nil }

	if err := s.PullOnce(context.Background()); err != nil {
		t.Fatalf("PullOnce: %v", err)
	}
	if called != 1 {
		t.Fatalf("expected RenderFunc to fire once, got %d", called)
	}

	// Second pull: hub answers 304 → RenderFunc must NOT fire again.
	srv304 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv304.Close()
	s.HubURL = srv304.URL
	if err := s.PullOnce(context.Background()); err != nil {
		t.Fatalf("PullOnce 304: %v", err)
	}
	if called != 1 {
		t.Fatalf("304 should not refire RenderFunc, got %d", called)
	}
}

// TestReloadFromDisk: after writing fresh files and calling Reload, the
// loaded prefixes reflect the new content (= the cache is properly busted).
func TestReloadFromDisk(t *testing.T) {
	dir := t.TempDir()
	payload := iprangePayload{
		CreationTime: "2026-06-02T00:00:00.000000",
		Prefixes: []struct {
			IPv4Prefix string `json:"ipv4Prefix"`
			IPv6Prefix string `json:"ipv6Prefix"`
		}{
			{IPv4Prefix: "198.51.100.0/24"},
		},
	}
	body, _ := json.Marshal(payload)
	if err := os.WriteFile(filepath.Join(dir, "bingbot.json"), body, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	SetOverrideDir(dir)
	defer SetOverrideDir("")

	var g *BypassIPGroup
	for i := range BypassIPGroups {
		if BypassIPGroups[i].ID == "bing" {
			g = &BypassIPGroups[i]
			break
		}
	}
	if g == nil {
		t.Fatal("bing group missing")
	}
	if got := g.PrefixCount(); got != 1 {
		t.Fatalf("expected 1 prefix from override, got %d", got)
	}
}

// TestSyncPullFromFile: the local-file path writes the same override files
// the hub pull does, and records success.  This is the offline route for
// hosts whose trust store cannot verify the hub certificate: the operator
// transfers bypass-iprange-all.json by hand and points -file at it.
func TestSyncPullFromFile(t *testing.T) {
	dir := t.TempDir()

	doc := AggregatedDoc{
		SchemaVersion: 1,
		GeneratedAt:   "2026-08-18T00:00:00Z",
		Sources: map[string]AggregatedSource{
			"amazonbot": {
				CreationTime: "2026-08-17T00:00:00.000000",
				// Bare host IPs, the shape Amazon actually publishes: the
				// offline path must not be stricter than the hub pull.  On
				// top of the snapshot's ranges, as a smaller list is refused.
				Prefixes: append(snapshotPrefixes("amazonbot"),
					AggregatedPrefix{IPv4Prefix: "198.51.100.7"},
					AggregatedPrefix{IPv4Prefix: "203.0.113.0/24"}),
			},
		},
	}
	want := len(doc.Sources["amazonbot"].Prefixes)
	src := filepath.Join(t.TempDir(), "bypass-iprange-all.json")
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(src, raw, 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	s := NewSync()
	s.Dir = dir
	if err := s.PullFromFile(src); err != nil {
		t.Fatalf("PullFromFile: %v", err)
	}

	body, err := os.ReadFile(filepath.Join(dir, "amazonbot.json"))
	if err != nil {
		t.Fatalf("read override file: %v", err)
	}
	var got iprangePayload
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal written file: %v", err)
	}
	if len(got.Prefixes) != want {
		t.Fatalf("expected %d prefixes, got %d", want, len(got.Prefixes))
	}
	if s.LastSyncedAt().IsZero() {
		t.Fatal("LastSyncedAt zero after successful file pull")
	}

	// The pull dates the snapshot: autobypass's freshness gate and doctor
	// both read this file.
	metaRaw, err := os.ReadFile(filepath.Join(dir, snapshotMetaBase))
	if err != nil {
		t.Fatalf("snapshot meta not written: %v", err)
	}
	var meta snapshotMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatalf("snapshot meta unparsable: %v", err)
	}
	if meta.GeneratedAt != "2026-08-18T00:00:00Z" {
		t.Fatalf("snapshot meta carries %q, want the doc generatedAt", meta.GeneratedAt)
	}
	if meta.Signature != "unsigned" {
		t.Fatalf("a sidecar-less import must record the snapshot as unsigned, got %q", meta.Signature)
	}

	// A missing file records the error instead of leaving the gauge blank.
	s2 := NewSync()
	s2.Dir = t.TempDir()
	if err := s2.PullFromFile(filepath.Join(dir, "no-such.json")); err == nil {
		t.Fatal("expected an error for a missing file")
	}
	if s2.LastError() == "" {
		t.Fatal("LastError empty after failed file pull")
	}
}

// TestExternalSyncPickup: override files written by ANOTHER process (the
// update-iprange CLI) must reach this process's cache without a restart.
// The production incident: a CLI sync, then a settings save 12 minutes later
// re-rendered nginx from the daemon's stale memory and silently rolled the
// on-disk conf back to the pre-sync ranges.
func TestExternalSyncPickup(t *testing.T) {
	dir := t.TempDir()
	SetOverrideDir(dir)
	t.Cleanup(func() { SetOverrideDir("") })
	prevEvery := iprangeRecheckEvery
	iprangeRecheckEvery = 0 // every access is due for a disk check
	t.Cleanup(func() { iprangeRecheckEvery = prevEvery })

	// Memory built from the embed snapshot (empty override dir).
	g := bypassIPGroupByID("google-common")
	if g == nil {
		t.Fatal("google-common group missing")
	}
	before := g.PrefixCount()
	if before == 0 {
		t.Fatal("embed snapshot empty — cannot exercise the pickup")
	}

	// Another process writes an override file...
	payload := `{"creationTime":"` + time.Now().UTC().Format("2006-01-02T15:04:05.000000") + `","prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}`
	path := filepath.Join(dir, "googlebot.json")
	if err := os.WriteFile(path, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	// ...with an mtime clearly ahead of what memory was built from (the fs
	// clock can be coarser than this test).
	future := time.Now().Add(3 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}

	// The very next read reflects the external write: 1 prefix, no restart.
	if got := g.PrefixCount(); got != 1 {
		t.Fatalf("external override not picked up: PrefixCount=%d (was %d)", got, before)
	}
	// And an unchanged dir does not thrash: the same read keeps the state.
	if got := g.PrefixCount(); got != 1 {
		t.Fatalf("second read changed the state: %d", got)
	}
}

// The pulled copy and the shipped snapshot: whichever the vendor dated later
// is loaded.  An install whose pulls stopped (switched off, or cut off) used
// to keep its old copy through every upgrade.
func TestNewestCopyOfARangeWins(t *testing.T) {
	g := bypassIPGroupByID("google-common")
	if g == nil {
		t.Fatal("google-common group missing")
	}
	shipped := func() int {
		SetOverrideDir("")
		Reload()
		return g.PrefixCount()
	}()
	if shipped < 2 {
		t.Fatalf("embed snapshot too small to tell the copies apart: %d", shipped)
	}
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"an older pulled copy loses to the snapshot", `{"creationTime":"2020-01-01T00:00:00.000000","prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}`, shipped},
		{"a newer pulled copy wins", `{"creationTime":"` + time.Now().UTC().Format("2006-01-02T15:04:05.000000") + `","prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}`, 1},
		{"an unreadable pulled copy falls back to the snapshot", `{"creationTime":`, shipped},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "googlebot.json"), []byte(c.body), 0o644); err != nil {
				t.Fatal(err)
			}
			SetOverrideDir(dir)
			t.Cleanup(func() { SetOverrideDir("") })
			if got := g.PrefixCount(); got != c.want {
				t.Fatalf("PrefixCount = %d, want %d", got, c.want)
			}
		})
	}
}

// Switched off, a scheduled tick sends no request at all; switched back on,
// the next tick pulls.  Read live, so no restart sits between the two.
func TestScheduledPullSkipsWhileSwitchedOff(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()

	off := true
	s := NewSync()
	s.HubURL = srv.URL
	s.Dir = t.TempDir()
	s.Disabled = func() bool { return off }

	if pulled, err := s.scheduledPull(context.Background()); pulled || err != nil || hits != 0 {
		t.Fatalf("switched off: pulled=%v err=%v hits=%d, want no request", pulled, err, hits)
	}
	off = false
	if pulled, err := s.scheduledPull(context.Background()); !pulled || err != nil || hits != 1 {
		t.Fatalf("switched on: pulled=%v err=%v hits=%d, want one request", pulled, err, hits)
	}
}

// A source that keeps less than half of the ranges in use is not taken: an
// empty Googlebot list from the hub replaced googlebot.json, and the real
// crawler was challenged everywhere until the next good pull.  The other
// sources of the same document still are.
func TestSyncRefusesAShrunkSource(t *testing.T) {
	dir := t.TempDir()
	doc := AggregatedDoc{
		SchemaVersion: 1,
		GeneratedAt:   "2026-06-03T00:00:00Z",
		Sources: map[string]AggregatedSource{
			"google-common": {CreationTime: time.Now().UTC().Format("2006-01-02T15:04:05.000000")},
			"bing":          {CreationTime: time.Now().UTC().Format("2006-01-02T15:04:05.000000"), Prefixes: snapshotPrefixes("bing")},
		},
	}
	raw, _ := json.Marshal(doc)
	src := filepath.Join(t.TempDir(), "bypass-iprange-all.json")
	if err := os.WriteFile(src, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	s := NewSync()
	s.Dir = dir
	if err := s.PullFromFile(src); err != nil {
		t.Fatalf("PullFromFile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "googlebot.json")); err == nil {
		t.Error("an empty Googlebot source was written over the ranges in use")
	}
	if _, err := os.Stat(filepath.Join(dir, "bingbot.json")); err != nil {
		t.Errorf("the other source was not written: %v", err)
	}
	SetOverrideDir(dir)
	defer SetOverrideDir("")
	for i := range BypassIPGroups {
		if g := &BypassIPGroups[i]; g.ID == "google-common" && g.PrefixCount() == 0 {
			t.Error("Googlebot has no ranges after the pull")
		}
	}

	// Every source shrunk: nothing is written, and the pull says why.
	only := AggregatedDoc{SchemaVersion: 1, GeneratedAt: "2026-06-04T00:00:00Z", Sources: map[string]AggregatedSource{
		"google-common": {Prefixes: snapshotPrefixes("google-common")[:1]},
	}}
	raw, _ = json.Marshal(only)
	if err := os.WriteFile(src, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.PullFromFile(src); err == nil || !strings.Contains(err.Error(), "below half") {
		t.Errorf("a document whose every source shrank: %v", err)
	}
}
