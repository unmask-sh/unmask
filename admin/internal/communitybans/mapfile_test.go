package communitybans

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The map files' time is when the list last changed: nginx has read them when
// it has loaded its configuration since, and a pull that brings the same list
// every hour is not a change it has yet to read.
func TestMapFilesKeepTheirTimeWhileTheListIsTheSame(t *testing.T) {
	dir := t.TempDir()
	if got := MapsChangedAt(dir); !got.IsZero() {
		t.Fatalf("no map file: changed at %v", got)
	}
	doc := FeedDocument{Version: 2, Entries: []FeedEntry{{IP: "8.8.4.4", Match: MatchIPOnly, Promoted: true}}}
	write := func() {
		t.Helper()
		if err := WriteMapFiles(doc, dir); err != nil {
			t.Fatal(err)
		}
	}
	write()
	old := time.Now().Add(-24 * time.Hour).Truncate(time.Second)
	for _, f := range []string{MapFileIPJA4, MapFileJA4, MapFileIP} {
		if err := os.Chtimes(filepath.Join(dir, f), old, old); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if got := MapsChangedAt(dir); !got.Equal(old) {
		t.Errorf("the same list written again: changed at %v, want %v", got, old)
	}
	doc.Entries = append(doc.Entries, FeedEntry{IP: "8.8.8.8", Match: MatchIPOnly, Promoted: true})
	write()
	if got := MapsChangedAt(dir); !got.After(old) {
		t.Errorf("a row more: still %v", got)
	}
	// The files that did not change keep theirs.
	for f, changed := range map[string]bool{MapFileIP: true, MapFileJA4: false, MapFileIPJA4: false} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if got := !fi.ModTime().Equal(old); got != changed {
			t.Errorf("%s: written again: %v, want %v", f, got, changed)
		}
	}
	// A list that has become empty is a change, too.
	if err := os.Chtimes(filepath.Join(dir, MapFileIP), old, old); err != nil {
		t.Fatal(err)
	}
	doc.Entries = nil
	write()
	if got := MapsChangedAt(dir); !got.After(old) {
		t.Errorf("the list emptied: still %v", got)
	}
}
