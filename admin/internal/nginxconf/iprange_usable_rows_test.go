package nginxconf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A document whose rows cannot be read -- a stray space in each -- is as long
// as the one before it, and the guard counted rows: it was taken, and the
// preset it belongs to had no range left.
func TestAPullOfUnreadableRowsKeepsTheRangesInUse(t *testing.T) {
	dir := t.TempDir()
	SetOverrideDir(dir)
	t.Cleanup(func() { SetOverrideDir("") })
	g := bypassIPGroupByID("bing")
	before := g.Prefixes()
	if len(before) == 0 {
		t.Fatal("no built-in ranges; the test's premise is gone")
	}
	ingest := func(row func(i int, p string) string) error {
		src := AggregatedSource{CreationTime: "2099-01-01T00:00:00.000000"}
		for i, p := range before {
			v := AggregatedPrefix{IPv4Prefix: row(i, p)}
			if strings.Contains(p, ":") {
				v = AggregatedPrefix{IPv6Prefix: v.IPv4Prefix}
			}
			src.Prefixes = append(src.Prefixes, v)
		}
		b, err := json.Marshal(AggregatedDoc{SchemaVersion: 1, GeneratedAt: "2026-12-22T00:00:00Z", Sources: map[string]AggregatedSource{"bing": src}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = (&Sync{Dir: dir}).ingest(b, "test", "unsigned")
		return err
	}
	if err := ingest(func(_ int, p string) string { return p + " " }); err == nil || !strings.Contains(err.Error(), "below half") {
		t.Errorf("a list nobody can read: %v, want it refused", err)
	}
	// The same row over and over is one range.
	if err := ingest(func(_ int, _ string) string { return "192.0.2.0/24" }); err == nil {
		t.Error("a list of one range, repeated, was taken for one of many")
	}
	if n := g.PrefixCount(); n != len(before) {
		t.Fatalf("%d ranges in use, want the %d from before", n, len(before))
	}
	// A list that can be read for the most part is taken, for what it says.
	if err := ingest(func(i int, p string) string {
		if i == 0 {
			return p + " "
		}
		return p
	}); err != nil {
		t.Errorf("a list with one row in %d that cannot be read: %v", len(before), err)
	}
	if n := g.PrefixCount(); n != len(before)-1 {
		t.Errorf("%d ranges in use, want %d", n, len(before)-1)
	}
}

// With no address to pass a crawler from, its name still passes: a preset
// switched on whose list holds nothing that can be read held the real crawler
// to ranges that were not there.
func TestAPresetWithoutARangeLeavesTheName(t *testing.T) {
	dir := t.TempDir()
	var n settings.Nginx
	n.BypassIPEnabledPresets = []string{"bing"}
	if !RangeVerifiedUA(n)["bingbot"] {
		t.Fatal("bingbot is not held to its ranges; the test's premise is gone")
	}
	g := bypassIPGroupByID("bing")
	if err := os.WriteFile(filepath.Join(dir, filepath.Base(g.File)), []byte(`{"creationTime":"2099-01-01T00:00:00.000000","prefixes":[{"ipv4Prefix":"192.0.2.0/24 "}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	SetOverrideDir(dir)
	t.Cleanup(func() { SetOverrideDir("") })
	if g.PrefixCount() != 0 {
		t.Fatal("the file on disk is not the one in use; the test's premise is gone")
	}
	if RangeVerifiedUA(n)["bingbot"] {
		t.Error("bingbot's name does not pass any more, and there is no address to pass it from")
	}
}
