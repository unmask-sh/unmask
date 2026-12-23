package ipgeo

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// put renames a copy of src over dst, as an updater does, and gives it an age.
func put(t *testing.T, src, dst string, age time.Duration) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(tmp, at, at); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		t.Fatal(err)
	}
}

// `unmask install-ipgeo` from cron puts a new file in place and tells nobody:
// the daemon answered from the one it had open until it was restarted, and
// its own daily check found the file on disk up to date.
func TestReloadReplacedTakesTheNewFile(t *testing.T) {
	geo, asn := testCountryDB(t), testASNDB(t)
	dir := t.TempDir()
	country, network := filepath.Join(dir, "country.mmdb"), filepath.Join(dir, "asn.mmdb")
	put(t, geo, country, time.Hour)
	r := Open(country, network) // no ASN file yet
	defer r.Close()
	if r.ReloadReplaced() {
		t.Error("the file that is open was taken for a new one")
	}
	if r.LookupInfo("203.0.113.1").ASN != 0 || r.ASNLoaded() {
		t.Fatal("an ASN from nowhere")
	}

	put(t, asn, network, 2*time.Second)
	if r.ReloadReplaced() {
		t.Error("read a file that may still be being written")
	}
	put(t, asn, network, time.Minute)
	if !r.ReloadReplaced() || !r.ASNLoaded() {
		t.Error("the file that came was not taken")
	}
	if got := r.LookupInfo("203.0.113.1"); got.ASN != 64500 || got.Country != "JP" {
		t.Errorf("answers as before: %+v", got)
	}
	if r.ReloadReplaced() {
		t.Error("taken a second time")
	}

	// Neither a file that is none nor one that is gone takes the open one away.
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("<html>not found</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	put(t, junk, country, time.Minute)
	if r.ReloadReplaced() || !r.Loaded() || r.LookupInfo("203.0.113.7").Country != "JP" {
		t.Error("a broken file took the place of the open one")
	}
	if err := os.Remove(country); err != nil {
		t.Fatal(err)
	}
	if r.ReloadReplaced() || r.LookupInfo("203.0.113.8").Country != "JP" {
		t.Error("a removed file took the open one away")
	}
	put(t, geo, country, time.Minute)
	if !r.ReloadReplaced() {
		t.Error("the good file after the broken one was not taken")
	}
}
