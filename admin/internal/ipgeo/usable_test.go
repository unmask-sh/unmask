package ipgeo

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A country or a network rule needs a database that places addresses; the
// render and the pages ask here whether there is one, of the file on disk.
func TestUsableDatabases(t *testing.T) {
	country, asn := testCountryDB(t), testASNDB(t)
	dir := t.TempDir()
	junk, empty := filepath.Join(dir, "junk.mmdb"), filepath.Join(dir, "empty.mmdb")
	if err := os.WriteFile(junk, []byte("<html>not found</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ what, path, country, asn string }{
		{"the country database", country, "", "names no AS number"},
		{"the ASN database", asn, "names no country", ""},
		{"no path", "", "no database is configured", "no database is configured"},
		{"a path of spaces", "  ", "no database is configured", "no database is configured"},
		{"no file there", filepath.Join(dir, "gone.mmdb"), "no such file", "no such file"},
		{"a file that is no database", junk, "open " + junk, "open " + junk},
		{"an empty file", empty, "open " + empty, "open " + empty},
		{"a directory", dir, dir, dir},
	} {
		for _, k := range []struct {
			kind string
			err  error
			want string
		}{{"country", CountryDBUsable(c.path), c.country}, {"asn", ASNDBUsable(c.path), c.asn}} {
			if k.want == "" && k.err != nil || k.want != "" && (k.err == nil || !strings.Contains(k.err.Error(), k.want)) {
				t.Errorf("%s, asked for %s: %v, want %q", c.what, k.kind, k.err, k.want)
			}
		}
	}
	if !errors.Is(CountryDBUsable(""), ErrNoDatabase) {
		t.Error("no path is not told from a file that cannot be read")
	}
}
