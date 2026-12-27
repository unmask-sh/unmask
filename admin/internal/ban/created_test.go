package ban

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A ban on a fingerprint stops it from every address.  The address the
// operator filled in beside it is a note of where the client was seen, and
// the announcement named that address and nothing else: it read as a ban on
// one visitor.  It goes out without the address -- also when the ban had to
// wait for the database -- and a ban on an address keeps it.
func TestFingerprintBanIsAnnouncedWithoutTheAddress(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	mgr := New(d, filepath.Join(dir, "ban.list"), 0)
	type said struct{ ip, ja4 string }
	var got []said
	mgr.OnCreated = func(ip, ja4, source, reason, bannedBy string) { got = append(got, said{ip, ja4}) }

	const ip = "203.0.113.7"
	for _, held := range []bool{false, true} {
		d.HoldWrites(held)
		for _, c := range []struct {
			scope string
			want  said
		}{
			{ScopeJA4Only, said{"", keyJA4}},
			{ScopeIPJA4, said{ip, keyJA4}},
			{ScopeIPOnly, said{ip, keyJA4}},
		} {
			got = nil
			if err := mgr.AddManualWithScope(context.Background(), ip, keyJA4, c.scope, "seen at the login page", "op", "deny", 0); err != nil {
				t.Fatalf("%s (writes held: %v): %v", c.scope, held, err)
			}
			if len(got) != 1 || got[0] != c.want {
				t.Errorf("%s (writes held: %v) is announced as %v, want %v once", c.scope, held, got, c.want)
			}
		}
	}
	d.HoldWrites(false)
}
