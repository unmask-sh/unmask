package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The ownership check looks at the data directory and at the SQLite database,
// wherever that one is kept -- not at what else lies beside it, and at no
// directory of its own choosing where there is no such database.  The setup
// wizard leaves sqlite_path empty with MariaDB, and the directory of an empty
// path is the one doctor was started in.
func TestDataOwnershipLooksAtTheDaemonsFilesOnly(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root owns whatever this test writes")
	}
	// The daemon's user is the owner of the data directory: root, by way of a
	// link to /, so that none of the files written here is the daemon's.
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Symlink("/", dataDir); err != nil {
		t.Fatal(err)
	}
	prev := dataDirForOwner
	dataDirForOwner = dataDir
	t.Cleanup(func() { dataDirForOwner = prev })
	_, _, owner, err := daemonIdentity() // root, or "nobody" in a user namespace
	if err != nil {
		t.Fatal(err)
	}

	shared := t.TempDir()
	db := filepath.Join(shared, "unmask.sqlite")
	for _, name := range []string{"unmask.sqlite", "unmask.sqlite-wal", "somebody-elses.db"} {
		if err := os.WriteFile(filepath.Join(shared, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(shared)

	cases := []struct {
		name string
		db   settings.DB
		want string // what the warning lists, and names to chown; "" = no warning
	}{
		{"MariaDB, as the setup wizard saves it", settings.DB{Driver: "mariadb"}, ""},
		{"MariaDB, the path of an earlier SQLite left in", settings.DB{Driver: "mariadb", SQLitePath: db}, ""},
		{"SQLite, an empty path", settings.DB{Driver: "sqlite"}, ""},
		{"SQLite beside other files", settings.DB{Driver: "sqlite", SQLitePath: db}, db + "|" + db + "-wal"},
		{"SQLite, no driver named", settings.DB{SQLitePath: db}, db + "|" + db + "-wal"},
		{"SQLite, a relative path", settings.DB{SQLitePath: "unmask.sqlite"}, "unmask.sqlite|unmask.sqlite-wal"},
		{"SQLite in the data directory", settings.DB{SQLitePath: filepath.Join(dataDir, shared, "unmask.sqlite")}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, addOK, addWarn, _ := newCaptures()
			checkDataOwnership(settings.Settings{DB: c.db}, addOK, addWarn)
			if c.want == "" {
				if len(got.warn) != 0 || len(got.ok) != 1 {
					t.Errorf("want one [OK] line, got ok=%q warn=%q", got.ok, got.warn)
				}
				return
			}
			if len(got.warn) != 1 {
				t.Fatalf("want one warning, got ok=%q warn=%q", got.ok, got.warn)
			}
			files := strings.Split(c.want, "|")
			for _, part := range []string{
				"2 file(s)", ": " + strings.Join(files, ", ") + " —", "`sudo chown -h " + owner + " " + strings.Join(files, " ") + "`",
			} {
				if !strings.Contains(got.warn[0], part) {
					t.Errorf("the warning lacks %q: %s", part, got.warn[0])
				}
			}
		})
	}

	// Too many to name: a command that takes them all, and leaves root's own
	// part of the data directory to root.
	for i := range 6 {
		if err := os.WriteFile(filepath.Join(shared, fmt.Sprintf("unmask.sqlite.old%d", i)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, addOK, addWarn, _ := newCaptures()
	checkDataOwnership(settings.Settings{DB: settings.DB{SQLitePath: db}}, addOK, addWarn)
	if len(got.warn) != 1 || !strings.Contains(got.warn[0], "(+3 more)") || strings.Contains(got.warn[0], "chown -R") ||
		!strings.Contains(got.warn[0], "`sudo find "+dataDir+" "+db+" ") ||
		!strings.Contains(got.warn[0], " -path "+dataDir+"/plugin -prune -o ! -user "+owner+" -exec chown -h "+owner+" {} +`") {
		t.Errorf("many files: %q", got.warn)
	}
}
