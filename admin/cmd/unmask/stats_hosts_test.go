package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A host the operator disabled (Settings > Sites) is out of the reports, as it
// is out of the statistics pages: the commands read the same settings file.
func TestReportsLeaveOutDisabledHosts(t *testing.T) {
	tmp := t.TempDir()
	config, database := filepath.Join(tmp, "config.yml"), filepath.Join(tmp, "stats.db")
	if err := os.WriteFile(config, []byte(fmt.Sprintf("db:\n  driver: sqlite\n  sqlite_path: %s\nhosts:\n  disabled: [retired]\n", database)), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: database})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	for host, n := range map[string]int{"web1": 1, "retired": 3} {
		for i := 0; i < n; i++ {
			if err := events.Insert(context.Background(), d, &events.Event{
				Site: "a.example", Host: host, IPPacked: events.PackIP("192.0.2.7"), UserAgent: "curl/8", JA4: "t13d_abc", Phase: "serve",
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	d.Close()
	t.Cleanup(func() { events.SetDisabledHosts(nil) })
	for _, site := range []string{"", "a.example"} {
		for _, kind := range []string{"phase", "verdict", "ip", "ua", "ja4"} {
			events.SetDisabledHosts(nil)
			out, err := captureStdout(t, func() error {
				return cmdStats([]string{"-config", config, "-kind", kind, "-site", site, "-tsv"})
			})
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			if got := strings.Split(strings.TrimSpace(out), "\t"); len(got) < 3 || got[2] != "1" {
				t.Errorf("%s of site %q: %q, want the enabled host's 1 event", kind, site, out)
			}
		}
	}
}
