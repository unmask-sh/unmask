package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A window longer than the events are kept for is counted from where they
// begin, and the report says so -- on stderr under -tsv, whose output is
// records only.  The traffic report's counters are kept for a month.
func TestReportsSayWhereTheEventsBegin(t *testing.T) {
	tmp := t.TempDir()
	config, database := filepath.Join(tmp, "config.yml"), filepath.Join(tmp, "stats.db")
	if err := os.WriteFile(config, []byte(fmt.Sprintf("db:\n  driver: sqlite\n  sqlite_path: %s\n", database)), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: database})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-7 * 24 * time.Hour)
	if err := events.Insert(context.Background(), d, &events.Event{IPPacked: events.PackIP("192.0.2.7"), Phase: "serve", OccurredAt: at}); err != nil {
		t.Fatal(err)
	}
	line := "begin at " + at.Format("2006-01-02 15:04") + " UTC"
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"-kind", "phase", "-since", "30d"}, true},
		{[]string{"-kind", "all", "-since", "30d"}, true},
		{[]string{"-kind", "phase", "-since", "7d"}, false},
		{[]string{"-kind", "traffic", "-since", "30d"}, false},
		{[]string{"-kind", "phase", "-since", "30d", "-tsv"}, false},
	} {
		out, err := captureStdout(t, func() error { return cmdStats(append([]string{"-config", config}, c.args...)) })
		if err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if got := strings.Contains(out, line); got != c.want {
			t.Errorf("%v: says where the events begin: %v, want %v\n%s", c.args, got, c.want, out)
		}
	}
	srv := &mcpServer{conn: d}
	for since, want := range map[string]any{"30d": at.Format("2006-01-02 15:04"), "24h": nil} {
		res, err := srv.toolStats(context.Background(), "phase", since, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		if got := res.(map[string]any)["events_begin_utc"]; got != want {
			t.Errorf("the MCP tool over %s: events_begin_utc %v, want %v", since, got, want)
		}
	}
	d.Close()
}
