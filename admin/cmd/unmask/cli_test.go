package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A word that is no flag ends what the flag package reads, so `migrate status`
// applied the updates that `-status` lists, and the -config after a word was
// dropped with it.  Every command that takes no words says so and does
// nothing.
func TestAWordThatIsNoFlagIsRefused(t *testing.T) {
	config, database := migrateConfig(t, "")
	refused := func(name string, run func([]string) error, args []string, want string) {
		t.Helper()
		var usage usageError
		out, err := captureStdout(t, func() error { return run(args) })
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), want) {
			t.Errorf("unmask %s %s: %v, want a refusal with %q", name, strings.Join(args, " "), err, want)
		}
		if out != "" {
			t.Errorf("unmask %s %s prints %q", name, strings.Join(args, " "), out)
		}
		if _, err := os.Stat(database); err == nil {
			t.Fatalf("unmask %s %s created the database", name, strings.Join(args, " "))
		}
	}
	refused("migrate", cmdMigrate, []string{"-config", config, "status"}, `"status": did you mean -status?`)
	refused("migrate", cmdMigrate, []string{"status", "-config", config}, `"status": did you mean -status?`)
	refused("db-prune", cmdDBPrune, []string{"-config", config, "rebuild"}, `"rebuild": `+"`unmask db-prune -h`")
	for name, run := range map[string]func([]string) error{
		"analyze": cmdAnalyze, "backup": cmdBackup, "config-init": cmdConfigInit, "db-analyze": cmdDBAnalyze,
		"db-vacuum": cmdDBVacuum, "doctor": cmdDoctor, "events": cmdEvents, "install-ipgeo": cmdInstallIPGeo,
		"mcp": cmdMCP, "render-nginx": cmdRenderNginx, "review-crawler-list": cmdReviewCrawlerList,
		"stats": cmdStats, "update-crawler-list": cmdUpdateCrawlerList, "update-iprange": cmdUpdateIPRange,
		"upgrade-review": cmdUpgradeReview, "user list": cmdUserList,
	} {
		refused(name, run, []string{"word"}, `unexpected argument "word"`)
	}
	// The commands that do take words refuse the ones after them: a password
	// with a space in it made an account whose password was its first word.
	refused("user create", cmdUserCreate, []string{"ann", "-config", config, "-password", "correct-horse", "battery"}, `"battery"`)
	refused("user set-role", cmdUserSetRole, []string{"ann", "admin", "-config", config, "x"}, `"x"`)
	refused("user", cmdUser, []string{"remove", "ann", "-config", config}, "unknown user sub-command: remove")
}

// To open a SQLite file that is not there is to create it.  A command that
// reads what is in one, or changes it, says there is none instead.
func TestACommandDoesNotCreateTheDatabaseItReads(t *testing.T) {
	config, database := migrateConfig(t, "")
	for name, run := range map[string]func() error{
		"analyze":     func() error { return cmdAnalyze([]string{"-config", config}) },
		"db-analyze":  func() error { return cmdDBAnalyze([]string{"-config", config}) },
		"events":      func() error { return cmdEvents([]string{"-config", config}) },
		"mcp":         func() error { return cmdMCP([]string{"-config", config}) },
		"stats":       func() error { return cmdStats([]string{"-config", config}) },
		"user list":   func() error { return cmdUserList([]string{"-config", config}) },
		"user create": func() error { return cmdUserCreate([]string{"ann", "-config", config, "-password", "Correct-horse-1"}) },
	} {
		if _, err := captureStdout(t, run); err == nil || !strings.Contains(err.Error(), "no database at "+database) {
			t.Errorf("unmask %s without a database: %v", name, err)
		}
		if _, err := os.Stat(database); err == nil {
			t.Fatalf("unmask %s created the database", name)
		}
	}
	// `migrate` is the one that creates it, and the directory above it.
	s := settings.Settings{DB: settings.DB{SQLitePath: filepath.Join(filepath.Dir(database), "new", "unmask.sqlite")}}
	if _, err := openDB(s); err == nil {
		t.Error("openDB opened a database that is not there")
	}
	if _, err := os.Stat(filepath.Dir(s.DB.SQLitePath)); err == nil {
		t.Error("openDB created the directory")
	}
	if _, err := captureStdout(t, func() error { return cmdMigrate([]string{"-config", config}) }); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(t, func() error { return cmdStats([]string{"-config", config}) }); err != nil {
		t.Errorf("stats, once there is one: %v", err)
	}
}

// -h is the one thing ExitOnError would end the test for; the rest of
// parseFlags is what the commands above rest on.
func TestParseFlagsReadsTheFlags(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	n := fs.Int("n", 1, "")
	if err := parseFlags(fs, []string{"-n", "3"}); err != nil || *n != 3 {
		t.Errorf("-n 3: %d, %v", *n, err)
	}
	if err := parseFlags(fs, []string{"-m"}); err == nil {
		t.Error("an unknown flag passes")
	}
}

// sudo's PATH on Enterprise Linux has no /usr/local/sbin, where an nginx built
// from source may be: doctor passed its checks over without a word.
func TestNginxIsLookedForWherePATHDoesNotReach(t *testing.T) {
	has := t.TempDir()
	if err := os.WriteFile(filepath.Join(has, "nginx"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", has)
	searchSbinForNginx()
	if got := os.Getenv("PATH"); got != has {
		t.Errorf("a PATH that finds nginx became %s", got)
	}
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	searchSbinForNginx()
	if got := os.Getenv("PATH"); !strings.HasPrefix(got, empty+":") || !strings.HasSuffix(got, ":/usr/local/sbin:/usr/local/bin") {
		t.Errorf("without nginx on it, PATH is %s", got)
	}
}
