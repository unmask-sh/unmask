package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A second serve on the same database is refused before it touches a socket,
// naming the serve that runs; once that one is gone, the next one starts.
func TestLockServeRefusesASecond(t *testing.T) {
	var s settings.Settings
	s.DB.Driver = "sqlite"
	s.DB.SQLitePath = filepath.Join(t.TempDir(), "unmask.sqlite")
	release, err := lockServe(s)
	if err != nil {
		t.Fatalf("the first serve: %v", err)
	}
	lock := filepath.Join(filepath.Dir(s.DB.SQLitePath), ".serve.lock")
	if b, _ := os.ReadFile(lock); strings.TrimSpace(string(b)) != strconv.Itoa(os.Getpid()) {
		t.Errorf("the lock names %q, want this pid", b)
	}
	if _, err := lockServe(s); err == nil || !strings.Contains(err.Error(), "another unmask serve is running") || !strings.Contains(err.Error(), strconv.Itoa(os.Getpid())) {
		t.Errorf("a second serve: %v", err)
	}
	release()
	again, err := lockServe(s)
	if err != nil {
		t.Fatalf("after the first one ended: %v", err)
	}
	again()
}

// A trial beside the installed daemon: a database of its own, and the log
// socket of the config it was copied from.  It took the socket away from the
// running daemon, which heard nothing of nginx from then on.
func TestLockServeKeepsTheLogSocketWithTheFirst(t *testing.T) {
	run := t.TempDir()
	of := func(db string) (s settings.Settings) {
		s.DB.SQLitePath = filepath.Join(t.TempDir(), db)
		s.NginxLog.Enabled, s.NginxLog.SocketPath = true, filepath.Join(run, "unmask", "log.sock")
		return s
	}
	installed, trial := of("unmask.sqlite"), of("trial.sqlite")
	release, err := lockServe(installed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockServe(trial); err == nil || !strings.Contains(err.Error(), "receives nginx's access log at "+trial.NginxLog.SocketPath) ||
		!strings.Contains(err.Error(), "(pid "+strconv.Itoa(os.Getpid())+",") || !strings.Contains(err.Error(), "nginx_log.socket_path") {
		t.Errorf("the log socket is taken: %v", err)
	}
	// Refused over the socket, it holds nothing of its own database either.
	elsewhere := trial
	elsewhere.NginxLog.SocketPath = filepath.Join(run, "trial", "log.sock")
	for name, s := range map[string]settings.Settings{"a socket of its own": elsewhere, "no access log": func() settings.Settings {
		s := trial
		s.NginxLog.Enabled = false
		return s
	}()} {
		r, err := lockServe(s)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		r()
	}
	release()
	if r, err := lockServe(trial); err != nil {
		t.Errorf("after the first one ended: %v", err)
	} else {
		r()
	}
}

// What the lock leaves beside the socket, held and released, is directories
// alone.  A regular file there kept systemd from starting the daemon again on
// a host with SELinux enforcing: it gives the runtime directory's content to
// the unit's user before a start, and may not do so with a file.
func TestLockServeLeavesNoFileBesideTheSocket(t *testing.T) {
	for _, driver := range []string{"sqlite", "mysql"} {
		run := filepath.Join(t.TempDir(), "unmask")
		var s settings.Settings
		s.DB.Driver, s.DB.SQLitePath = driver, filepath.Join(t.TempDir(), "unmask.sqlite")
		s.NginxLog.Enabled, s.NginxLog.SocketPath = true, filepath.Join(run, "log.sock")
		look := func(when string, want ...string) {
			t.Helper()
			var got []string
			_ = filepath.WalkDir(run, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					t.Fatal(err)
				}
				if !d.IsDir() {
					t.Errorf("%s, %s: %s is not a directory", driver, when, p)
				}
				if p != run {
					rel, _ := filepath.Rel(run, p)
					got = append(got, rel)
				}
				return nil
			})
			if !slices.Equal(got, want) {
				t.Errorf("%s, %s: %v, want %v", driver, when, got, want)
			}
		}
		pid := filepath.Join("log.sock.lock", strconv.Itoa(os.Getpid()))
		release, err := lockServe(s)
		if err != nil {
			t.Fatal(err)
		}
		look("held", "log.sock.lock", pid)
		release()
		// The next one's pid takes the place of the one before it, which may
		// have ended without a word.
		if err := os.Rename(filepath.Join(run, pid), filepath.Join(run, "log.sock.lock", "1")); err != nil {
			t.Fatal(err)
		}
		if release, err = lockServe(s); err != nil {
			t.Fatal(err)
		}
		look("held by the next", "log.sock.lock", pid)
		release()
	}
}

// A directory that is somebody else's, at the lock's name or behind a link
// there, is locked and signed like any other, and keeps what it holds.
func TestLockServeRemovesNothingButPids(t *testing.T) {
	theirs := t.TempDir()
	for _, n := range []string{"notes.txt", "12.bak"} {
		if err := os.WriteFile(filepath.Join(theirs, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var s settings.Settings
	s.DB.Driver, s.NginxLog.SocketPath = "mysql", filepath.Join(t.TempDir(), "log.sock")
	if err := os.Symlink(theirs, s.NginxLog.SocketPath+".lock"); err != nil {
		t.Fatal(err)
	}
	release, err := lockServe(s)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, n := range []string{"notes.txt", "12.bak", strconv.Itoa(os.Getpid())} {
		if _, err := os.Stat(filepath.Join(theirs, n)); err != nil {
			t.Error(err)
		}
	}
	if _, err := lockServe(s); err == nil || !strings.Contains(err.Error(), "(pid "+strconv.Itoa(os.Getpid())+",") {
		t.Errorf("a second serve: %v", err)
	}
}

// Two daemons on purpose, each with a database and a log socket of its own:
// the sockets are side by side, in the directory a unit lets them write to.
func TestLockServeTwoSocketsInOneDirectory(t *testing.T) {
	run := t.TempDir()
	of := func(sock string) (s settings.Settings) {
		s.DB.SQLitePath = filepath.Join(t.TempDir(), "unmask.sqlite")
		s.NginxLog.Enabled, s.NginxLog.SocketPath = true, filepath.Join(run, sock)
		return s
	}
	first, err := lockServe(of("log.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	second, err := lockServe(of("log2.sock"))
	if err != nil {
		t.Fatalf("a socket of its own, and refused: %v", err)
	}
	second()
}

// One daemon, its database and its log socket in one directory that the
// configuration names in two ways (a symbolic link; in a container, one
// volume mounted twice), is not refused over a lock it holds itself.
func TestLockServeOneDirectoryUnderTwoNames(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "run")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	var s settings.Settings
	s.DB.SQLitePath = filepath.Join(dir, "unmask.sqlite")
	s.NginxLog.Enabled, s.NginxLog.SocketPath = true, filepath.Join(link, "log.sock")
	release, err := lockServe(s)
	if err != nil {
		t.Fatalf("refused over its own lock: %v", err)
	}
	release()
}

func TestServeLocks(t *testing.T) {
	t.Chdir(t.TempDir())
	var s settings.Settings
	paths := func() (got []string) {
		for _, l := range serveLocks(s) {
			got = append(got, l.path)
		}
		return got
	}
	s.DB.SQLitePath, s.NginxLog.SocketPath = "lib/unmask.sqlite", "run/log.sock"
	for _, c := range []struct {
		what, driver, socket string
		log                  bool
		want                 []string
	}{
		{"sqlite", "", "run/log.sock", true, []string{"lib/.serve.lock", "run/log.sock.lock"}},
		{"sqlite, no access log", "sqlite", "run/log.sock", false, []string{"lib/.serve.lock"}},
		{"both in one directory", "sqlite", "lib/log.sock", true, []string{"lib/.serve.lock", "lib/log.sock.lock"}},
		{"mariadb", "mysql", "run/log.sock", true, []string{"run/log.sock.lock"}},
		{"mariadb, no access log", "mysql", "run/log.sock", false, []string{"run/log.sock.lock"}},
		{"nowhere", "mysql", "", true, nil},
	} {
		s.DB.Driver, s.NginxLog.SocketPath, s.NginxLog.Enabled = c.driver, c.socket, c.log
		if got := paths(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
	// A directory that cannot hold the lock: serve starts unguarded.
	s.DB.Driver, s.DB.SQLitePath, s.NginxLog.SocketPath = "sqlite", "/nonexistent-dir/x/unmask.sqlite", ""
	if release, err := lockServe(s); err != nil {
		t.Errorf("an unwritable place refused the start: %v", err)
	} else {
		release()
	}
}
