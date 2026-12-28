package moduletrial

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// underTest is the nginx UNMASK_TEST_NGINX names and the module for it in
// UNMASK_TEST_NGINX_MODULE, as for the tests of internal/nginxconf.
func underTest(t *testing.T) (nginx, module string, b Build) {
	t.Helper()
	nginx, module = os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if nginx == "" || module == "" {
		t.Skip("UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are not set")
	}
	b, err := Probe(t.Context(), nginx)
	if err != nil {
		t.Fatal(err)
	}
	return nginx, module, b
}

// as is who nginx runs as when root runs the tests: as in the package, nobody
// with root's rights.
func as() *syscall.Credential {
	if os.Geteuid() != 0 {
		return nil
	}
	return &syscall.Credential{Uid: 65534, Gid: 65534}
}

// readable is a temporary directory which that user can read as well.
func readable(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestNginxWorksWithTheModule runs the trial for real: with the module built
// for this nginx, and with that module as the package of the patch release
// before would have it.
func TestNginxWorksWithTheModule(t *testing.T) {
	nginx, module, b := underTest(t)
	r, err := Run(t.Context(), Options{Nginx: nginx, Module: module, As: as()})
	if err != nil {
		t.Fatalf("the module built for nginx %s: %v", b.Version, err)
	}
	t.Logf("nginx %s: %d checks in %s", r.Nginx, r.Checks, r.Took)

	if b.Version.Patch == 0 {
		return
	}
	dir := readable(t)
	earlier, renumbered := filepath.Join(dir, "earlier.so"), filepath.Join(dir, "renumbered.so")
	before := b.Version
	before.Patch--
	if _, err := renumber(module, earlier, before); err != nil {
		t.Fatal(err)
	}
	if r, err := Run(t.Context(), Options{Nginx: nginx, Module: earlier, As: as()}); err == nil {
		t.Errorf("nginx %s took a module with the number of %s: %+v", b.Version, before, r)
	} else {
		t.Logf("with the number of %s: %v", before, err)
	}
	was, err := renumber(earlier, renumbered, b.Version)
	if err != nil || was != before {
		t.Fatalf("the number was %s, %v; want %s", was, err, before)
	}
	if _, err := Run(t.Context(), Options{Nginx: nginx, Module: renumbered, As: as()}); err != nil {
		t.Errorf("the module of %s, for nginx %s: %v", before, b.Version, err)
	}
}

// An nginx that has something to say of itself at every start, as one does with
// another module built in that finds a library too old, is judged by the rest.
func TestNginxThatComplainsOfItself(t *testing.T) {
	nginx, module, _ := underTest(t)
	noisy := filepath.Join(readable(t), "nginx")
	script := "#!/bin/sh\n[ \"$1\" = -V ] || echo 'nginx: [alert] a library is too old' >&2\nexec '" + nginx + "' \"$@\"\n"
	if err := os.WriteFile(noisy, []byte(script), 0o755); err != nil { //nolint:gosec // a program, for another user as well
		t.Fatal(err)
	}
	if _, err := Run(t.Context(), Options{Nginx: noisy, Module: module, As: as()}); err != nil {
		t.Error(err)
	}
}

// Somebody else ends the nginx of a trial in the middle of it, or its worker:
// that is no word about the module.
func TestNginxStoppedFromOutside(t *testing.T) {
	nginx, module, _ := underTest(t)
	for _, c := range []struct {
		name   string
		sig    syscall.Signal
		worker bool
	}{{"asked to end", syscall.SIGTERM, false}, {"killed", syscall.SIGKILL, false}, {"its worker killed", syscall.SIGKILL, true}} {
		dir := readable(t)
		if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the nginx of the trial, another user's, leaves its number there
			t.Fatal(err)
		}
		// The shell writes its number itself.  A program it ran for that, a mv,
		// would be a child of it as well, and be taken for the worker below.
		script := "#!/bin/sh\ncase \"$4\" in */nginx.conf) echo $$ > '" + dir + "/pid' ;; esac\nexec '" + nginx + "' \"$@\"\n"
		if err := os.WriteFile(dir+"/nginx", []byte(script), 0o755); err != nil { //nolint:gosec // a program, for another user as well
			t.Fatal(err)
		}
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			for t.Context().Err() == nil {
				time.Sleep(20 * time.Millisecond)
				b, err := os.ReadFile(dir + "/pid")
				if err != nil {
					continue
				}
				who := strings.TrimSpace(string(b))
				if childOf(who) == "" {
					continue
				}
				time.Sleep(200 * time.Millisecond) // it is being asked by now
				if c.worker {
					who = childOf(who) // the one of now: the trial has nginx reload, which gives it another
				}
				if pid, err := strconv.Atoi(who); err == nil {
					_ = syscall.Kill(pid, c.sig)
				}
				return
			}
		}()
		if _, err := Run(t.Context(), Options{Nginx: dir + "/nginx", Module: module, As: as()}); !errors.Is(err, errNotTried) {
			t.Errorf("%s: %v", c.name, err)
		} else {
			t.Logf("%s: %v", c.name, err)
		}
		<-ended
	}
}

// childOf is a process that pid has started, "" when there is none.
func childOf(pid string) string {
	all, _ := filepath.Glob("/proc/[0-9]*/status")
	for _, s := range all {
		if b, err := os.ReadFile(s); err == nil && strings.Contains(string(b), "\nPPid:\t"+pid+"\n") {
			return filepath.Base(filepath.Dir(s))
		}
	}
	return ""
}

// TestTrialOfAFile is for files named by hand: UNMASK_TRIAL_MODULES, a list
// with a colon between two.  Says of each what the trial says.
func TestTrialOfAFile(t *testing.T) {
	nginx, files := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TRIAL_MODULES")
	if nginx == "" || files == "" {
		t.Skip("UNMASK_TEST_NGINX and UNMASK_TRIAL_MODULES are not set")
	}
	for _, f := range filepath.SplitList(files) {
		r, err := Run(context.Background(), Options{Nginx: nginx, Module: f, As: as()})
		t.Logf("%-40s %d checks, %s: %v", filepath.Base(f), r.Checks, r.Took, err)
	}
}
