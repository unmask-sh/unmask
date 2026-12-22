package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// holdHost is a host whose nginx loaded a configuration an hour before the
// render in the directory it returns, and has the module; out puts the
// plugin's fail-safe marker there, written half an hour ago, and heard keeps
// what the daemon heard from nginx's log lines (module id "" = a line without
// one) for the commands to read.
func holdHost(t *testing.T) (s settings.Settings, out func() time.Time, heard func(module string, at time.Time)) {
	t.Helper()
	dir, pkg := t.TempDir(), t.TempDir()
	prev := nginxconf.FailsafePackageDir
	nginxconf.FailsafePackageDir = pkg
	t.Cleanup(func() { nginxconf.FailsafePackageDir = prev })
	if err := os.WriteFile(filepath.Join(dir, nginxconf.SubstantiveRenderMarker), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded := time.Now().Add(-time.Hour)
	fakeProcWorkers(t, loaded.Add(-time.Hour).Unix(), []time.Time{loaded})
	s.Nginx.OutputDir = dir
	out = func() time.Time {
		t.Helper()
		marker := filepath.Join(pkg, nginxconf.FailsafeMarker)
		if err := os.WriteFile(marker, []byte("reason: nginx -t failed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		since := time.Now().Add(-30 * time.Minute)
		if err := os.Chtimes(marker, since, since); err != nil {
			t.Fatal(err)
		}
		return since
	}
	w := renderwatch.New(func() string { return dir })
	heard = func(module string, at time.Time) {
		t.Helper()
		w.SawModule(module, "", at)
		if err := w.Save(); err != nil {
			t.Fatal(err)
		}
	}
	return s, out, heard
}

// Under the fail-safe the configuration on disk is the one without the
// module, and an nginx that was running before has the module loaded still:
// the reload doctor asked for ended the protection it gave.  doctor names
// what nginx's own log lines say about it, asks not to reload where they do
// not say that the module is gone, and the line about a render nginx has not
// loaded stays out of it until then.
func TestDoctorUnderTheFailsafe(t *testing.T) {
	s, out, heard := holdHost(t)
	report := func() (failsafe string, lag []string) {
		t.Helper()
		checkNativeFailsafe(s.Nginx.OutputDir, func(_, m string) { t.Errorf("a warning: %s", m) },
			func(_, m string) { failsafe += m })
		checkNginxReloadLag(s, func(_, m string) { lag = append(lag, m) }, func(_, m string) { lag = append(lag, m) })
		return failsafe, lag
	}
	if failsafe, lag := report(); failsafe != "" || len(lag) != 1 || !strings.Contains(lag[0], "written but NOT live") {
		t.Fatalf("before the fail-safe: %q, %v", failsafe, lag)
	}
	hint := func() string { return applyRenderHint(s, "apply") }
	if got := hint(); got != "re-render and reload nginx to apply: unmask render-nginx && nginx -s reload" {
		t.Errorf("before the fail-safe the hint is %q", got)
	}

	since := out()
	heard("0123456789abcdef", since.Add(-time.Minute))
	held := func(state, want string) {
		t.Helper()
		failsafe, lag := report()
		if !strings.Contains(failsafe, want) || !strings.Contains(failsafe, "nginx -t failed") {
			t.Errorf("%s: doctor does not say %q: %s", state, want, failsafe)
		}
		if strings.Contains(failsafe, "protection is off.") {
			t.Errorf("%s: doctor says that protection is off: %s", state, failsafe)
		}
		if len(lag) != 0 {
			t.Errorf("%s: a reload is asked for: %v", state, lag)
		}
		if got := hint(); strings.Contains(got, "nginx -s reload") || !strings.Contains(got, "do not reload nginx now") {
			t.Errorf("%s: upgrade-review's hint is %q", state, got)
		}
	}
	held("nothing heard since", "protects the sites until its next reload or restart: do neither before the cause is fixed")
	heard("0123456789abcdef", since.Add(5*time.Minute))
	held("nginx goes on naming the module", "DO NOT RELOAD OR RESTART IT before the cause is fixed")

	// Its lines carry no module any more: the module is gone, a reload has
	// nothing to take away, and the render that waits is told again.
	heard("", since.Add(10*time.Minute))
	failsafe, lag := report()
	if !strings.Contains(failsafe, "nginx runs without it") || !strings.Contains(failsafe, "protection is off.") || strings.Contains(failsafe, "DO NOT RELOAD") {
		t.Errorf("nginx without the module: %s", failsafe)
	}
	if len(lag) != 1 || !strings.Contains(lag[0], "written but NOT live") {
		t.Errorf("nginx without the module, behind the render: %v", lag)
	}
	if got := hint(); !strings.Contains(got, "nginx -s reload") {
		t.Errorf("nginx without the module: upgrade-review's hint is %q", got)
	}
}

// The fail-safe deletes the module file, so the running nginx maps it as
// "(deleted)" -- the mark of a file a package has replaced, which is answered
// with a restart.  Not while the marker is there: the restart would end the
// protection that nginx still gives.  A library that was replaced is listed
// all the same.
func TestStaleNginxLibsLeavesTheModuleTheFailsafeTookAway(t *testing.T) {
	_, out, _ := holdHost(t)
	const maps = `7f8538c0e000-7f8538c10000 r--p 00000000 08:02 33692932                   /usr/lib64/libnss_unmask_test.so.2 (deleted)
7f8538c10000-7f8538c18000 r-xp 00002000 08:02 33692933                   /usr/lib64/nginx/modules/ngx_http_unmask_module.so (deleted)
`
	fakeProc(t, "438467", "nginx: master process /usr/sbin/nginx", maps)
	list := func() string {
		t.Helper()
		paths, checked := staleNginxLibs()
		if !checked {
			t.Fatal("the running nginx could not be looked at")
		}
		return strings.Join(paths, " ")
	}
	const lib, module = "/usr/lib64/libnss_unmask_test.so.2", "/usr/lib64/nginx/modules/ngx_http_unmask_module.so"
	if got := list(); got != lib+" "+module && got != module+" "+lib {
		t.Fatalf("no fail-safe: %q, want both", got)
	}
	out()
	if got := list(); got != lib {
		t.Errorf("under the fail-safe: %q, want the library alone", got)
	}
}

// What render-nginx leaves the operator with.  Under the fail-safe that is no
// reload and no restart, whatever else would ask for one: they would load the
// render without the module.
func TestRenderNginxAsksForNoReloadUnderTheFailsafe(t *testing.T) {
	s, out, _ := holdHost(t)
	dir := s.Nginx.OutputDir
	s.Challenge.Default.PowDifficulty = 14
	say := func() string {
		var b bytes.Buffer
		afterRender(&b, s, dir, true, false, 18) // the difficulty drops, too
		return b.String()
	}
	if got := say(); !strings.Contains(got, "To apply:  sudo nginx -s reload") || !strings.Contains(got, "PoW difficulty drops 18 -> 14") {
		t.Fatalf("no fail-safe: %s", got)
	}
	out()
	got := say()
	for _, want := range []string{"NOTE:", "protection is OFF", "do not reload or restart it before the cause is fixed", "unmask doctor", "place-module.sh"} {
		if !strings.Contains(got, want) {
			t.Errorf("under the fail-safe: %q is missing: %s", want, got)
		}
	}
	for _, no := range []string{"To apply", "nginx -s reload", "restart nginx", "Reload now", "Nothing to apply"} {
		if strings.Contains(got, no) {
			t.Errorf("under the fail-safe: it says %q: %s", no, got)
		}
	}
}
