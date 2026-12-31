package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The plugin's fail-safe marker is an error in the doctor (protection is
// off), with the cause place-module wrote; no marker is nothing to say.
func TestDoctorNativeFailsafeIsAnError(t *testing.T) {
	dir := t.TempDir()
	run := func() []string {
		var errs []string
		checkNativeFailsafe(dir, func(_, m string) { t.Errorf("a warning: %s", m) },
			func(_, m string) { errs = append(errs, m) })
		return errs
	}
	if errs := run(); len(errs) != 0 {
		t.Fatalf("no marker: %v", errs)
	}
	if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker), []byte("reason: no bundled module for host nginx 1.99.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	errs := run()
	if len(errs) != 1 || !strings.Contains(errs[0], "no bundled module for host nginx 1.99.0") || !strings.Contains(errs[0], "place-module.sh") {
		t.Errorf("marker: %v", errs)
	}
	// The last step of the fail-safe has two causes, and the marker says which.
	for line, want := range map[string]string{
		"inert: nginx does not read unmask's http directory; server.inc and protect.inc carry no directive": "INERT (nginx does not read unmask's http directory)",
		"inert: nginx refuses unmask's files without the module as well; they hold nothing it could refuse": "INERT (nginx refuses unmask's files without the module as well)",
		"inert: x": "INERT (x)",
		"inert:":   "INERT (nginx does not read unmask's http directory)",
	} {
		if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker), []byte("reason: a test\n"+line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := run(); len(errs) != 1 || !strings.Contains(errs[0], want) {
			t.Errorf("%q: the report does not say %q: %v", line, want, errs)
		}
	}
}

// An nginx on an OpenSSL there is no module for may be one that the module it
// has loaded kills at every HTTPS connection.  Not to restart that one is the
// wrong advice, and nothing else in the report gives it either.
func TestDoctorNativeFailsafeOverNginxsOpenSSL(t *testing.T) {
	s, out, heard := holdHost(t)
	since := out()
	marker := filepath.Join(nginxconf.FailsafePackageDir, nginxconf.FailsafeMarker)
	if err := os.WriteFile(marker, []byte("reason: no module for this nginx's OpenSSL (libcrypto.so.5)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(marker, since, since); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, module string // what nginx's last log line says; "-" is none
		restart      bool
	}{{"nothing heard", "-", true}, {"with the module", "0123456789abcdef", true}, {"without it", "", false}} {
		if c.module != "-" {
			heard(c.module, since.Add(5*time.Minute))
		}
		var errs []string
		checkNativeFailsafe(s.Nginx.OutputDir, func(_, m string) { t.Errorf("%s: a warning: %s", c.name, m) },
			func(_, m string) { errs = append(errs, m) })
		if len(errs) != 1 || !strings.Contains(errs[0], "(libcrypto.so.5)") {
			t.Fatalf("%s: %v", c.name, errs)
		}
		if got := strings.Contains(errs[0], "is what fails them: RESTART NGINX."); got != c.restart {
			t.Errorf("%s: asks for a restart: %v, want %v: %s", c.name, got, c.restart, errs[0])
		}
		if strings.Contains(errs[0], "DO NOT RELOAD OR RESTART IT") {
			t.Errorf("%s: advises against a restart: %s", c.name, errs[0])
		}
	}
}

// What nginx is left with under the fail-safe, by what is on disk: the
// configuration without the module, with the admin UI in it -- or, where the
// render could not run, files the plugin has emptied, which is one more thing
// to put right.
func TestDoctorNativeFailsafeSaysWhatNginxReads(t *testing.T) {
	for _, c := range []struct {
		name, httpInc string
		want, wantNot string
	}{
		{"rendered without the module", "# unmask: NATIVE FAIL-SAFE ACTIVE\nlog_format unmask_minimal '';\n",
			"the admin UI is reachable", "could NOT be rendered"},
		{"emptied, the render failed", "# unmask: emptied by the plugin's fail-safe\n",
			"an nginx that loads them reads nothing of unmask's, the sites serve as they would without it, and the admin UI answers on the daemon's own port only. Run `unmask render-nginx`", "the admin UI is reachable"},
		{"emptied, with no room for the comment", "",
			"reads nothing of unmask's", "the admin UI is reachable"},
	} {
		dir := t.TempDir()
		for name, body := range map[string]string{nginxconf.FailsafeMarker: "reason: x\n", "http.inc": c.httpInc} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		var errs []string
		checkNativeFailsafe(dir, func(_, m string) { t.Errorf("%s: a warning: %s", c.name, m) },
			func(_, m string) { errs = append(errs, m) })
		if len(errs) != 1 || !strings.Contains(errs[0], c.want) || strings.Contains(errs[0], c.wantNot) {
			t.Errorf("%s: %v", c.name, errs)
		}
	}
}

// A marker that is there for a build of nginx is a warning, not an error: the
// nginx that runs has the module, and the one thing to say is not to reload it
// now.  The check for a render nginx has not loaded leaves it at that.
func TestDoctorDuringABuildOfNginx(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, nginxconf.FailsafeMarker)
	if err := os.WriteFile(marker, []byte("reason: an nginx is being built\ninert: x\nbuilding: /opt/nginx/src\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var warns []string
	checkNativeFailsafe(dir, func(_, m string) { warns = append(warns, m) },
		func(_, m string) { t.Errorf("an error during a build: %s", m) })
	if len(warns) != 1 || !strings.Contains(warns[0], "/opt/nginx/src") || !strings.Contains(warns[0], "Do not reload nginx now") ||
		!strings.Contains(warns[0], "protection is on") {
		t.Errorf("during a build: %v", warns)
	}

	// The render for the build's test, newer than what nginx has loaded.
	if err := os.WriteFile(filepath.Join(dir, nginxconf.SubstantiveRenderMarker), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded := time.Now().Add(-time.Hour)
	fakeProcWorkers(t, loaded.Add(-time.Hour).Unix(), []time.Time{loaded})
	s := settings.Settings{}
	s.Nginx.OutputDir = dir
	lag := func() (warns []string) {
		checkNginxReloadLag(s, func(_, _ string) {}, func(_, _ string) {}, func(_, m string) { warns = append(warns, m) })
		return
	}
	if w := lag(); len(w) != 0 {
		t.Errorf("a reload is asked for during a build: %v", w)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if w := lag(); len(w) != 1 {
		t.Errorf("after the build, nginx behind the render: %v", w)
	}
}
