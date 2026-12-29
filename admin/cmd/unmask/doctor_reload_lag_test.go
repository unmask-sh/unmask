package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// fakeProcWorkers: a /proc-shaped tree with a btime and nginx workers whose
// starttime fields place their start at the given moments.
func fakeProcWorkers(t *testing.T, btime int64, workerStarts []time.Time) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "stat"),
		[]byte(fmt.Sprintf("cpu  0 0 0 0\nbtime %d\n", btime)), 0o644); err != nil {
		t.Fatal(err)
	}
	for i, st := range workerStarts {
		dir := filepath.Join(root, fmt.Sprint(1000+i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"),
			[]byte(strings.ReplaceAll("nginx: worker process", " ", "\x00")+"\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
		ticks := (st.Unix() - btime) * 100
		// comm carries a space + parenthesis on purpose: field counting must
		// anchor on the LAST ')' or every later field is off by one.
		stat := fmt.Sprintf("%d (nginx: work) S 1 1 1 0 -1 4194624 100 0 0 0 5 5 0 0 20 0 1 0 %d 1000000 100", 1000+i, ticks)
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
}

// workerTitle gives the fake worker at index i another title; workerParent
// gives it another master (fakeProcWorkers makes them all children of pid 1).
func workerTitle(t *testing.T, i int, title string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(procRoot, fmt.Sprint(1000+i), "cmdline"), []byte(title+"\x00\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func workerParent(t *testing.T, i, ppid int) {
	t.Helper()
	p := filepath.Join(procRoot, fmt.Sprint(1000+i), "stat")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), ") S 1 ", fmt.Sprintf(") S %d ", ppid), 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

const draining = "nginx: worker process is shutting down"

// The field report that motivated this check: http.inc rendered at 12:24:56,
// workers started 11:17:21, and every doctor line was green for the twelve
// minutes the saved settings were not live.
func TestCheckNginxReloadLag(t *testing.T) {
	// The check reads the marker Render writes when a file actually changed --
	// never the .inc mtimes, which a package upgrade refreshes on a config
	// that did not move (that read called all seven fleet nodes stale).
	renderDir := func(mtime time.Time) settings.Settings {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "http.inc"), []byte("# rendered"), 0o644); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, nginxconf.SubstantiveRenderMarker)
		if err := os.WriteFile(p, []byte("2026-08-06T00:00:00Z\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		s := settings.Settings{}
		s.Nginx.OutputDir = dir
		return s
	}
	run := func(s settings.Settings) (ok, warn []string) {
		checkNginxReloadLag(s,
			func(_, m string) { ok = append(ok, m) },
			func(_, m string) { t.Errorf("skipped: %s", m) },
			func(_, m string) { warn = append(warn, m) })
		return
	}

	btime := time.Date(2026, 8, 6, 0, 0, 0, 0, time.Local).Unix()
	loaded := time.Date(2026, 8, 6, 11, 17, 21, 0, time.Local)

	t.Run("rendered after the reload -> WARN", func(t *testing.T) {
		fakeProcWorkers(t, btime, []time.Time{loaded})
		_, warn := run(renderDir(time.Date(2026, 8, 6, 12, 24, 56, 0, time.Local)))
		if len(warn) != 1 {
			t.Fatalf("want 1 warning, got %v", warn)
		}
		if !strings.Contains(warn[0], "NOT live") || !strings.Contains(warn[0], "reload") {
			t.Fatalf("warning must say the render is not live and how to apply it: %s", warn[0])
		}
	})

	t.Run("reloaded after the render -> OK", func(t *testing.T) {
		fakeProcWorkers(t, btime, []time.Time{loaded})
		ok, warn := run(renderDir(loaded.Add(-10 * time.Minute)))
		if len(warn) != 0 || len(ok) != 1 {
			t.Fatalf("want clean OK, got ok=%v warn=%v", ok, warn)
		}
	})

	t.Run("draining old worker beside fresh ones stays OK", func(t *testing.T) {
		// Mid-reload nginx runs old (draining) and new workers side by side;
		// the new ones are what read the current config.
		fakeProcWorkers(t, btime, []time.Time{loaded.Add(-2 * time.Hour), loaded})
		workerTitle(t, 0, draining)
		_, warn := run(renderDir(loaded.Add(-10 * time.Minute)))
		if len(warn) != 0 {
			t.Fatalf("old draining worker must not trigger the warning: %v", warn)
		}
	})

	t.Run("upgrade rewrote the files but changed nothing -> OK", func(t *testing.T) {
		// The regression this check nearly shipped with: an upgrade renders,
		// every .inc gets a fresh mtime, the config is identical.
		fakeProcWorkers(t, btime, []time.Time{loaded})
		s := renderDir(loaded.Add(-10 * time.Minute))
		now := time.Now()
		for _, n := range []string{"http.inc"} {
			p := filepath.Join(s.Nginx.OutputDir, n)
			if err := os.Chtimes(p, now, now); err != nil {
				t.Fatal(err)
			}
		}
		_, warn := run(s)
		if len(warn) != 0 {
			t.Fatalf("re-rendering identical content must not warn: %v", warn)
		}
	})

	t.Run("no inspectable worker -> silent", func(t *testing.T) {
		fakeProcWorkers(t, btime, nil)
		// pid 1 visible, no worker: nginx is not running, which other checks
		// report (with pid 1 hidden too, the check says it cannot tell).
		if err := os.MkdirAll(filepath.Join(procRoot, "1"), 0o755); err != nil {
			t.Fatal(err)
		}
		ok, warn := run(renderDir(time.Now()))
		if len(ok) != 0 || len(warn) != 0 {
			t.Fatalf("nginx not inspectable must stay silent, got ok=%v warn=%v", ok, warn)
		}
	})
}

// Inside the service the unit hides other processes (ProtectProc=invisible):
// no worker and no pid 1 to be seen.  The check says it cannot tell, with
// the render's time, instead of staying silent -- silence read as fresh to
// the assistant.  With pid 1 visible and no worker, nginx is simply not
// running, which checkNginxRuns says.
func TestCheckNginxReloadLagHiddenProc(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, nginxconf.SubstantiveRenderMarker)
	if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := settings.Settings{}
	s.Nginx.OutputDir = dir
	run := func() (said, skipped []string) {
		checkNginxReloadLag(s, func(_, m string) { said = append(said, m) }, func(_, m string) { skipped = append(skipped, m) }, func(_, m string) { said = append(said, m) })
		return
	}
	btime := time.Date(2026, 8, 6, 0, 0, 0, 0, time.Local).Unix()
	fakeProcWorkers(t, btime, nil)
	if said, skipped := run(); len(said) != 0 || len(skipped) != 1 || !strings.Contains(skipped[0], "hides other processes") || !strings.Contains(skipped[0], "unmask doctor") {
		t.Errorf("hidden /proc: want it skipped for that, got %v and skipped %v", said, skipped)
	}
	if err := os.MkdirAll(filepath.Join(procRoot, "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if said, skipped := run(); len(said)+len(skipped) != 0 {
		t.Errorf("pid 1 visible, no worker: want silence, got %v and skipped %v", said, skipped)
	}
}

// Inside the service, with the daemon's access-log record beside the render:
// the check gives the verdict the log supports instead of "cannot tell".
func TestCheckNginxReloadLagFromTheAccessLog(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := settings.Settings{}
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	if err := nginxconf.Render(s, dir, "test"); err != nil {
		t.Fatal(err)
	}
	cur, written := nginxconf.RenderIDOnDisk(dir)
	run := func() (ok, warn []string) {
		checkNginxReloadLag(s, func(_, m string) { ok = append(ok, m) }, func(_, m string) { t.Errorf("skipped: %s", m) }, func(_, m string) { warn = append(warn, m) })
		return
	}
	btime := time.Date(2026, 8, 6, 0, 0, 0, 0, time.Local).Unix()
	fakeProcWorkers(t, btime, nil) // hidden /proc: no worker, no pid 1

	w := renderwatch.New(func() string { return dir })
	// nginx logs a configuration from before render ids, after the write.
	w.Saw("", written.Add(2*time.Minute))
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if ok, warn := run(); len(ok) != 0 || len(warn) != 1 || !strings.Contains(warn[0], "NOT live") || !strings.Contains(warn[0], cur) {
		t.Errorf("stale per the access log: want the older-render warning naming %s, got ok=%v warn=%v", cur, ok, warn)
	}
	// The reload: nginx logs the current id.
	w.Saw(cur, written.Add(3*time.Minute))
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if ok, warn := run(); len(warn) != 0 || len(ok) != 1 || !strings.Contains(ok[0], cur) {
		t.Errorf("fresh per the access log: want OK naming %s, got ok=%v warn=%v", cur, ok, warn)
	}
}

// A configuration that was changed and changed back -- a setting, or the
// render for a build of nginx that came to nothing -- is written after the
// workers started and is what they run on all the same.  Their own log lines
// say so, and the check goes by them.
func TestCheckNginxReloadLagChangedAndBack(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := settings.Settings{}
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	if err := nginxconf.Render(s, dir, "test"); err != nil {
		t.Fatal(err)
	}
	cur, written := nginxconf.RenderIDOnDisk(dir)
	loaded := written.Add(-time.Hour)
	fakeProcWorkers(t, loaded.Add(-time.Hour).Unix(), []time.Time{loaded})
	run := func() (ok, warn []string) {
		checkNginxReloadLag(s, func(_, m string) { ok = append(ok, m) }, func(_, m string) { t.Errorf("skipped: %s", m) }, func(_, m string) { warn = append(warn, m) })
		return
	}
	// No line since the files were written: all there is to go by is when.
	w := renderwatch.New(func() string { return dir })
	w.Saw(cur, written.Add(-time.Minute))
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if ok, warn := run(); len(ok) != 0 || len(warn) != 1 {
		t.Errorf("no line since the write: ok=%v warn=%v", ok, warn)
	}
	w.Saw(cur, written.Add(time.Minute))
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if ok, warn := run(); len(warn) != 0 || len(ok) != 1 || !strings.Contains(ok[0], cur) {
		t.Errorf("nginx logs the render on disk: ok=%v warn=%v", ok, warn)
	}
}

// The container gateway that nginx was started in with the configuration from
// before: its workers are younger than the last render, which reads as loaded,
// and the container says that it is not, and why.
func TestCheckNginxReloadLagInAGatewayThatRefuses(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, nginxconf.SubstantiveRenderMarker)
	if err := os.WriteFile(marker, []byte("2026-12-29T00:00:00Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	fakeProcWorkers(t, now.Add(-time.Hour).Unix(), []time.Time{now.Add(time.Minute)})
	status := filepath.Join(dir, "gateway-nginx.status")
	t.Setenv("UNMASK_GATEWAY_STATUS", status)
	s := settings.Settings{}
	s.Nginx.OutputDir = dir
	for _, c := range []struct {
		status, warn string
	}{
		{"location_source=admin\n", ""},
		{"location_source=admin\nrefused=[emerg] host not found in upstream \"app\" in /etc/unmask/gateway-location.inc:10\n", `it accepted before: [emerg] host not found in upstream "app" in /etc/unmask/gateway-location.inc:10.`},
	} {
		if err := os.WriteFile(status, []byte(c.status), 0o644); err != nil {
			t.Fatal(err)
		}
		var ok, warn []string
		checkNginxReloadLag(s, func(_, m string) { ok = append(ok, m) }, func(_, m string) { t.Errorf("skipped: %s", m) }, func(_, m string) { warn = append(warn, m) })
		if (len(warn) == 1 && c.warn != "" && strings.Contains(warn[0], c.warn)) != (c.warn != "") || len(ok)+len(warn) != 1 {
			t.Errorf("%q: ok=%v warn=%v", c.status, ok, warn)
		}
		if waiting, known := renderWaitsForReload(s); !known || waiting != (c.warn != "") {
			t.Errorf("%q: waiting %v, known %v", c.status, waiting, known)
		}
	}
}

// render-nginx names the reload after a render that changed nothing only
// where one is still waiting, or where it cannot tell: it reads
// checkNginxReloadLag's verdict through renderWaitsForReload.  A package
// upgrade runs that command from its postinstall, and "To apply: sudo nginx
// -s reload" after every one of them told the operator to reload an nginx
// that already ran the configuration on disk.
func TestRenderWaitsForReload(t *testing.T) {
	btime := time.Date(2026, 8, 6, 0, 0, 0, 0, time.Local).Unix()
	loaded := time.Date(2026, 8, 6, 11, 17, 21, 0, time.Local)
	// A render directory whose last change is at marker (none when zero).
	renderDir := func(marker time.Time) settings.Settings {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "http.inc"), []byte("# rendered"), 0o644); err != nil {
			t.Fatal(err)
		}
		if !marker.IsZero() {
			p := filepath.Join(dir, nginxconf.SubstantiveRenderMarker)
			if err := os.WriteFile(p, []byte("2026-08-06T00:00:00Z\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, marker, marker); err != nil {
				t.Fatal(err)
			}
		}
		s := settings.Settings{}
		s.Nginx.OutputDir = dir
		return s
	}
	cases := []struct {
		name    string
		workers []time.Time
		pid1    bool // pid 1 visible: with no worker, nginx is not running
		marker  time.Time
		waiting bool
		known   bool
	}{
		{"nginx reloaded after the last change", []time.Time{loaded}, true, loaded.Add(-10 * time.Minute), false, true},
		{"a change still waits for its reload", []time.Time{loaded}, true, loaded.Add(time.Hour), true, true},
		{"no marker: nothing a render is known to have changed", []time.Time{loaded}, true, time.Time{}, false, false},
		{"nginx is not running", nil, true, loaded.Add(-10 * time.Minute), false, false},
		{"other processes hidden, and no log line to go by", nil, false, loaded.Add(-10 * time.Minute), false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fakeProcWorkers(t, btime, c.workers)
			if c.pid1 {
				if err := os.MkdirAll(filepath.Join(procRoot, "1"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			s := renderDir(c.marker)
			waiting, known := renderWaitsForReload(s)
			if waiting != c.waiting || known != c.known {
				t.Fatalf("renderWaitsForReload = waiting %v, known %v; want waiting %v, known %v",
					waiting, known, c.waiting, c.known)
			}
			// Nothing to apply only for a render that changed nothing, on an
			// nginx known to run what is on disk.
			if got, want := nothingToApply(false, s), c.known && !c.waiting; got != want {
				t.Fatalf("nothingToApply(unchanged) = %v, want %v", got, want)
			}
			if nothingToApply(true, s) {
				t.Fatal("a render that changed a file always has something to apply")
			}
		})
	}
}

// The check takes the start of the newest nginx worker on the host for this
// nginx's last reload, and any nginx counts: one in a container on the same
// host, started after a render, reads as a reload.  render-nginx would then
// say "Nothing to apply" over a render that still waits.  This nginx's own
// log lines carry the id of the configuration it runs, and while they name
// another one than the configuration on disk, the render waits.
func TestRenderWaitsForReloadAgainstNginxOwnLogLines(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := settings.Settings{}
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	if err := nginxconf.Render(s, dir, "test"); err != nil {
		t.Fatal(err)
	}
	cur, written := nginxconf.RenderIDOnDisk(dir)
	if cur == "" {
		t.Fatal("the render carries no id to go by")
	}
	// Some nginx on the host started ten minutes after the render: by the
	// moment alone, a reload.
	started := written.Add(10 * time.Minute)
	fakeProcWorkers(t, written.Add(-time.Hour).Unix(), []time.Time{started})
	if waiting, known := renderWaitsForReload(s); waiting || !known {
		t.Fatalf("no log line to go by: waiting %v, known %v; want the moment's verdict (loaded)", waiting, known)
	}
	if !nothingToApply(false, s) {
		t.Fatal("no log line to go by: the moment's verdict stands, and there is nothing to apply")
	}

	// This nginx still logs the configuration from before, well after the
	// render and after that other nginx started.
	w := renderwatch.New(func() string { return dir })
	w.Saw("0ld1d0ld1d", started.Add(5*time.Minute))
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if waiting, known := renderWaitsForReload(s); !waiting || !known {
		t.Fatalf("its own lines name an older configuration: waiting %v, known %v; want waiting", waiting, known)
	}
	if nothingToApply(false, s) {
		t.Fatal("its own lines name an older configuration: the reload is still to be named")
	}

	// The reload: its lines name the configuration on disk.
	w.Saw(cur, started.Add(6*time.Minute))
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if waiting, known := renderWaitsForReload(s); waiting || !known {
		t.Fatalf("its own lines name the configuration on disk: waiting %v, known %v; want loaded", waiting, known)
	}
	if !nothingToApply(false, s) {
		t.Fatal("its own lines name the configuration on disk: nothing to apply")
	}
}

// workerNSpid gives the fake worker at index i (fakeProcWorkers numbers them
// from pid 1000) a /proc/<pid>/status with this NSpid line: one id for a
// process in the reader's PID namespace, two for one in a container.  An
// empty line writes a status without it, as a kernel before 4.1 does.
func workerNSpid(t *testing.T, i int, nspid string) {
	t.Helper()
	body := "Name:\tnginx\nUmask:\t0022\nState:\tS (sleeping)\n"
	if nspid != "" {
		body += "NSpid:\t" + nspid + "\n"
	}
	body += "Threads:\t1\n"
	if err := os.WriteFile(filepath.Join(procRoot, fmt.Sprint(1000+i), "status"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The host's /proc lists the processes of its containers with its own, and
// the workers of an nginx in one of them are not this nginx.  One started
// after a render read as the reload: doctor called the running configuration
// current, and render-nginx would have said "Nothing to apply", over a
// render that still waited.
func TestNginxLastReloadCountsThisNginxOnly(t *testing.T) {
	btime := time.Date(2026, 8, 6, 0, 0, 0, 0, time.Local).Unix()
	own := time.Date(2026, 8, 6, 11, 17, 21, 0, time.Local)
	other := own.Add(2 * time.Hour)

	t.Run("a worker of the host's own, and a container's started later", func(t *testing.T) {
		fakeProcWorkers(t, btime, []time.Time{own, other})
		workerNSpid(t, 0, "1000")
		workerNSpid(t, 1, "1001\t7")
		if got, ok := nginxLastReload(); !ok || !got.Equal(own) {
			t.Fatalf("nginxLastReload = %v, %v; want the host's own worker (%v)", got, ok, own)
		}
		// The render came between the two: it waits.
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "http.inc"), []byte("# rendered"), 0o644); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, nginxconf.SubstantiveRenderMarker)
		if err := os.WriteFile(marker, []byte("2026-08-06T00:00:00Z\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rendered := own.Add(time.Hour)
		if err := os.Chtimes(marker, rendered, rendered); err != nil {
			t.Fatal(err)
		}
		s := settings.Settings{}
		s.Nginx.OutputDir = dir
		var ok, warn []string
		checkNginxReloadLag(s, func(_, m string) { ok = append(ok, m) }, func(_, m string) { t.Errorf("skipped: %s", m) }, func(tl, _ string) { warn = append(warn, tl) })
		if len(ok) != 0 || len(warn) != 1 || warn[0] != reloadLagStaleTitle {
			t.Fatalf("a render after the host's last reload: want the older-render warning, got ok=%v warn=%v", ok, warn)
		}
		if waiting, known := renderWaitsForReload(s); !waiting || !known {
			t.Fatalf("renderWaitsForReload = waiting %v, known %v; want waiting", waiting, known)
		}
		if nothingToApply(false, s) {
			t.Fatal("the reload is still to be named")
		}
	})
	t.Run("several of the host's own: the ones that take requests", func(t *testing.T) {
		fakeProcWorkers(t, btime, []time.Time{own.Add(-time.Hour), own, other})
		workerTitle(t, 0, draining)
		workerNSpid(t, 0, "1000")
		workerNSpid(t, 1, "1001")
		workerNSpid(t, 2, "1002\t31\t4")
		if got, ok := nginxLastReload(); !ok || !got.Equal(own) {
			t.Fatalf("nginxLastReload = %v, %v; want %v", got, ok, own)
		}
	})
	t.Run("every worker in a namespace below: they are all there is", func(t *testing.T) {
		fakeProcWorkers(t, btime, []time.Time{own, other})
		workerParent(t, 0, 900)
		workerParent(t, 1, 901)
		workerNSpid(t, 0, "1000\t5")
		workerNSpid(t, 1, "1001\t7")
		if got, ok := nginxLastReload(); !ok || !got.Equal(other) {
			t.Fatalf("nginxLastReload = %v, %v; want the newest of them (%v)", got, ok, other)
		}
	})
	t.Run("a process that only names the phrase in its arguments is no worker", func(t *testing.T) {
		// The shell of a monitoring check, and a watch on a ps: both carry
		// "nginx: worker process" in their arguments, and both started after
		// the host's nginx last read its configuration.
		fakeProcWorkers(t, btime, []time.Time{own, other, other.Add(time.Minute)})
		for i, argv := range [][]string{
			1: {"/bin/sh", "-c", "pgrep -f 'nginx: worker process' | wc -l"},
			2: {"watch", "-n1", "ps aux | grep 'nginx: worker process'"},
		} {
			if argv == nil {
				continue
			}
			p := filepath.Join(procRoot, fmt.Sprint(1000+i), "cmdline")
			if err := os.WriteFile(p, []byte(strings.Join(argv, "\x00")+"\x00"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got, ok := nginxLastReload(); !ok || !got.Equal(own) {
			t.Fatalf("nginxLastReload = %v, %v; want the one real worker (%v)", got, ok, own)
		}
	})
	t.Run("a worker that is shutting down is a worker", func(t *testing.T) {
		fakeProcWorkers(t, btime, []time.Time{own})
		workerTitle(t, 0, draining)
		if got, ok := nginxLastReload(); !ok || !got.Equal(own) {
			t.Fatalf("nginxLastReload = %v, %v; want %v", got, ok, own)
		}
	})
	t.Run("a kernel that does not say: every worker counts, as before", func(t *testing.T) {
		fakeProcWorkers(t, btime, []time.Time{own, other})
		workerParent(t, 1, 901)
		workerNSpid(t, 0, "")
		// the second has no status file at all
		if got, ok := nginxLastReload(); !ok || !got.Equal(other) {
			t.Fatalf("nginxLastReload = %v, %v; want the newest of all (%v)", got, ok, other)
		}
	})
}

// A worker that died is started again by the master from the configuration in
// its memory.  Its start came after a render that still waited, and doctor
// called the running configuration current.
func TestAWorkerStartedAgainIsNoReload(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := settings.Settings{}
	s.Nginx.OutputDir, s.Nginx.ConfPath = dir, conf
	if err := nginxconf.Render(s, dir, "test"); err != nil {
		t.Fatal(err)
	}
	_, written := nginxconf.RenderIDOnDisk(dir)
	written = written.Truncate(time.Second)
	before, after := written.Add(-2*time.Hour), written.Add(30*time.Minute)
	btime := before.Add(-time.Hour).Unix()
	verdict := func() (ok, warn int) {
		checkNginxReloadLag(s, func(_, _ string) { ok++ }, func(_, m string) { t.Errorf("skipped: %s", m) }, func(_, _ string) { warn++ })
		return
	}

	fakeProcWorkers(t, btime, []time.Time{before, after, before})
	if ok, warn := verdict(); ok != 0 || warn != 1 {
		t.Errorf("one of three workers started again since the render: %d ok, %d warnings, want the warning", ok, warn)
	}
	if waiting, known := renderWaitsForReload(s); !waiting || !known {
		t.Errorf("renderWaitsForReload = waiting %v, known %v; want waiting", waiting, known)
	}

	// A second nginx on the host, never reloaded, says nothing of this one.
	fakeProcWorkers(t, btime, []time.Time{before, after, after})
	workerParent(t, 0, 900)
	if ok, warn := verdict(); ok != 1 || warn != 0 {
		t.Errorf("another master's old workers beside a reload: %d ok, %d warnings, want ok", ok, warn)
	}

	// The only worker, started again: its start is all /proc has, and the
	// lines nginx logs since tell.
	fakeProcWorkers(t, btime, []time.Time{after})
	if ok, warn := verdict(); ok != 1 || warn != 0 {
		t.Errorf("no line to go by: %d ok, %d warnings, want ok", ok, warn)
	}
	w := renderwatch.New(func() string { return dir })
	for _, c := range []struct {
		at       time.Time
		ok, warn int
	}{
		{after.Add(-10 * time.Minute), 1, 0}, // a worker of before the reload took it
		{after.Add(10 * time.Minute), 0, 1},
	} {
		w.Saw("000000000000", c.at)
		if err := w.Save(); err != nil {
			t.Fatal(err)
		}
		if ok, warn := verdict(); ok != c.ok || warn != c.warn {
			t.Errorf("a request under another configuration %v after the start: %d ok, %d warnings, want %d and %d", c.at.Sub(after), ok, warn, c.ok, c.warn)
		}
	}
}
