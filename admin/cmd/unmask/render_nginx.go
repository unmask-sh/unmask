// render-nginx: generate the nginx config snippets from config.yml + embedded
// preset.  Native mode: http.inc (http-scope directives + maps),
// server.inc, protect.inc.  Forward-auth mode: forward-auth-lbtrust.conf (the
// LB-trust JA4 gate) and upstream.conf (`upstream unmask_daemon`) -- the latter,
// once hand-written by the postinstall to /etc/unmask, now renders to output_dir
// so it tracks server.bind / port.
// Per-host gating of the admin UI is done at the HTTP layer via
// settings.Nginx.AdminAllowedHosts; nginx unconditionally proxies /unmask/*
// for every Host that includes server.inc.
//
// Usage:
//
//	unmask render-nginx                       # write to config.yml output_dir
//	unmask render-nginx -out-dir DIR          # write to DIR
//	unmask render-nginx -dry-run              # print to stdout only
//
// Apply with a separate `nginx -s reload` (= unmask does not touch nginx itself).
//
// A render into a directory other than the configuration's own (-out-dir
// elsewhere, -dry-run) is a preview: it writes that directory and nothing the
// running nginx reads.  The module's run-time bypass list in particular,
// which sits beside the ban file and is read with no reload, is left as it
// is; the preview's own is written beside its other files.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/browsermajors"
	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/communitybans"
	"github.com/unmask-sh/unmask/admin/internal/initsys"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/relay"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// loadPulled loads what the daemon's pulls left on this host, for a command
// that renders without being the daemon: the crawler ranges, the relay and
// CDN egress lists, the browser baselines.  What was never pulled stays what
// the binary was built with; failed hears of a file that is there and cannot
// be used, and of what the render does instead.
//
// render-nginx and doctor both go through here, because their render has to
// be the daemon's, and each file left out of one of them has been a bug of
// its own.  render-nginx without the ranges wrote a bypass map that sent
// search bots to the challenge; without the CDN list, it put the ranges of a
// load-balancer preset that follows a CDN back to the built-in ones until the
// daemon's next render.  doctor without either said on every run that a
// current configuration was out of date.
func loadPulled(s settings.Settings, failed func(what string, err error, instead string)) {
	loadPulledFrom(s, nginxconf.SyncDefaultDir, browsermajors.DefaultStatePath, failed)
}

func loadPulledFrom(s settings.Settings, dir, majors string, failed func(what string, err error, instead string)) {
	nginxconf.SetOverrideDir(dir)
	// Under the operator's switch, as in the daemon: the country and network
	// rules carry the relay list.
	relay.SetOff(func() bool { return s.IPGeo.RelayListOff })
	if err := relay.LoadDir(dir); err != nil {
		failed("relay list", err, "without it")
	}
	if err := cdn.LoadDir(dir); err != nil {
		failed("CDN list", err, "with the built-in one")
	}
	if err := browsermajors.LoadState(majors); err != nil {
		failed("browser baselines", err, "with the built-in ones")
	}
}

func cmdRenderNginx(args []string) error {
	fs := flag.NewFlagSet("render-nginx", flag.ExitOnError)
	configPath := fs.String("config", "", "path to config.yml")
	outDir := fs.String("out-dir", "", "output dir (= falls back to nginx.output_dir in config.yml when empty); another directory gets a preview, which leaves what the running nginx reads alone")
	dryRun := fs.Bool("dry-run", false, "render to stdout instead of files")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	s, err := loadSettings(*configPath)
	if err != nil {
		return err
	}
	// An exported settings file in place of config.yml: with the key nginx has,
	// until the daemon puts the values back.
	s = keepRenderedKey(s, settings.MaskedSecrets(*configPath))

	loadPulled(s, func(what string, err error, instead string) {
		fmt.Fprintf(os.Stderr, "warning: %s: %v (rendering %s)\n", what, err, instead)
	})

	// Probe nginx so Render's "auto" rate-compose mode resolves the SAME way the
	// daemon does (compose on nginx 1.17.6+, classic below) -- otherwise a
	// standalone render on a modern host would emit classic while serve emits
	// compose.  Skipped (→ classic) when nginx isn't on PATH.  See cmdServe.
	dryOK, ngxVer, ngxDetected := nginxconf.DetectDryRunSupport()
	if ngxDetected {
		nginxconf.SetDryRunSupported(dryOK)
		nginxconf.SetNginxVersion(ngxVer)
	}
	// Warn on stderr (never stdout: -dry-run pipes the config there) when the
	// resolved mode would emit a config nginx can't load -- e.g.
	// rate_compose_mode=always on a confirmed < 1.17.6 nginx renders a
	// limit_req_dry_run that fails `nginx -t`.  serve/doctor warn too; render is
	// the command most likely run before a reload, so it must not stay silent.
	if diag := nginxconf.DiagnoseComposeMode(s, ngxVer, ngxDetected, dryOK); diag.Level != nginxconf.ComposeDiagOK {
		tag := "WARNING"
		if diag.Level == nginxconf.ComposeDiagError {
			tag = "ERROR"
		}
		fmt.Fprintf(os.Stderr, "unmask render-nginx: %s: %s\n", tag, diag.Message)
	}

	// renderedFiles: the files nginxconf.Render writes, relative to outDir.
	// Keep in sync with internal/nginxconf/render.go::Render.
	renderedFiles := []string{
		"http.inc",
		"server.inc",
		"protect.inc",
	}

	if *dryRun {
		// dry-run: write to temp dir, then dump every file to stdout.
		tmpDir, err := os.MkdirTemp("", "unmask-render-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmpDir)
		if err := nginxconf.Render(s, tmpDir, Version); err != nil {
			return err
		}
		for _, name := range renderedFiles {
			body, err := os.ReadFile(filepath.Join(tmpDir, name))
			if err != nil {
				return err
			}
			fmt.Printf("# === %s ===\n%s\n", name, renderedKey.ReplaceAll(body, []byte(`${1}"(left out)";`)))
		}
		fmt.Fprintln(os.Stderr, "unmask render-nginx: unmask_bv_secret is left out above; -out-dir DIR writes the files whole")
		return nil
	}

	dst := *outDir
	if dst == "" {
		dst = nginxconf.LiveOutputDir(s) // Render's own fallback
	}
	// A directory other than the configuration's own: a preview (see the
	// top of this file).
	preview := !nginxconf.IsLiveOutputDir(s, dst)
	// Read the PoW difficulty the running nginx is still enforcing BEFORE the
	// render overwrites it, so the warning below can compare the two.
	prevDiff := renderedPowDifficulty(filepath.Join(dst, "http.inc"))

	changed, err := nginxconf.RenderForChange(s, *outDir, Version, nginxconf.RenderCause{Kind: nginxconf.RenderByCLI})
	if err != nil {
		return err
	}
	for _, name := range renderedFiles {
		fmt.Fprintf(os.Stderr, "rendered: %s\n", filepath.Join(dst, name))
	}
	afterRender(os.Stderr, s, dst, changed, preview, prevDiff)
	return nil
}

// renderedKey is the line with the key that signs the passes.  What -dry-run
// prints is for reading, and for pasting into a question.
var renderedKey = regexp.MustCompile(`(?m)^(\s*unmask_bv_secret\s+).*$`)

// serviceCommand names the command this host has to "start", "stop" or
// "restart" a service, "" where there is none.  A variable for the tests.
var serviceCommand = initsys.Command

// afterRender tells the operator what the render in dst is and what it leaves
// to do.  changed: it wrote something nginx has to load; preview: dst is not
// the configuration's own directory; prevDiff: the PoW difficulty the running
// nginx verifies against (0 when it cannot be told).
func afterRender(w io.Writer, s settings.Settings, dst string, changed, preview bool, prevDiff int) {
	// The plugin's fail-safe marker makes this the degraded render (no
	// module): say so, since the files look complete and nginx loads them.
	src, building := nginxconf.FailsafeBuilding(dst)
	if building {
		fmt.Fprintln(w, "")
		fmt.Fprintf(w, "NOTE: another nginx is being built in %s.  For that build's nginx -t the plugin has\n", src)
		fmt.Fprintln(w, "      its module out of the configuration on disk, and this render leaves it out too.  Do not")
		fmt.Fprintln(w, "      reload nginx now: the one that runs still has the module, and would lose it.  The full")
		fmt.Fprintln(w, "      configuration is rendered again when the build is over.")
	} else if nginxconf.FailsafeActive(dst) {
		fmt.Fprintln(w, "")
		fmt.Fprintf(w, "NOTE: %s/%s is present: the plugin's fail-safe stripped the nginx module, so this\n", dst, nginxconf.FailsafeMarker)
		fmt.Fprintln(w, "      render leaves the module out: an nginx that loads it starts, the admin UI is reachable,")
		fmt.Fprintln(w, "      and protection is OFF.  An nginx that still has the module loaded goes on protecting the")
		fmt.Fprintln(w, "      sites until it reads this: do not reload or restart it before the cause is fixed.")
		fmt.Fprintln(w, "      Run `unmask doctor` for the cause; place-module.sh renders the full configuration once")
		fmt.Fprintln(w, "      nginx -t passes with the module wired again.")
		if nginxconf.FailsafeInert(dst) {
			fmt.Fprintln(w, "      The marker also says nginx does not read http.inc, or refuses it without the module too:")
			fmt.Fprintln(w, "      the files are rendered INERT (nothing in them to act on or to refuse), so the sites start")
			fmt.Fprintln(w, "      as they would without unmask.")
		}
	}
	fmt.Fprintln(w, "")
	if preview {
		// Not "nothing nginx reads was written": what nginx includes is
		// nginx.conf's to say, and this command has not read it.
		fmt.Fprintf(w, "NOTE: preview. %s is not this configuration's output directory (%s).\n", dst, nginxconf.LiveOutputDir(s))
		if live := nginxconf.BypassRuntimePathOf(s); live != "" {
			fmt.Fprintf(w, "      The bypass list nginx's module reads as it runs (%s) was left as it is;\n", live)
			if own := nginxconf.PreviewBypassPath(s, dst); own != "" {
				fmt.Fprintf(w, "      the one this configuration would write is %s.\n", own)
			} else {
				fmt.Fprintf(w, "      this directory is the one that holds it, so the preview wrote no list of its own.\n")
			}
		}
		return
	}
	if nginxconf.FailsafeActive(dst) {
		// Nothing to apply before the build is over, or before the module is
		// back: a reload or a restart would load the render without it.
		// That goes for the two warnings below as well, which end in one.
		return
	}
	// What is left for nginx to do.  A render that changed something nginx
	// has to load waits for a reload.  (The addresses that skip the challenge
	// are no such thing: the module reads them as it runs, and a render that
	// moved only those rewrote http.inc and left nothing to load.)  One that
	// changed nothing of the kind waits for none, unless an earlier render
	// still does -- read the way doctor reads it (the newest worker's start
	// against the last render that changed something to load).  Where that
	// cannot be read (nginx not running, a first render), the reload is
	// named, as it was after every render: a package upgrade runs this
	// command from its postinstall, and one that changed nothing told the
	// operator to reload nginx each time.
	if nothingToApply(changed, s) {
		fmt.Fprintln(w, "Nothing to apply: this render changed nothing nginx has to load, and no earlier render waits for a reload.")
		// Not a render's, and so not in the sentence above: the lists of
		// shared bans the daemon keeps beside the rendered files.  Told and
		// not asked for: they change by the hour, and a reload named here
		// for them would be named after every upgrade.
		if loaded := sharedBansSinceReload(s); !loaded.IsZero() {
			fmt.Fprintf(w, "Shared bans are read at a reload as well: what was fetched since the last one (%s) applies from the next.\n", loaded.Format("2006-01-02 15:04:05"))
		}
	} else {
		fmt.Fprintln(w, "To apply:  sudo nginx -s reload")
	}
	// Lowering the PoW difficulty is the one config change that BREAKS the site
	// until the reload lands, and it does so silently.  The daemon starts
	// serving easier puzzles the moment it restarts, while the native plugin
	// keeps verifying against the value nginx parsed at its last reload: a
	// solve two bits short of the old gate passes only 1 time in 4, so the
	// visitor solves, is refused, and is challenged again -- about four times
	// on average before one happens to clear.  Seen in production 2026-08-04,
	// reported as "the PoW screen loops about five times".
	//
	// Ordering rule: lower the GATE first (this render + a reload), then the
	// daemon.  Raising is the mirror image -- old solves stop clearing the new
	// gate -- but that resolves itself as cookies are re-minted, so only the
	// dangerous direction is called out here.
	if newDiff := s.Challenge.Default.ResolvedPowDifficulty(); prevDiff > 0 && newDiff < prevDiff {
		fmt.Fprintln(w, "")
		fmt.Fprintf(w, "WARNING: PoW difficulty drops %d -> %d bits.  Until nginx reloads it keeps\n", prevDiff, newDiff)
		fmt.Fprintf(w, "         verifying against %d, so roughly %d%% of the solves the daemon is\n",
			prevDiff, 100-100/(1<<uint(prevDiff-newDiff)))
		fmt.Fprintln(w, "         already handing out will be refused and those visitors re-challenged")
		fmt.Fprintln(w, "         in a loop.  Reload now:")
		fmt.Fprintln(w, "             sudo nginx -t && sudo nginx -s reload")
	}
	// Reload is the right advice for a config-only change -- but not while the
	// running nginx still maps libraries a package already replaced, where a
	// reload forks fresh workers from the stale master image and they can
	// segfault.  This hint lands exactly where it is needed: a package upgrade
	// runs render-nginx from its postinstall, so the operator reads this line
	// moments before deciding how to apply.  Silent when nothing is stale or
	// when the running nginx cannot be inspected (see staleNginxLibs).
	if paths, checked := staleNginxLibs(); checked && len(paths) > 0 {
		fmt.Fprintln(w, "")
		fmt.Fprintf(w, "WARNING: the running nginx is executing %d %s the file on\n",
			len(paths), plural(len(paths), "file that no longer matches", "files that no longer match"))
		fmt.Fprintf(w, "         disk (%s).  A reload does NOT re-exec the master, so it\n",
			staleNginxLibsList(paths))
		if cmd := serviceCommand("nginx", "restart"); cmd != "" {
			fmt.Fprintln(w, "         keeps that stale mapping and its workers can segfault.  Restart instead:")
			fmt.Fprintln(w, "             sudo "+cmd)
		} else {
			fmt.Fprintln(w, "         keeps that stale mapping and its workers can segfault.  Restart nginx")
			fmt.Fprintln(w, "         instead, the way it is started on this host.")
		}
	}
}

// sharedBansSinceReload: when nginx last loaded its configuration, if the list
// of shared bans it reads then has changed since; zero when it has not, when
// shared bans are not applied here, and where the reload cannot be told.  The
// daemon fetches the list every hour and rewrites the files outside a render,
// so nothing that watches renders sees them wait.
func sharedBansSinceReload(s settings.Settings) time.Time {
	if !s.CommunityBans.ApplyActive() {
		return time.Time{}
	}
	loaded, ok := nginxLastReload()
	if !ok || !communitybans.MapsChangedAt(communitybans.MapDir(s)).After(loaded.Add(2*time.Second)) {
		return time.Time{}
	}
	return loaded
}

// nothingToApply: the render changed nothing nginx has to load (changed is
// RenderForChange's word), and nginx is known to have loaded what earlier
// renders did.
func nothingToApply(changed bool, s settings.Settings) bool {
	if changed {
		return false
	}
	waiting, known := renderWaitsForReload(s)
	return known && !waiting
}

// renderedPowDifficulty reads the unmask_bv_pow_difficulty directive out of an
// already-rendered http.inc -- i.e. the value the running nginx parsed at its
// last reload.  0 when the file is absent or carries no such line (a fresh
// install, or a render without the plugin directives), so callers treat it as
// "nothing to compare".
func renderedPowDifficulty(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 || f[0] != "unmask_bv_pow_difficulty" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSuffix(f[1], ";"))
		if err != nil {
			return 0
		}
		return n
	}
	return 0
}
