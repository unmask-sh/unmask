// unmask: HTTP server + CLI sub-commands.
//
// usage:
//
//	unmask serve          # start the HTTP server (FastAPI-style)
//	unmask migrate        # create the schema / apply pending schema updates
//	unmask config-init    # emit a config.yml with a random secret
//	unmask config-show    # print the settings, passwords and keys masked
//	unmask version
//
// Every sub-command can override the config with -config <path>.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/banfile"
	"github.com/unmask-sh/unmask/admin/internal/browsermajors"
	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/communitybans"
	"github.com/unmask-sh/unmask/admin/internal/crawlerverify"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/handlers"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/live"
	"github.com/unmask-sh/unmask/admin/internal/logsafe"
	"github.com/unmask-sh/unmask/admin/internal/mail"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/outbound"
	"github.com/unmask-sh/unmask/admin/internal/privacypass"
	"github.com/unmask-sh/unmask/admin/internal/reexec"
	"github.com/unmask-sh/unmask/admin/internal/relay"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/rulehits"
	"github.com/unmask-sh/unmask/admin/internal/safe"
	"github.com/unmask-sh/unmask/admin/internal/selabel"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/sockperm"
	"github.com/unmask-sh/unmask/admin/internal/user"
	"github.com/unmask-sh/unmask/admin/internal/webbotauth"
)

// Version is the build version.  A var (not const) so the release build can
// inject it: `go build -ldflags "-X main.Version=$(UNMASK_VERSION)"` (the
// Makefile does this).  A const would silently ignore the -X flag, leaving
// `unmask version` and the startup log stuck at the default forever.
var Version = "0.1.64"

// Commit: the git revision this binary was built from, injected the same way.
// Empty in a plain `go build`.
//
// It exists because a version string stops being an answer the moment builds
// circulate that are not releases: a pre-release on the testing channel, or a
// binary handed to a node directly.  "0.1.22" identifies five different builds
// during one afternoon of iterating on a fix with whoever reported it, and the
// operator asking a machine what it is running has no way to tell them apart.
var Commit = ""

func main() {
	searchSbinForNginx()

	// Resolve the init-system-specific restart command once, so every UI string
	// that tells the operator to restart unmask shows the command that actually
	// works on this host -- and none where there is no service manager to name,
	// rather than a guess.  Cheap (a couple of stats); done for all subcommands
	// so CLI help paths stay consistent too.
	i18n.RestartCmd = serviceCommand("unmask", "restart")

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	// Become the daemon's user before doing any work (see privdrop.go): every
	// documented management command runs under sudo and writes into the
	// daemon's directories, and files it leaves behind as root are files the
	// daemon cannot use.  A failure here is fatal on purpose -- continuing
	// with root privileges is the outcome this prevents.
	if err := applyPrivDrop(cmd, cmd != "serve"); err != nil {
		fmt.Fprintln(os.Stderr, "unmask:", err)
		fmt.Fprintf(os.Stderr, "  (set %s=1 to run as root anyway -- files it creates will need chowning to the daemon user)\n", noPrivDropEnv)
		os.Exit(1)
	}
	// serve -supervise: this process only keeps the daemon running (see
	// supervise.go); the daemon is its child, started with the other flags.
	if cmd == "serve" {
		if rest, ok := stripSupervise(args); ok {
			os.Exit(superviseServe(rest))
		}
	}

	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "migrate":
		err = cmdMigrate(args)
	case "config-init":
		err = cmdConfigInit(args)
	case "config-show":
		err = cmdConfigShow(args)
	case "update-crawler-list":
		err = cmdUpdateCrawlerList(args)
	case "review-crawler-list":
		err = cmdReviewCrawlerList(args)
	case "update-iprange":
		err = cmdUpdateIPRange(args)
	case "sign-feed":
		err = cmdSignFeed(args)
	case "render-nginx":
		err = cmdRenderNginx(args)
	case "events":
		err = cmdEvents(args)
	case "analyze":
		err = cmdAnalyze(args)
	case "stats":
		err = cmdStats(args)
	case "db-analyze":
		err = cmdDBAnalyze(args)
	case "db-vacuum":
		err = cmdDBVacuum(args)
	case "db-prune":
		err = cmdDBPrune(args)
	case "backup":
		err = cmdBackup(args)
	case "user":
		err = cmdUser(args)
	case "doctor":
		err = cmdDoctor(args)
	case "upgrade-review":
		err = cmdUpgradeReview(args)
	case "install-ipgeo":
		err = cmdInstallIPGeo(args)
	case "try-module":
		err = cmdTryModule(args)
	case "mcp":
		err = cmdMCP(args)
	case "version", "-v", "--version":
		if Commit != "" {
			fmt.Println("unmask", Version, "("+Commit+")")
		} else {
			fmt.Println("unmask", Version)
		}
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown sub-command: %s\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		if usage := usageError(""); errors.As(err, &usage) {
			fmt.Fprintf(os.Stderr, "unmask %s: %v\n", cmd, err)
			os.Exit(2)
		}
		if db.IsMissingTable(err) {
			err = fmt.Errorf("%w (the database lacks a table of this version: run `unmask migrate`, or start the daemon, which does the same)", err)
		}
		log.Fatalf("%s: %v", cmd, err)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `unmask — JA4 bot challenge admin server

usage:
  unmask serve [-config PATH] [-supervise]
  unmask migrate [-config PATH] [-status] [-notice] [-startup] [-by NAME] [-skip-space-check]
  unmask config-init [-out PATH]
  unmask config-show [-config PATH] [KEY ...]
  unmask update-crawler-list [-out PATH]
  unmask review-crawler-list [-url URL]
  unmask update-iprange [-out DIR] [-url URL | -file PATH]
  unmask sign-feed [-keygen] [-verify] -key SEED FILE
  unmask render-nginx [-config PATH] [-out-dir DIR] [-dry-run]
  unmask events [-config PATH] [-site SITE] [-phase PHASE] [-host HOST[,HOST]] [-since ID] [-poll-ms 1000]
  unmask analyze [-config PATH] [-days 30] [-threshold 100] [-limit 20] [-site SITE]
  unmask stats [-config PATH] [-kind traffic|phase|script|verdict|ip|ua|ja4|all] [-since 24h] [-site SITE] [-limit 20] [-tsv]
  unmask db-analyze [-config PATH] [-timeout 10m]
  unmask db-vacuum [-config PATH] [-plan] [-force] [-skip-space-check]
  unmask db-prune [-config PATH] [-retention-days N] [-mode delete|rebuild] [-vacuum] [-analyze] [-force]
  unmask backup [-config PATH] [-out DIR]
  unmask user list [-config PATH]
  unmask user create <username> [-role superadmin|admin|viewer] [-password PASS]
  unmask user reset-password <username> [-password PASS]
  unmask user set-role <username> <role>
  unmask user delete <username>
  unmask doctor [-config PATH]
  unmask upgrade-review [-config PATH] [--apply] [--policy review|apply]
  unmask install-ipgeo [-config PATH] [-path PATH] [-kind country|asn|all] [-quiet]
  unmask try-module -module FILE [-out FILE | -placed FILE] [-nginx PATH] [-note FILE [-once]]
  unmask mcp [-config PATH]
  unmask version

note: the hub-server commands (= /api/feed/* on unmask.sh) moved to a
separate binary "unmask-hub" so operator-side installs no longer carry
the hub code.

env:
  UNMASK_CONFIG   default config path (overridden by -config)
`)
}

// loadSettings is readSettings for a sub-command: the one masked secret most
// of them need, the database's password, is said before the database refuses
// them.  The daemon says all of them itself (fillMaskedConfig).
func loadSettings(configPath string) (settings.Settings, error) {
	s, err := readSettings(configPath)
	for _, m := range s.MaskedLeft() {
		if m.Key == "db.mariadb.password" && m.Used {
			log.Printf("unmask: config %s has ***REDACTED*** in place of %s, and this host does not have the value: enter it there", settings.ResolvePath(configPath), m.Path)
		}
	}
	return s, err
}

func readSettings(configPath string) (settings.Settings, error) {
	s, err := settings.Load(configPath)
	if err != nil {
		return s, err
	}
	// The process-wide knobs the settings carry: where the daemon's own
	// connections may go (internal/outbound), for every sub-command that
	// opens one.  The settings save re-applies it (handlers).
	outbound.SetPolicy(outboundPolicy(s))
	return s, nil
}

// outboundPolicy is the outbound policy the settings ask for.
func outboundPolicy(s settings.Settings) outbound.Policy {
	return outbound.Policy{DenyPrivate: s.Outbound.DenyPrivate, AllowLoopback: s.Outbound.AllowLoopback}
}

// resolveHostID decides the name that uniquely identifies this host.
// Priority:
//  1. server.host_id in config.yml (explicit when hostnames collide on a shared DB)
//  2. os.Hostname() (usually sufficient; multi-host setups split automatically as long as the machine name differs)
//  3. "default" (last resort if both above are empty or hostname retrieval failed)
//
// Hostnames longer than 64 chars are truncated to fit the schema constraint (VARCHAR(64)).
// Control characters and whitespace cause migration / index issues, so apply a simple sanitize.
func resolveHostID(configured string) string {
	pick := strings.TrimSpace(configured)
	if pick == "" {
		if h, err := os.Hostname(); err == nil {
			pick = strings.TrimSpace(h)
		}
	}
	if pick == "" {
		pick = "default"
	}
	pick = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, pick)
	if len(pick) > 64 {
		pick = pick[:64]
	}
	return pick
}

// ----------------------------------------------------------------
// serve
// ----------------------------------------------------------------

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	configPath := fs.String("config", "", "path to config.yml")
	if err := parseFlags(fs, args); err != nil {
		// Said, and no reason to stay down: a unit with a stray word in it has
		// started the daemon until now.
		log.Printf("serve: %v (ignored, with any flag after it)", err)
	}
	// A hangup from here on is kept for the loop below (notifyHangup).
	hupCh := notifyHangup()
	defer signal.Stop(hupCh)

	// The file as it is just before it is read: what the config watch
	// (handlers/config_watch.go) compares later looks with.  Taken first, so
	// a write that lands during the load is seen as a change, not missed.
	configSig := settings.FileSignature(settings.ResolvePath(*configPath))
	s, err := readSettings(*configPath)
	if err != nil {
		// No log receiver will come up.  The log socket systemd kept over
		// the restart must not stay in its store (nginxlog/handover.go): it
		// would be handed to every retry, and nginx would log into it
		// unread for as long as they fail.
		nginxlog.Release()
		return err
	}
	// One serve per database and log socket, decided before any socket is
	// touched (serve_lock.go).
	releaseLock, err := lockServe(s)
	if err != nil {
		return err
	}
	defer releaseLock()
	// An exported settings file put in place while unmask was stopped, its
	// secrets masked: the file gets them, and is then as this start read it.
	if p := settings.ResolvePath(*configPath); settings.MaskedSecrets(p) != nil {
		s = fillMaskedConfig(p, s)
		configSig = settings.FileSignature(p)
	}
	// And this host's own copy of them, for the next such file.
	keep := keepSecrets(settings.ResolvePath(*configPath))
	if keep != nil {
		keep(s)
	}
	// Point the setup-token file at the resolved config's directory, so a
	// relocated install or a second instance reads its OWN .setup-token rather
	// than the hard-coded /etc/unmask one.  Package installs (config in
	// /etc/unmask) are unaffected.
	if resolved := settings.ResolvePath(*configPath); resolved != "" {
		handlers.SetSetupTokenDir(filepath.Dir(resolved))
	}

	// Startup self-check: a rendered http.inc whose bv_secret no longer matches
	// the running config means the operator re-keyed or re-rendered but skipped
	// the nginx RESTART the native module needs — every _bv the daemon issues is
	// then rejected and visitors loop on the challenge.  This went unnoticed for
	// hours on a production install once, so surface it loudly at startup; a
	// deploy that forgot the restart is then obvious in the journal.  No-op
	// with no rendered http.inc (a fresh install).
	if nginxconf.BVSecretDesynced(s.Nginx.OutputDir, s.Secret.BVSecret) {
		log.Printf("unmask: WARNING: bv_secret desync — rendered http.inc differs from the running config; the native plugin rejects every _bv and loops visitors on the challenge. Run `unmask render-nginx` and RESTART nginx (a reload won't reload the module).")
	}

	// Probe the host nginx once so Render picks the rate composition flow: nginx
	// >= 1.17.6 → compose (limit_req in dry-run, and the module acts on what it
	// counted), older → classic (limit_req rejects by itself: limit_req_dry_run /
	// the limit_req_status field would fail there).
	// Cached process-wide; Render never execs nginx itself (it runs on the
	// settings-save path).  nginx.rate_compose_mode overrides; "auto" (default)
	// uses this probe, resolving to classic when nginx isn't detectable (safe
	// everywhere).  DiagnoseComposeMode classifies the result for the operator.
	dryOK, ngxVer, ngxDetected := nginxconf.DetectDryRunSupport()
	if ngxDetected {
		nginxconf.SetDryRunSupported(dryOK)
		// ...and which test @unmask_daemon_down can make (DaemonDownTest).
		nginxconf.SetNginxVersion(ngxVer)
	}
	if diag := nginxconf.DiagnoseComposeMode(s, ngxVer, ngxDetected, dryOK); diag.Level != nginxconf.ComposeDiagOK {
		// Tag by severity: an Error-level diagnosis (config that cannot enforce /
		// reload) must be greppable as ERROR, not blend in as one more warning.
		tag := "WARNING"
		if diag.Level == nginxconf.ComposeDiagError {
			tag = "ERROR"
		}
		log.Printf("unmask: %s: %s", tag, diag.Message)
	}

	// Logging follows 12-factor: every log line goes to stderr and the init
	// system (= systemd journald / OpenRC syslog / docker container runtime)
	// handles routing + retention.  No app-side file rotation; see
	// https://12factor.net/logs.
	// Serve still starts even when DB connection fails, for one of two
	// reasons that are told apart below.  An install nobody has set up yet
	// (an incomplete db: section in config.yml, the wizard not finished):
	// the setup wizard at /admin/setup/ accepts driver / connection info, and
	// the setup gate redirects every other admin URL to it.  Or an install
	// that IS set up and whose database is away -- a host that boots unmask
	// before MariaDB: the challenge pages are served meanwhile, the admin
	// routes say 503, and the daemon retries until it can start over with
	// the database (db_wait.go).
	// A large write-ahead log left behind (a stop that was killed mid
	// checkpoint) is replayed on open, which takes minutes for every few GB
	// -- say so before the silence, so the operator waiting on healthz
	// knows what it is.
	if s.DB.Driver == "" || s.DB.Driver == string(db.DriverSQLite) {
		if st, err := os.Stat(s.DB.SQLitePath + "-wal"); err == nil && st.Size() >= db.WALLargeBytes {
			log.Printf("db: the write-ahead log %s-wal is %s; SQLite replays it on open, which takes minutes for every few GB (nginx serves fail-open meanwhile)", s.DB.SQLitePath, humanBytesCLI(st.Size()))
		}
	}
	var conn *db.DB
	// dbWaiting: the database of a set-up install could not be opened; the
	// wait for it starts with the other workers, below.
	dbWaiting := false
	// What this start applied to the schema, for the audit log's entry.
	var applied []db.AppliedMigration
	// migrateAgain: the start's migrations met another process's lock on the
	// database and are applied while the daemon runs, once it is free.
	var migrateAgain func() error
	if c, err := db.Open(s.DB); err != nil {
		if handlers.SetupCompleted(settings.ResolvePath(*configPath), s.DB) {
			dbWaiting = true
			log.Printf("db: open failed: %v -- this install is set up, so the daemon serves the challenge pages without the database and retries it until it answers; statistics, bans and the admin UI wait for it (GET %s/readyz says 503 meanwhile)", err, strings.TrimRight(s.Server.BasePath, "/"))
		} else {
			log.Printf("db: open failed (redirecting to setup wizard): %v", err)
		}
	} else {
		conn = c
		defer conn.Close()
		// Run idempotent migrations at startup.  Even when a binary upgrade
		// requires a new column (old schema + new binary), event insert won't
		// break.  Serve continues on failure: the challenge and the bans do
		// without the new columns, while a page or a sign-in that reads one
		// fails.  No page can say so -- the failure is in this log and in
		// `unmask doctor` -- so a failure that ends by itself, another process
		// holding the database, is made good by the daemon (migrateAgain).
		//
		// All but the long ones: the daemon does not listen until this
		// returns, so an index build over a large events table is left for
		// the operator (db.MigrateOptions.Defer) and announced -- here, by
		// doctor, and at the top of every admin page.
		migrate := func() error {
			res, err := db.MigrateWith(conn, db.MigrateOptions{
				Defer: true, DeferOver: s.DB.SchemaUpdateDeferOver(), Logf: log.Printf,
			})
			if n := len(res.Deferred); n > 0 {
				log.Printf("db: %d schema update(s) wait for the operator; the daemon runs without them.  Apply from the admin UI (the notice at the top of every page) or with `unmask migrate`", n)
			}
			applied = append(applied, res.Applied...)
			return err
		}
		if err := migrate(); db.IsTransientWriteErr(err) {
			migrateAgain = migrate
			log.Printf("db: migrate failed at startup: another process holds the database.  Continuing with the old schema; the daemon applies the rest as soon as the database is free: %v", err)
		} else if err != nil {
			log.Printf("db: migrate failed at startup (continuing with old schema; recommend running `unmask migrate` manually): %v", err)
		}
	}

	// The initial admin user is now created via the **install wizard**
	// (/admin/setup/) — a unified design for "right after rpm/deb/apk
	// install / docker startup / manual install": user opens the admin UI in
	// a browser and the wizard appears (same flow as cacti / zabbix /
	// nextcloud).  Random password output to the log has been removed.
	//
	// CLI-oriented users can still bypass the wizard with
	// `unmask user create <name> -role superadmin -password <pw>`.
	var userRepo *user.Repository
	// noticeStore: the admin's notification list (the bell), the notifier's
	// third channel.
	var noticeStore *notice.Store
	if conn != nil {
		userRepo = user.New(conn)
		// The audit log's own entries: an install, an update since the last
		// start, the schema updates this start applied.  Written with the last
		// of those when they are still to come: the same lock would only have
		// each of these writes wait and fail, ahead of the listener.
		if migrateAgain == nil {
			userRepo.RecordStart(context.Background(), Version, Commit, applied)
		}
		// What the last stop carried over from a hold (package spill): kept
		// again, and written now unless the lock is still someone's -- in
		// the background, so a locked database does not hold up the start.
		if n, err := userRepo.RestoreSpilled(dataDirForOwner); err != nil {
			log.Printf("audit: %v", err)
		} else if n > 0 {
			log.Printf("audit: took back %d row(s) and sign-in time(s) the last stop kept through a hold", n)
			go func(r *user.Repository) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				r.FlushHeld(ctx)
			}(userRepo)
		}
		noticeStore = notice.New(conn)
	}

	// setupComplete reports whether the install wizard has been finished — i.e.
	// an admin user exists.  First contact with the hub (community-bans register
	// / pull) and the managed-mmdb auto-fetch wait for it (workers.GoAfterSetup)
	// so a fresh box does NOT phone home before the operator has opened the
	// wizard and consented: the README frames Community Bans as opt-in, and an
	// air-gapped box would otherwise log alarming register / fetch failures
	// before setup even starts.  The crawler ranges and the browser versions
	// wait as well, but not for good (hubWait).  Read here for the start; the
	// wizard's last step
	// opens the gate in the running daemon (handlers/setup_gate.go).
	setupComplete := false
	// setupDue: the wizard is where the admin pages lead (SetupNeeded), so
	// there has to be a token to enter it with.  A database that did not say
	// how many accounts it has leaves both open.
	setupDue := conn == nil && !dbWaiting
	if userRepo != nil {
		if n, err := userRepo.Count(context.Background()); err == nil && n > 0 {
			setupComplete = true
			// A setup token beside an install with an admin is stale (a
			// postinstall minted it on an upgrade).  Gone now, not at the
			// first admin request: a later start that finds the database
			// away reads the token's absence as "set up" (db_wait.go).
			handlers.ClearStaleSetupToken()
		} else if err == nil {
			setupDue = true
		}
	}
	if setupDue {
		if minted, err := handlers.EnsureSetupToken(); err != nil {
			log.Printf("setup: no admin account yet, and no setup token could be written: %v -- the setup wizard asks for one", err)
		} else if minted {
			log.Printf("setup: no admin account yet, and no setup token: wrote one to %s.  The setup wizard asks for it (cat the file as root, in the container with `docker exec`)", handlers.SetupTokenPath)
		}
	}

	// The background loops, under one context the shutdown ends and one
	// group it waits for (serve_workers.go): each stops between its steps,
	// and the handles they use are closed after them, not under them.
	workers := newWorkerGroup(context.Background())

	gip := ipgeo.Open(s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath)
	defer gip.Close()
	if s.IPGeo.MMDBPath != "" {
		if gip.Loaded() {
			log.Printf("ipgeo: loaded %s", s.IPGeo.MMDBPath)
		} else {
			log.Printf("ipgeo: failed to load %s (country chart will not render)", s.IPGeo.MMDBPath)
		}
	}
	if s.IPGeo.MMDBASNPath != "" {
		if gip.ASNLoaded() {
			log.Printf("ipgeo-asn: loaded %s", s.IPGeo.MMDBASNPath)
		} else {
			log.Printf("ipgeo-asn: failed to load %s (popover will not show ASN)", s.IPGeo.MMDBASNPath)
		}
	}
	// Tail of nginx-only access_log + 1-minute flush goroutine + ban manager
	// only start when the DB is connected.  Nothing is hot-spawned onto a
	// database that turns up later: the setup wizard's switch of database and
	// the wait for one that was away (db_wait.go) both end in a re-exec of
	// the daemon, which starts them all.
	// The group nginx's workers run in, as nginx.conf says it: what the
	// daemon's sockets are shared with (sockperm), ahead of the list of the
	// usual groups.  Asked each time a socket is bound, of the file the
	// nginx on this host reads -- a distribution's, or the one under the
	// prefix of an nginx built from source.
	sockperm.WorkerGroup = func() string { return banfile.WorkerGroup(s.Nginx.ConfPath) }

	// The CDN egress list (cdn package): the copy the sync keeps, over the
	// list built into the binary.  The ban manager's first ban file and the
	// CloudFront preset's ranges read it.
	if err := cdn.LoadDir(nginxconf.SyncDefaultDir); err != nil {
		log.Printf("cdn list: %v", err)
	}

	var nlog *nginxlog.Reader
	var banMgr *ban.Manager
	if conn == nil {
		// No log receiver without a database: a log socket systemd kept
		// over the restart would be one nginx logs into unread.
		nginxlog.Release()
	}
	if conn != nil {
		// Enabled=false skips socket bind / recv loop (zero overhead).  The
		// flush loop still runs so buckets can be increased from inside via Bump.
		nlogSock := s.NginxLog.SocketPath
		if !s.NginxLog.Enabled {
			nlogSock = ""
		}
		nlog = nginxlog.StartWith(nlogSock, conn, sockperm.Spec{Mode: s.NginxLog.SocketMode, Group: s.NginxLog.SocketGroup})
		defer nlog.Close()
		// What tells the people an AI service sent apart, for the "read by AI"
		// page: a digest under this install's own secret.
		nlog.SetVisitorKey(s.Secret.BVSecret)
		banMgr = startBans(conn, s)
		defer banMgr.Close()
		// The bans (and lifts) the last stop carried over from a hold: in the
		// ban file at once, in the table once writes are free.
		if n, err := banMgr.RestoreSpilled(dataDirForOwner); err != nil {
			log.Printf("ban: %v", err)
		} else if n > 0 {
			log.Printf("ban: took back %d ban(s) and lift(s) the last stop kept through a hold", n)
		}
		// Native-mode honeypot ban: SetHoneypotCallback is registered AFTER the
		// Handler is built (see below, in the `if banMgr != nil` block), because
		// it resolves the trap's per-preset action via h.SnapshotSettings (live
		// settings) and h does not exist yet here.
		// Never honeypot-ban a rescued search/AI crawler (a search crawler must
		// never be blocked).
		nlog.SetSearchBotCheck(classify.IsSearchAI)
		// crawler funnel: classify each access-log UA into AI/crawler buckets.
		nlog.SetCrawlerClassifier(classify.LookupTag)
		// crawler drill-down: resolve the individual crawler within its category
		// (Googlebot, Bingbot, ...), folded into unmask_crawler_detail_hourly.
		nlog.SetCrawlerNamer(classify.LookupCrawlerIn)
		// per-site crawler rows: whether the request's address is inside the
		// ranges that crawler's vendor publishes -- the vendor's ranges as
		// loaded, whichever presets the operator enabled, since it is the
		// request that is being described.  Counted as verified.
		nlog.SetCrawlerRangeCheck(func(name, ip string) bool {
			_, inRange := nginxconf.CrawlerVendorRange(name, ip)
			return inRange
		})
		// country breakdown for the 30-day chart: per-packet IP -> country
		// lookup, folded into unmask_traffic_country_hourly on the hour flush.
		nlog.SetIPGeo(gip)
	}

	// Resolved early: the notifier / mailer configs expand __hostname__ with it.
	hostID := resolveHostID(s.Server.HostID)

	// External webhook notifications (optional).  Safe no-op even when URL is empty.
	notifierInst := notifier.New(handlers.NotifierConfigFrom(s.Notifications, hostID))
	// SMTP mailer (optional).  Empty Host -> no-op.  Used by alert mail / password reset.
	mailerInst := mail.New(handlers.MailConfigFrom(s.SMTP, hostID))
	// Wire mail notifications into the notifier.  The recipient resolver
	// (alertRecipients) asks UserRepo.AlertRecipients; a failure, or a
	// daemon without its database, is an empty list and no mail.
	// Each recipient gets the over-block alert in the language it last saw
	// the admin in.
	notifierInst.WithMail(mailerInst, alertRecipients(userRepo), func(email string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return userRepo.UILangByEmail(ctx, email)
	})
	if noticeStore != nil {
		notifierInst.WithInbox(noticeStore)
	}
	if banMgr != nil {
		banMgr.OnCreated = notifierInst.BanCreated
	}
	// A loop's recovered panic (safe.Guard: the events flusher, the ban
	// loop, the access-log flush) is a row in the admin's list, and a loop
	// stuck on one is critical on the webhook and in the mail.
	safe.SetOnPanic(func(name string, consecutive int, value any) {
		notifierInst.LoopPanic(name, consecutive, fmt.Sprint(value))
	})

	log.Printf("host id: %s (recorded in the events.host column)", hostID)
	if note := s.Secret.SigHashNote(); note != "" {
		log.Printf("unmask: %s", note)
	}

	// The wait for the database of a set-up install that this start could
	// not open (db_wait.go): retried until it answers, then the daemon
	// starts over in place.  The shutdown ends it like any other worker.
	if dbWaiting {
		wait := dbWait{
			open: func(ctx context.Context) error { return probeDB(ctx, s.DB) },
			restart: func() error {
				log.Printf("db: re-exec %s", reexec.Executable())
				return reexec.Self()
			},
			sleep: sleepCtx,
			now:   time.Now,
			logf:  log.Printf,
		}
		workers.Go("db-wait", wait.run)
	}

	// Raw events are written via the batch flusher (N rows per single tx).
	// Started once at startup; settings save hot-reloads it; shutdown drains it.
	// The event log keeps no query of the admin UI's own pages (a
	// password-reset link's token is one): tell it where the admin UI is.
	events.SetOwnAdminPath(strings.TrimRight(s.Server.BasePath, "/") + "/admin")
	if conn != nil {
		// A stop that cannot write the last events carries them to the data
		// directory; the flusher takes them back as it starts.
		events.SetSpillDir(dataDirForOwner)
		events.StartFlusher(conn, s.EventsBatchSize, s.EventsBatchIntervalMs)
	}

	// classify init: apply the crawlers and groups set to "none" / "black"
	// once at startup so the first request already sees the saved settings.
	classify.SetUpstreamUnrescued(nginxconf.UpstreamUnrescued(s.Nginx))

	// host inventory: apply the persisted disabled-host list so retired /
	// mis-configured instances are excluded from aggregation from the start.
	events.SetDisabledHosts(s.Hosts.Disabled)

	// The dashboard's "right now" strip: a ring of the last five minutes, fed
	// by the access-log reader below and by every event as it is written.
	liveCounter := live.New()
	// The custom rules' hit counts (handlers/rulehits), fed by the
	// access-log reader's cr= field.
	ruleHits := rulehits.New()
	events.OnInsert = func(e *events.Event) {
		cc := ""
		if gip != nil && gip.Loaded() && len(e.IPPacked) > 0 {
			cc = gip.LookupBytes(e.IPPacked)
		}
		liveCounter.ObserveEvent(time.Now(), e.Phase, cc, e.Payload)
	}
	h := &handlers.Handler{
		DB:            conn,
		DBWaiting:     dbWaiting,
		ConfigPath:    settings.ResolvePath(*configPath),
		Version:       Version,
		HostID:        hostID,
		IPGeo:         gip,
		CrawlerVerify: crawlerverify.New(nil), // net.DefaultResolver; gated by cfg.Nginx.CrawlerVerify.Enabled
		NginxLog:      nlog,
		Live:          liveCounter,
		RuleHits:      ruleHits,
		CloudHerds:    loadCloudHerds(),
		BanMgr:        banMgr,
		UserRepo:      userRepo,
		Notifier:      notifierInst,
		Notices:       noticeStore,
		Mailer:        mailerInst,
		KeepSecrets:   keep,
	}
	// Publish the initial settings snapshot.  settingsPtr is unexported, so the
	// daemon seeds it through the exported setter rather than a struct literal.
	h.SetSettings(s)
	h.SetConfigSignature(configSig)
	if setupComplete {
		h.MarkSetupComplete()
	}

	// The relay egress list (relay package): the copy the IP-range sync keeps,
	// and the operator's switch, read live so a settings save takes effect at
	// once.  Loaded before anything renders, so nginx gets it as the lookups do.
	relay.SetOff(h.RelayListOff)
	if err := relay.LoadDir(nginxconf.SyncDefaultDir); err != nil {
		log.Printf("relay list: %v", err)
	}
	// The AI providers' prices and default efforts (aicatalog package): the
	// copy the sync keeps, over the catalog built into the binary.
	if err := aicatalog.LoadDir(nginxconf.SyncDefaultDir); err != nil {
		log.Printf("ai catalog: %v", err)
	}
	// The crawler ranges the IP-range sync pulled and the browser baselines
	// the browser-majors sync keeps: their loops load them when they start
	// (below), after the render at start, which needs them first.  Loaded
	// here as `unmask render-nginx` loads them, or that render would write
	// the built-in snapshot over what the last pulls brought.
	nginxconf.SetOverrideDir(nginxconf.SyncDefaultDir)
	// The admin says when a render could not write the bypass list nginx's
	// module reads as it runs (handlers/bypass_write_notice.go): the renders
	// of this process keep how that write went, from the first one on.
	nginxconf.KeepBypassWriteOutcome()
	if err := browsermajors.LoadState(""); err != nil {
		log.Printf("browsermajors: state load: %v", err)
	}

	// renderOutDir: where nginx's configuration is rendered (Render's own
	// default when the setting is empty).
	renderOutDir := func() string {
		if d := strings.TrimSpace(h.SnapshotSettings().Nginx.OutputDir); d != "" {
			return d
		}
		return settings.DefaultOutputDir
	}
	// renderNow re-renders nginx's configuration from the live settings: what
	// the IP-range pull and the GeoIP update call when their data changed.
	// The reload stays the operator's call (= predictable blast radius; we
	// don't surprise-reload nginx); the render watch below tells the admin
	// pages when nginx has not taken a render.
	renderNow := func(cause nginxconf.RenderCause) error {
		cur := h.SnapshotSettings()
		out := strings.TrimSpace(cur.Nginx.OutputDir)
		if out == "" {
			return nil // no output dir configured → nothing to render
		}
		return nginxconf.RenderFor(cur, out, Version, cause)
	}
	// The render watch: whether nginx runs the configuration last written,
	// from the render id every access-log line carries (rv=).  The admin
	// pages say so when it does not.  What it saw is kept beside the rendered
	// files, for `unmask doctor` run inside the service and for the next start.
	renderWatch := renderwatch.New(renderOutDir)
	// And whether nginx runs the module file on disk, from the module id
	// every line carries (mo=) against the file load_module names: a new
	// file waits for a restart, which the pages then ask for in place of a
	// reload.
	renderWatch.SetModulePath(func() string {
		return nginxconf.ModuleFilePath(h.SnapshotSettings().Nginx.ConfPath)
	})
	renderWatch.Load()
	h.RenderWatch = renderWatch
	// And the renders ask it: a published address list that was turned off
	// stays in the list the module reads until nginx runs the render without
	// it (nginxconf/bypass_hold.go).
	nginxconf.SetLoadedRender(func() string { return renderWatch.Loaded(time.Now()) })
	// Render once from the settings this start read (renderAtStart): an edit
	// of config.yml made while unmask was stopped reaches nginx's
	// configuration too, and the reload notice names it.  Before the config
	// watch below, which takes the file as it is now for one already
	// rendered.
	renderAtStart(func() error { return renderNow(nginxconf.RenderCause{Kind: nginxconf.RenderByStart}) }, renderOutDir())
	// The markers beside the rendered files: the render's reload marker
	// settles once nginx logs the render, and the plugin's fail-safe marker
	// is a notice when it comes and when it goes (handlers/failsafe_watch.go).
	workers.Go("native-failsafe-watch", h.RunNativeFailsafeWatch)
	// The country and ASN filters rest without their databases: a notice when
	// one starts to and when it is back (handlers/axis_rest_watch.go).
	workers.Go("axis-rest-watch", func(ctx context.Context) {
		h.RunAxisRestWatch(ctx, func() {
			renderAfterGeoUpdate(func() error { return renderNow(nginxconf.RenderCause{Kind: nginxconf.RenderByGeoIP}) }, renderOutDir())
		})
	})
	// Community Bans client: pass SettingsGetter / SettingsUpdate through Handler.
	// The Run() goroutine handles register + periodic pull only when submit or
	// subscribe is ON.  Without ConfigPath we can't persist, so don't build the
	// client at all (h.CommunityBans=nil also ignores the BAN button's share).
	// Before the config watch below, which has it tell the hub a changed name.
	if h.ConfigPath != "" {
		h.CommunityBans = &communitybans.Client{
			UserAgent:      "unmask/" + Version,
			SettingsGetter: h.SnapshotSettings,
			SettingsUpdate: h.UpdateSettings,
			MapKeyMax:      nginxconf.CommunityBansMapKeyMax,
		}
	}
	// config.yml has other writers than the admin (the CLI's upgrade-review,
	// an edit, a configuration manager): re-read a few seconds after it
	// changes, and adopted like a save (handlers/config_watch.go).
	workers.Go("config-watch", h.RunConfigWatch)
	// The herds from a cloud that were found (package cloudherd), kept over a
	// restart.
	workers.Go("cloud-herds", func(ctx context.Context) { saveCloudHerds(ctx, h.CloudHerds, time.Minute) })

	// First run: pull a missing managed DB-IP Lite mmdb in the background (from
	// the unmask.sh mirror, CC BY 4.0) so geo features come up without a manual
	// install-ipgeo, whatever the install method was.  Reloads gip on success,
	// and renders, for the country and ASN rules that had no database to go by.
	// The switches are read when the setup is done -- the wizard's options step
	// has one for them -- and again at each later try.
	workers.GoAfterSetup("ipgeo-first-fetch", h, func(ctx context.Context) {
		if g := h.SnapshotSettings().IPGeo; g.FirstFetch() {
			needed := func(kind ipgeo.InstallKind) bool { return ipgeoFetchNeeded(h.SnapshotSettings(), kind) }
			ipgeo.AutoFetchMissing(ctx, g.MMDBPath, g.MMDBASNPath, gip, needed, func() {
				renderAfterGeoUpdate(func() error { return renderNow(nginxconf.RenderCause{Kind: nginxconf.RenderByGeoIP}) }, renderOutDir())
			})
		}
	})
	// Keep a managed mmdb current (runIPGeoAutoUpdate): a daily check
	// against the snapshot's own build date.  Same gating as AutoFetch
	// (managed paths, setup complete): the operator's own mmdb_path is
	// never touched, and an install with no mmdb is AutoFetch's business,
	// not this loop's.  Its switches are the loop's to read, at each pass: one
	// turned on in the admin needs no restart.
	workers.GoAfterSetup("ipgeo-auto-update", h, func(ctx context.Context) {
		runIPGeoAutoUpdate(ctx, h, gip, renderNow, renderOutDir)
	})
	workers.Go("ipgeo-watch", func(ctx context.Context) { runIPGeoWatch(ctx, gip, renderNow, renderOutDir) })

	// The automatic bans' rules (BAN > Auto ban).  Every rule is off until
	// the settings turn it on, and reads them live: a change on the page
	// applies to the next thing the rule is told.  The probe rule is fed by
	// the access log, where there is a reader (below); the others by the
	// daemon itself -- the calls it refused, the passes it heard of -- and
	// count with no log at all.  Without a ban list a rule set to ban
	// observes.  A rule added later is built here.
	var autoBans autoban.Banner
	if banMgr != nil {
		autoBans = banMgr
	}
	h.AutoBan = autoban.New(autoBans,
		autoban.NewProbe4xx(h.AutoBanProbe4xx),
		autoban.NewProbeAPI(h.AutoBanProbeAPI),
		autoban.NewPassNoPage(h.AutoBanPassNoPage),
		autoban.NewPassRate(h.AutoBanPassRate))

	// Wire the ban file's per-source action resolver to live settings so a
	// honeypot/manual default change reaches the file without restarting the
	// admin: the ban loop's 60s tick sees the resolver answer otherwise and
	// writes the file (= h.SnapshotSettings reads the latest in-memory copy
	// after any AdminSettingsSave).
	if banMgr != nil {
		banMgr.SetActionResolver(func(source string) string {
			return h.SnapshotSettings().BanAction(source)
		})
		// Bypass allowlist for the honeypot auto-ban + manual BAN guard.  A
		// closure over live settings so toggling a preset / adding a bypass IP
		// applies without a restart, and so it is preset + CIDR-aware: a
		// crawler range (Googlebot / Bingbot / GPTBot) landing on a honeypot
		// URI is never auto-banned (a search crawler must never be blocked).
		// The map-based whitelist this
		// replaces saw only literal operator IPs, not presets or CIDRs.
		banMgr.SetWhitelist(h.BanBypassMatch)
		// Nor is an address a crawler's vendor publishes, while the list
		// that has it rests for a crawler the operator stopped: the vendor's
		// others come from there too, and pass.  By hand it can be banned.
		banMgr.SetSpared(h.BanSpared)
		// A CDN's origin-facing address (cdn package: the hub's list or the
		// built-in snapshot, plus the operator's own ranges) gets no
		// automatic ban: it is every customer of the CDN's, and a site
		// behind the CDN loses its own images and scripts when it is banned.
		// Read live, so the switch and the ranges in settings > Network
		// apply without a restart.
		banMgr.SetEgress(banEgress(func() settings.Nginx { return h.SnapshotSettings().Nginx }))
		// A relay's exit (iCloud Private Relay, a secure web gateway) is
		// shared by everyone the relay sends out through it: no automatic
		// ban there either.  The relay list, read live (its switch in
		// settings > IP geo turns this off with it).
		banMgr.SetSharedExit(h.BanSharedExit)
		// A trusted load balancer's own address is no visitor's: where nginx
		// does not take its word for the visitor, everyone comes from it.
		banMgr.SetTrustedProxy(func(ip string) bool {
			trusted, _ := nginxconf.IsTrustedLBIP(ip, h.SnapshotSettings().Nginx)
			return trusted
		})
		// Native-mode honeypot auto-ban: record which trap URL was hit (= hpuri
		// from the access-log line) as the reason, AND resolve the matched rule's
		// per-preset / per-URL action so it is pinned onto the ban's action
		// column.  This makes native honor the operator's per-preset choice (e.g.
		// captcha_only on a high-risk trap) on every subsequent request via the
		// ban-file "<key>|<source>|<action>" read.  action="" = inherit
		// Honeypot.DefaultAction.  Reads
		// live settings (h.SnapshotSettings) so a UI action change applies without
		// a restart.  Registered here (not beside the other nlog callbacks) so h
		// exists; the reader takes no line before nlog.Receive() below, so
		// none goes without it.
		if nlog != nil {
			nlog.SetLive(liveCounter)
			nlog.SetRuleHit(func(id string) { ruleHits.Hit(id, time.Now()) })
			nlog.SetRenderSeen(renderWatch.Saw)
			nlog.SetModuleSeen(func(id, caps string) { renderWatch.SawModule(id, caps, time.Now()) })
			workers.Go("render-watch-save", func(ctx context.Context) { saveRenderWatch(ctx, renderWatch) })
			// With the site list in "defined" mode, a Host off the list
			// is filed under nginxlog.OtherSite rather than given minute
			// buckets and rows of its own.  Live settings, so a change of
			// mode or of the list applies without a restart.
			nlog.SetSiteCheck(func(site string) bool {
				return !h.SnapshotSettings().Sites.IsGhost(site)
			})
			// The pass a logged request rode on, by the identity the plugin
			// keys the per-pass reuse cap on, for the per-address count of
			// distinct passes: the count then says how many budgets an
			// address holds.
			nlog.SetPassMatcher(h.PassIdentity)
			// Every pass an address presents for the first time in a day,
			// for the pass budget: the count the daemon makes itself, of a
			// client that reports nothing.
			nlog.SetPassObserver(h.ObservePass)
			// What a bypass matched, for the list of requests the site
			// answered without a challenge: nginx logs that a bypass address
			// or path let the request through, and the daemon names the
			// range or the row from the live settings.
			nlog.SetLetThroughDetail(h.LetDetailIP, h.LetDetailPath)
			// A request that got through on no ground the configuration can
			// name: the notification list says so, an hour a row, with a
			// link to the addresses.
			nlog.SetLetFaultObserver(notifierInst.LetThroughFault)
			// A crawler name the configuration verifies against its vendor's
			// ranges keeps the honeypot exemption only on a request that range
			// passed; the name alone is what a scanner wears (nginxlog).
			nlog.SetRangeVerifiedCheck(func(ua string) bool {
				return nginxconf.RangeVerifiedUAMatch(h.SnapshotSettings().Nginx, ua)
			})
			// And a name held to its vendor's addresses keeps it only on
			// a request from them.
			nlog.SetNameOffAddressCheck(func(ua, ip string) bool {
				return nginxconf.RangeGateOffAddress(h.SnapshotSettings().Nginx, ua, ip)
			})
			nlog.SetHoneypotCallback(func(ip, ja4, uri, site, scheme string) {
				// site is $host from the access line, so the reason can name the
				// vhost that was probed.  On a multi-site install a path alone
				// does not say which site owns the trap that fired.  The rule is
				// resolved here, not by nginx: the line says only that a trap
				// matched, and the reason names which (and the URL in full,
				// with the scheme the line carries).
				rule, _ := nginxconf.ResolveHoneypotRule(uri, site, h.SnapshotSettings())
				reason := handlers.HoneypotReason(handlers.HoneypotTrip{Scheme: scheme, Host: site, URI: uri, Rule: rule.Rule})
				banMgr.AddWithSourceAction(context.Background(), ip, ja4, ban.SourceHoneypot, reason, "", rule.Action)
			})
			// Native rDNS post-pass: auto-ban forged crawlers off the access log
			// (native has no daemon in the request path).  Gated by
			// CrawlerVerify.Enabled inside the handler; nil-safe.
			nlog.SetCrawlerObserver(h.ObserveCrawlerForBan)
			// The automatic bans' probe rule counts what the log says of
			// each request (the engine is built above, log or no log).
			// Where no line arrives, for this and the callbacks above, the
			// admin says what is stopped (handlers/log_feed.go).
			nlog.SetRequestObserver(h.AutoBan.Request)
		}
	}
	// Every callback is registered: the log receiver may read.  A socket kept
	// over the restart holds the lines nginx logged meanwhile, and they get
	// the classifier, the country lookup and the honeypot ban like the rest.
	nlog.Receive()

	// The Community Bans client is built above; its register + periodic-pull
	// loop starts once setup is complete, so a fresh box doesn't register with
	// the hub before the operator has finished the wizard.
	if h.CommunityBans != nil {
		workers.GoAfterSetup("community-bans", h, func(ctx context.Context) {
			h.CommunityBans.Run(ctx, communitybans.PullInterval)
		})
	}

	// Hub-server endpoints (= /api/feed/register, /api/feed/submit) moved
	// to the separate unmask-sh/unmask-hub private repo + binary, deployed
	// on unmask.sh only.  The legacy feed_server: yaml block is silently
	// ignored here (= yaml.v3 drops unknown fields).

	// Web Bot Auth verifier: shared cache across requests, set up once.
	// Lifetime of the Verifier matches the daemon; nothing per-request.
	h.WebBotAuth = webbotauth.New()
	// SSRF gate for the directory fetch: only fetch from allowlisted operator
	// hosts.  Reads the live settings on each call so an admin allowlist edit
	// takes effect without a restart.
	h.WebBotAuth.AllowOperator = func(host string) bool {
		return h.SnapshotSettings().Nginx.WebBotAuth.IsOperatorAllowed(host)
	}
	h.WebBotAuth.CacheTTL = func() time.Duration {
		return time.Duration(h.SnapshotSettings().Nginx.WebBotAuth.ResolvedCacheTTLSec()) * time.Second
	}
	// Private-network directories (= intranet operators / test rigs).  Dial
	// policy is baked into the default client per call, but we read it once
	// here at boot: flipping the setting needs a daemon restart, unlike the
	// live-read allowlist above.
	h.WebBotAuth.AllowPrivateDial = h.SnapshotSettings().Nginx.WebBotAuth.AllowPrivateNetworks

	// Privacy Pass / PAT verifier: trusted issuer token-keys come from settings.
	// The verifier parses + caches them and re-parses on a config change, so an
	// admin edit to the issuer list takes effect without a restart.  Like Web
	// Bot Auth, an empty issuer list trusts nobody (fail closed).
	h.PrivacyPass = privacypass.New()
	h.PrivacyPass.SetLoader(func() []privacypass.IssuerConfig {
		return h.SnapshotSettings().Nginx.PrivacyPass.IssuerConfigs()
	})

	// IP range subscribe loop: pull aggregated bypass-IP prefixes from the
	// unmask.sh hub daily (± jitter) and overlay them onto the embed
	// snapshot.  Failure is non-fatal — embed remains the fallback.  The
	// operator can switch the scheduled pulls off (sync_disabled, on the
	// About tab); that is read live, so it needs no restart.
	//
	// RenderFunc re-renders, which writes the new prefixes into bypass-ip.txt
	// beside the ban file: the module reads that list at run time
	// ($unmask_bypass_ip_rt), so they apply without a reload.  The geo in
	// http.inc gets them as well, for an older module, and there a reload
	// stays the operator's call (= predictable blast radius; we don't
	// surprise-reload nginx).  Render uses a fresh settings snapshot so future
	// config edits are honoured.
	ipSync := nginxconf.NewSync()
	ipSync.UserAgent = "unmask/" + Version
	// Read once at construction: transport trust policy is not a live-tunable
	// (changing it means the operator re-thought their trust model; a restart
	// is the honest cost).
	ipSync.InsecureTLS = s.Nginx.SyncInsecureTLS
	ipSync.RequireSignature = s.Nginx.SyncRequireSignature
	ipSync.HubURL = strings.TrimSpace(s.Nginx.SyncHubURL) // empty = the published document
	syncOff := func() bool { return h.SnapshotSettings().Nginx.SyncDisabled }
	ipSync.Disabled = syncOff
	ipSync.RenderFunc = func(detail string) error {
		return renderNow(nginxconf.RenderCause{Kind: nginxconf.RenderByIPRange, Detail: detail})
	}
	ipSync.PullRelay = true
	ipSync.PullCDN = true
	ipSync.PullAICatalog = h.WantsAICatalog
	h.IPRangeSync = ipSync
	workers.GoAfterSetupWithin("iprange-sync", hubWait(), h, ipSync.Start)

	// Same hub-subscribe pattern for the stale-browser tier's current-stable
	// baselines (Chrome / Firefox + ESR).  Always on and harmless when the
	// tier is off — the values just sit ready.  A pull only ever RAISES the
	// effective baselines above the shipped built-ins (settings-side max()),
	// so failures are non-fatal in both directions.
	bmSync := browsermajors.NewSync()
	bmSync.UserAgent = "unmask/" + Version
	bmSync.HubURL = strings.TrimSpace(s.Nginx.BrowserMajorsHubURL) // empty = the published document
	// The published document is held to its signature; this asks the same of
	// a hub of the operator's own, as it does for the bypass ranges.
	bmSync.RequireSignature = s.Nginx.SyncRequireSignature || s.Nginx.SyncInsecureTLS
	bmSync.Disabled = syncOff
	h.BrowserSync = bmSync
	workers.GoAfterSetupWithin("browser-majors-sync", hubWait(), h, bmSync.Start)

	// The AI provider's own model list, for the pickers (off with the advisor).
	workers.Go("ai-model-list", h.RunModelList)

	mux := buildRouter(s, h)

	// Prune old rows from unmask_event every hour (runRetentionPrune), and
	// the audit log, the notification list and the ask history on their
	// own retentions.
	if conn != nil {
		workers.Go("retention-prune", func(ctx context.Context) { runRetentionPrune(ctx, h, conn) })
	}

	// The write-ahead log (runWALWatch): trimmed when it is past
	// db.WALLargeBytes and the readers allow, and named in the log while
	// it stays large.
	if conn != nil && conn.Driver == db.DriverSQLite {
		workers.Go("wal-watch", func(ctx context.Context) { runWALWatch(ctx, conn) })
	}

	// Over-block circuit breaker: read the event log every 60s and trip (an
	// alert, and the pass-through where auto_passthrough is set) when most of
	// those who run the challenge are stuck at it, so a challenge regression
	// can't quietly over-block real traffic for hours.  On unless
	// over_block_breaker.disabled says otherwise; reads the settings live.
	if conn != nil {
		workers.Go("over-block-monitor", h.RunOverBlockMonitor)
	}

	// Schema updates left for the operator: what waits, and the run that
	// applies them (handlers/schema_update.go).
	if conn != nil {
		if migrateAgain != nil {
			h.RetryStartMigrations(func() error {
				err := migrateAgain()
				if !db.IsTransientWriteErr(err) { // applied, or not tried again
					userRepo.RecordStart(context.Background(), Version, Commit, applied)
				}
				return err
			})
		}
		workers.Go("schema-watch", h.RunSchemaWatch)
		// Database compactions (handlers/vacuum.go): the run lock is looked
		// at every two seconds, so a run from a shell is handed over to at
		// once.  SQLite only; it returns at once on MariaDB.
		workers.Go("vacuum-watch", h.RunVacuumWatch)
	}

	// Scheduled advisor digest: run the deterministic candidate engine on a
	// timer and hand anything new to the alert channels, so a scanner that
	// arrives overnight is on record by morning instead of waiting for
	// somebody to open the page.  The schedule is read live inside the loop
	// (off by default), and the pass never calls a model.
	if conn != nil {
		workers.Go("advisor-schedule", h.RunAdvisorSchedule)
	}

	// Roll new unmask_event rows into unmask_aggregate_hourly every 60s
	// (runHourlyAggregate): the stats page reads those hourly rollups
	// instead of scanning the raw event table.
	if conn != nil {
		// Per-site funnel aggregates are written only for operator-declared
		// sites ("defined" mode) -- the same gate the reader (Funnel's
		// siteAggregated) uses.  Read live so a newly declared site starts
		// accumulating on the next pass (older events are not backfilled).
		dashboard.DefinedSitesFn = func() map[string]bool {
			return h.SnapshotSettings().Sites.DefinedSet()
		}
		workers.Go("hourly-aggregate", func(ctx context.Context) { runHourlyAggregate(ctx, conn, gip) })
	}

	// NOTE: the query planner's statistics (sqlite_stat1) are deliberately NOT
	// refreshed from here — ANALYZE holds a write lock for its whole pass (60-70s
	// measured on a multi-GB production DB, starving event inserts).  It runs only
	// from `unmask db-analyze` and migrate; see db.RefreshPlannerStats for why.

	listener, listenDesc, err := openListener(s.Server)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	// The daemon's own line per request (withAccessLog), unless the
	// configuration turns it off: a journal that rate-limits the daemon
	// drops its warnings with a busy site's lines.
	// Every route answers through withResponseGuard: a handler that panics
	// is a 500, and so is a response header nginx's buffer could not hold.
	// Inside the access log, so that line carries the status that went out.
	handler := withResponseGuard(h.WithRenderWatch(mux))
	if s.Server.AccessLogOn() {
		handler = withAccessLog(handler)
	} else {
		log.Printf("server.access_log is off: the daemon logs no line per request")
	}
	srv := &http.Server{
		Handler: handler,
		// WriteTimeout governs the longest response Go will let a handler
		// finish before the connection is force-closed.  The dashboard's
		// renderStats caps its own work at 30s overall (= via per-card
		// context.WithTimeout + a wg.Wait race), so allow a 60s envelope
		// here -- room for the 30s queries plus template render plus
		// network drain on a slow link.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		// Longer than nginx keeps an idle connection to an upstream (60 s,
		// the default of keepalive_timeout in an upstream block, nginx
		// 1.15.3 and later), so that of the two it is nginx that closes
		// one: a request nginx sends down a connection the daemon closed
		// in the same instant has no answer, and nginx does not send a
		// POST a second time.  At 60 s both timers ran out together.
		IdleTimeout: 90 * time.Second,
		// Cap headers at 64 KB (Go default is 1 MB).  /api/check runs on every
		// request and pickValidBV HMAC-verifies every _bv cookie, so 1 MB of
		// packed cookies = thousands of HMACs per request; 64 KB bounds that.
		MaxHeaderBytes: 64 << 10,
	}

	// SIGINT / SIGTERM trigger graceful shutdown.  SIGHUP re-opens the
	// GeoIP files and renders from them, as the daily update does after
	// replacing one (`unmask install-ipgeo` points here); the settings need
	// no signal: config.yml is re-read a few seconds after it changes.
	go func() {
		for range hupCh {
			cur := h.SnapshotSettings()
			log.Printf("SIGHUP: re-opening the GeoIP files (config.yml needs no signal: unmask re-reads it a few seconds after it changes)")
			gip.Reload("", "")
			gip.Reload(cur.IPGeo.MMDBPath, cur.IPGeo.MMDBASNPath)
			renderAfterGeoUpdate(func() error { return renderNow(nginxconf.RenderCause{Kind: nginxconf.RenderByGeoIP}) }, renderOutDir())
		}
	}()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		sig := <-sigCh
		log.Printf("shutdown signal received: %s", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
		// The background loops are told to stop now that nothing will ask
		// them for anything; they end at their next step, while the stops
		// below proceed, and are waited for at the end -- before the
		// handles they use are closed, which cmdServe's deferred closes do
		// once shutdownDone is seen.
		workers.Cancel()
		// A schema update this daemon started is stopped before the last
		// writes: it holds the write lock they need, and left running it
		// would lose its output pipe and die halfway without a word.
		// Stopped, it records itself as cancelled and the update waits
		// again.  Well inside the unit's stop timeout.
		sctx, scancel := context.WithTimeout(context.Background(), 45*time.Second)
		h.StopSchemaRun(sctx)
		// The same for a compaction this daemon started: stopped, SQLite
		// rolls it back and it records itself as cancelled.
		h.StopVacuumRun(sctx)
		scancel()
		if conn != nil {
			// What was kept while writes were held -- the run is over (or
			// not ours, and then these give up at once).
			rctx, rcancel := context.WithTimeout(context.Background(), 20*time.Second)
			h.SchemaRefresh(rctx)
			h.VacuumRefresh(rctx)
			rcancel()
			banMgr.FlushHeld()
			// A run from the shell still holding the lock: what is still
			// kept goes to the data directory for the next start, not away
			// (package spill; the events flusher does the same for its own).
			if n, err := banMgr.SpillHeld(dataDirForOwner); err != nil {
				log.Printf("shutdown: %d ban(s) and lift(s) kept through the hold could not be carried over: %v", n, err)
			} else if n > 0 {
				log.Printf("shutdown: %d ban(s) and lift(s) kept through the hold carried over to the next start", n)
			}
			if n, err := h.UserRepo.SpillHeld(dataDirForOwner); err != nil {
				log.Printf("shutdown: %d audit row(s) and sign-in time(s) kept through the hold could not be carried over: %v", n, err)
			} else if n > 0 {
				log.Printf("shutdown: %d audit row(s) and sign-in time(s) kept through the hold carried over to the next start", n)
			}
		}
		// Drain the event flusher queue + perform a final flush.
		events.StopFlusher()
		if !workers.Wait(20 * time.Second) {
			log.Printf("shutdown: a background worker did not stop in 20s; closing the database under it")
		}
	}()

	// conn is intentionally nil when the DB is unreachable at boot so the setup
	// wizard can still come up (see the conn==nil gate above) -- so don't deref
	// it here, or every DB-down install crashes instead of showing setup.
	driver := "none (setup mode)"
	switch {
	case conn != nil:
		driver = string(conn.Driver)
	case dbWaiting:
		driver = "none (waiting for the database)"
	}
	log.Printf("unmask %s listening on %s base=%s driver=%s",
		Version, listenDesc, s.Server.BasePath, driver)
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// Serve returns the moment Shutdown begins.  What the shutdown does after
	// that -- stop a schema update this daemon started, write what was kept
	// while writes were held, the event flusher's last flush -- has to be
	// waited for: returning here ended the process under it, and the last
	// flush was lost to the race.
	select {
	case <-shutdownDone:
	case <-time.After(100 * time.Second):
		log.Printf("shutdown: did not finish in 100s; exiting")
	}
	return nil
}

// alertRecipients resolves who alert mail goes to: the admin accounts with
// an address, each in the language it last saw the admin in.  A failed
// lookup sends no mail (the webhook and the notification list still get the
// alert).
//
// A daemon without its database has no repository and so no accounts to
// ask; the alert then goes to notifications.mail_to, if set.  The notifier
// calls this in the mail's own goroutine, where the nil repository was
// dereferenced: an alert raised while the database was away -- the nginx
// module's fail-safe is watched without one -- ended the daemon.
func alertRecipients(repo *user.Repository) func() []notifier.Recipient {
	return func() []notifier.Recipient {
		if repo == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		xs, err := repo.AlertRecipients(ctx)
		if err != nil {
			log.Printf("alert recipients lookup: %v", err)
			return nil
		}
		out := make([]notifier.Recipient, 0, len(xs))
		for _, x := range xs {
			out = append(out, notifier.Recipient{Email: x.Email, Lang: x.Lang})
		}
		return out
	}
}

// openListener listens on a unix domain socket when bind is "unix:/path",
// otherwise TCP "host:port".
//
// Extra steps for the unix case:
//   - If an existing file at that path is a socket, unlink it and re-listen
//     (cleans up leftovers from a dead prior process).  A regular file is an
//     error (avoids accidentally clobbering something).
//   - chmod (SocketMode, default 0660) to set permissions.
//   - chown (SocketGroup, default "nginx") to set group owner.  If the group
//     doesn't exist, log a warning and skip chown (keep chmod).
//
// The 2nd return is a descriptor for log display ("unix:/path" / "host:port").
func openListener(s settings.Server) (net.Listener, string, error) {
	if strings.HasPrefix(s.Bind, "unix:") {
		path := strings.TrimPrefix(s.Bind, "unix:")
		path = strings.TrimSpace(path)
		if path == "" {
			return nil, "", fmt.Errorf("unix socket path is empty (a path is required after `bind: unix:`)")
		}
		// Under SELinux the socket takes the web server's type: nginx may
		// not connect to a socket of the daemon's own (selabel, which may
		// run this twice).
		var ln net.Listener
		labelled, err := selabel.ForWebServer(func() (err error) {
			// stale socket cleanup.  If it's actually a socket file, unlink is safe.
			if fi, err := os.Lstat(path); err == nil {
				if fi.Mode()&os.ModeSocket == 0 {
					return fmt.Errorf("%s exists and is not a socket (refusing to overwrite another file; verify / remove manually)", path)
				}
				if err := os.Remove(path); err != nil {
					return fmt.Errorf("remove stale socket %s: %w", path, err)
				}
			}
			ln, err = net.Listen("unix", path)
			return err
		})
		if err != nil {
			return nil, "", err
		}
		if labelled {
			log.Printf("listen: %s carries the web server's SELinux type (%s), so it may connect", path, selabel.WebServerType)
		}
		// Permissions and group owner (sockperm).  Default 0660 (owner rw +
		// group rw), owned by a group the web server worker belongs to: an
		// explicit socket_group, else the first of the common web server
		// groups the host has.  A group that cannot be applied is said in
		// the log and the mode is kept: nginx's "connection refused" is
		// found at once, unlike a lost log line (the access-log socket
		// loosens instead, see nginxlog.StartWith).
		res, err := sockperm.Apply(path, sockperm.Spec{Mode: s.SocketMode, Group: s.SocketGroup}, 0o660, false)
		for _, n := range res.Notes {
			log.Printf("listen: %s", n)
		}
		if err != nil {
			ln.Close()
			return nil, "", err
		}
		// The directory the socket is in (/run/unmask) is the daemon's,
		// 0750: the worker passes through it by the socket's group
		// (sockperm.ShareDir), whether or not the access-log socket -- the
		// other code path that sets it -- is on.
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			mode, notes := sockperm.ShareDir(dir, res.Group)
			for _, n := range notes {
				log.Printf("listen: %s", n)
			}
			if mode == 0o750 {
				log.Printf("listen: %s is mode 0750, group %s", dir, res.Group)
			}
		}
		return ln, "unix:" + path, nil
	}

	// TCP path.  The bind is an address alone -- an IPv6 one with or without
	// its brackets -- and the port is server.port.  A bind that carries a port
	// is refused here in words: what net.Listen says about "0.0.0.0:9477"
	// joined to a port is "too many colons in address".
	host := s.TCPHost()
	if _, perr := netip.ParseAddr(host); perr != nil && strings.Contains(host, ":") {
		return nil, "", fmt.Errorf("server.bind %q is not an address: write the IP alone (0.0.0.0, ::, 192.0.2.10) and the port under server.port", s.Bind)
	}
	addr := net.JoinHostPort(host, strconv.Itoa(s.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	return ln, addr, nil
}

func buildRouter(s settings.Settings, h *handlers.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	base := strings.TrimRight(s.Server.BasePath, "/")

	// Hub endpoints (/api/feed/register, /api/feed/submit) live in the
	// separate unmask-hub binary now.  Clients still default to
	// https://unmask.sh/api/feed/{register,submit} (= DefaultCommunityBans*URL
	// in settings/CommunityBans).

	// Go 1.22 enhanced ServeMux.  {site} is a per-site path param.  Literal
	// patterns are preferred as more specific, so the literal for the default
	// site and the {site} wildcard can coexist without routing ambiguity.

	// challenge HTML / JS.  Challenge endpoints accept **any** method so a
	// non-GET request that gets rewritten into here (= nginx `error_page 429
	// = @unmask_rate_challenge` rewrites POST /api/foo to /unmask/_rl/...
	// keeping the method) reaches the handler; ServeChallengeOrJSON then
	// returns an HTML challenge to browser navigation and a JSON 403 to
	// XHR / fetch clients.  Pre-v0.1, "GET " on the pattern made Go's
	// ServeMux respond 405 to anything else.
	mux.HandleFunc(base+"/challenge/{$}", h.ServeChallengeOrJSON)
	// Site-scoped PREVIEW (operator test surface): serves the challenge with
	// THAT site's values.  Lives under /test/ -- not /challenge/ -- because
	// real visitors never reach it (the production endpoint above resolves by
	// Host), it is behind the test pages' gate (SiteTestGate: an admin session,
	// or the public pages as the host has them -- on, with the choice of a site,
	// and with their password), and keeping site ids out of /challenge/ leaves
	// that path exactly one shape for challenge.js's own-page detection (the
	// 0.1.13 PoW loop came from a dotted site id under /challenge/ parsed by
	// two drifting regexes).
	mux.HandleFunc(base+"/test/site/{site}/{$}", h.SiteTestGate(h.ServeChallengeOrJSON))
	// /static/challenge.js stays GET-only -- a real asset, not a challenge
	// response.  A POST to a static file legitimately deserves a 405.
	mux.HandleFunc("GET "+base+"/static/challenge.js", h.ServeChallengeJS)
	// The same script under the name the page gives it, challenge.<hash>.js:
	// the name is the content, so a browser keeps it.  The one wildcard under
	// /static/ -- every other file there is a pattern of its own -- and any
	// other name answers 404.
	mux.HandleFunc("GET "+base+"/static/{asset}", h.ServeChallengeJSNamed)
	// The relay a passed challenge steps through to return to the visitor's
	// arrival entry with its referrer (challenge.js returnToArrival).
	mux.HandleFunc("GET "+base+"/static/back.html", h.ServeBackRelay)
	// Country-flag PNGs for the country chart (251 countries embedded).  ISO
	// 3166-1 alpha-2 + special (unknown).  No auth, same as challenge.js
	// (static images).
	mux.HandleFunc("GET "+base+"/static/flags/{name}", h.ServeFlag)
	// Pinned popover implementation shared by every admin page (click-pin /
	// drag / collapse / close).  Used to be inline-duplicated in
	// dashboard.html / hunt.html.  No auth.
	mux.HandleFunc("GET "+base+"/static/popover-pin.js", h.ServePopoverPinJS)
	mux.HandleFunc("GET "+base+"/static/popover-pin.css", h.ServePopoverPinCSS)
	mux.HandleFunc("GET "+base+"/static/icon.png", h.ServeIcon)
	mux.HandleFunc("GET "+base+"/static/world-110m.json", h.ServeWorldMap)
	// Branding logo (visitor-facing, no auth).  Single endpoint regardless
	// of the stored file's extension; the handler picks the correct
	// Content-Type from the on-disk file.  Cache-busting is via ?v=<mtime>
	// in the URL embedded in challenge.html / the admin preview thumbnail.
	mux.HandleFunc("GET "+base+"/branding/logo", h.ServeBrandingLogo)
	// Site-scoped logo: the test-page site picker fetches a previewed site's
	// own logo through this route (authorized callers only; see ServeBrandingLogo).
	mux.HandleFunc("GET "+base+"/branding/{site}/logo", h.ServeBrandingLogo)
	// Rate-limit path (nginx rewrites the original URI into /unmask/_rl<orig URI>).
	// Path subtree match (trailing slash, no {$}) catches any path after
	// _rl/.  Kept as a separate namespace to avoid collisions with
	// test/site/{site} routing.  Method-agnostic so a POST /api/foo that
	// trips `limit_req` and rewrites to /unmask/_rl/api/foo lands here.
	mux.HandleFunc(base+"/_rl/", h.ServeChallengeOrJSON)
	// Ban-deny path (nginx rewrites a deny-action ban into /unmask/_ban<orig URI>
	// instead of returning a bare 403).  Always the branded "blocked" page --
	// no challenge fallback, since a deny ban is a hard block.
	mux.HandleFunc(base+"/_ban/", h.ServeBanDeny)
	// Axis-deny path (a UA black-list row, country or ASN rule whose action is
	// "deny").  Dispatched from server.inc beside the ban, ahead of the pass
	// cookie, so "deny" is not escapable by having cleared a challenge once.
	mux.HandleFunc(base+"/_deny/", h.ServeAxisDeny)
	// debug / test pages (sanity checks).  Exposed via two paths:
	//   public side  /unmask/test/*       — gated by the settings.Challenge.PublicTestPages toggle (default 404)
	//   admin side   /unmask/admin/test/* — always available to logged-in users (AuthMiddleware)
	mux.HandleFunc("GET "+base+"/test/{$}", h.PublicTestGate(h.TestIndex))
	mux.HandleFunc("GET "+base+"/test/reset-cookie", h.PublicTestGate(h.ResetCookie))
	mux.HandleFunc("GET "+base+"/test/force-pow", h.PublicTestGate(h.ForcePoW))
	mux.HandleFunc("GET "+base+"/test/force-captcha", h.PublicTestGate(h.ForceCaptcha))
	mux.HandleFunc("GET "+base+"/test/force-pow-then-captcha", h.PublicTestGate(h.ForcePoWThenCaptcha))
	mux.HandleFunc("GET "+base+"/admin/test/{$}", h.AuthMiddleware(h.TestIndex))
	mux.HandleFunc("GET "+base+"/admin/test/reset-cookie", h.AuthMiddleware(h.ResetCookie))
	mux.HandleFunc("GET "+base+"/admin/test/force-pow", h.AuthMiddleware(h.ForcePoW))
	mux.HandleFunc("GET "+base+"/admin/test/force-captcha", h.AuthMiddleware(h.ForceCaptcha))
	mux.HandleFunc("GET "+base+"/admin/test/force-pow-then-captcha", h.AuthMiddleware(h.ForcePoWThenCaptcha))
	// Deny-mode rate-limit page preview (admin-only; no public variant -- the
	// deny page is operator config, not a visitor-facing test surface).
	mux.HandleFunc("GET "+base+"/admin/test/rate-deny", h.AuthMiddleware(h.PreviewRateDeny))
	// Live logo preview (admin-only): POST stashes a not-yet-saved logo in the
	// ephemeral preview store and returns a token; GET streams it back.  The
	// settings "Page design" tab points the challenge / deny preview iframes at
	// the token so the picked image shows before Save persists it.  Upload is
	// CSRF-guarded (the init_csrf fetch shim adds the header).
	mux.HandleFunc("POST "+base+"/admin/test/preview-logo", h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.RequireCSRFFunc(h.PreviewLogoUpload))))
	mux.HandleFunc("GET "+base+"/admin/test/preview-logo", h.AuthMiddleware(h.PreviewLogoServe))

	// API endpoints (default + per-site)
	mux.HandleFunc("POST "+base+"/api/verify", h.VerifyJSON)
	mux.HandleFunc("POST "+base+"/api/{site}/verify", h.VerifyJSON)
	mux.HandleFunc("GET "+base+"/api/captcha/new", h.CaptchaNew)
	mux.HandleFunc("GET "+base+"/api/{site}/captcha/new", h.CaptchaNew)
	mux.HandleFunc("POST "+base+"/api/debug", h.DebugBeacon)
	mux.HandleFunc("POST "+base+"/api/{site}/debug", h.DebugBeacon)
	mux.HandleFunc("POST "+base+"/api/bvj", h.IssueBVJ)
	mux.HandleFunc("POST "+base+"/api/{site}/bvj", h.IssueBVJ)
	mux.HandleFunc("POST "+base+"/api/bv-clear", h.ClearPass)
	mux.HandleFunc("POST "+base+"/api/{site}/bv-clear", h.ClearPass)

	// admin: login / logout are not behind session middleware (they're the
	// auth endpoints themselves), but IP allow_from is checked upfront to
	// prevent brute force from unauthorized IPs.
	// Wrapping every admin route in SetupGate redirects to /admin/setup/ when
	// setup is needed.  The setup endpoint itself needs no auth (there's no
	// user yet).
	mux.HandleFunc("GET "+base+"/admin/login", h.AdminIPAllowMiddleware(h.SetupGate(h.AdminLoginGet)))
	mux.HandleFunc("POST "+base+"/admin/login", h.AdminIPAllowMiddleware(h.SetupGate(h.AdminLoginPost)))
	// Password reminder (via mail).  Available only after the setup wizard completes (must pass the setup gate).
	mux.HandleFunc("GET "+base+"/admin/forgot-password", h.AdminIPAllowMiddleware(h.SetupGate(h.AdminForgotPasswordGet)))
	mux.HandleFunc("POST "+base+"/admin/forgot-password", h.AdminIPAllowMiddleware(h.SetupGate(h.AdminForgotPasswordPost)))
	mux.HandleFunc("GET "+base+"/admin/reset-password", h.AdminIPAllowMiddleware(h.SetupGate(h.AdminResetPasswordGet)))
	mux.HandleFunc("POST "+base+"/admin/reset-password", h.AdminIPAllowMiddleware(h.SetupGate(h.AdminResetPasswordPost)))
	// logout is POST-only + CSRF-checked: a GET logout link can be triggered
	// cross-site (<img src=.../admin/logout>) to force a logout.  The nav menu
	// posts a CSRF-tokened form (partial_user_menu.html).
	mux.HandleFunc("POST "+base+"/admin/logout", h.AdminIPAllowMiddleware(h.RequireCSRFFunc(h.AdminLogout)))
	// Where the browser reports what the admin's Content-Security-Policy
	// refused.  It posts on its own -- from the login page too, and with no
	// CSRF token -- so the route sits behind the IP/host gate alone.
	mux.HandleFunc("POST "+base+"/admin/csp-report", h.AdminIPAllowMiddleware(h.AdminCSPReport))
	// install wizard (cacti / zabbix style).  No auth required; once complete,
	// SetupGate redirects to /admin/ (prevents re-running setup).  Outside
	// both gates, so AdminHeadersMiddleware sets the admin's headers here.
	mux.HandleFunc("GET "+base+"/admin/setup/{$}", h.AdminHeadersMiddleware(h.SetupGate(h.AdminSetupIndex)))
	mux.HandleFunc("POST "+base+"/admin/setup/token", h.AdminHeadersMiddleware(h.SetupGate(h.AdminSetupSaveToken)))
	mux.HandleFunc("POST "+base+"/admin/setup/db", h.AdminHeadersMiddleware(h.SetupGate(h.AdminSetupSaveDB)))
	mux.HandleFunc("POST "+base+"/admin/setup/user", h.AdminHeadersMiddleware(h.SetupGate(h.AdminSetupSaveUser)))
	mux.HandleFunc("POST "+base+"/admin/setup/options", h.AdminHeadersMiddleware(h.SetupGate(h.AdminSetupSaveOptions)))
	mux.HandleFunc("POST "+base+"/admin/setup/install", h.AdminHeadersMiddleware(h.SetupGate(h.AdminSetupInstall)))
	mux.HandleFunc("GET "+base+"/admin/setup/done", h.AdminHeadersMiddleware(h.AdminSetupDone))
	// admin: /admin/ renders the top dashboard (summary).
	// /admin/stats/ and /admin/stats/{site}/ are the statistics page; the first shows the list of sites with ?list=1.
	mux.HandleFunc("GET "+base+"/admin/{$}",
		h.AuthMiddleware(h.AdminTopOverview))
	mux.HandleFunc("GET "+base+"/admin/live/{$}",
		h.AuthMiddleware(h.AdminLive))
	mux.HandleFunc("GET "+base+"/admin/stats/{$}",
		h.AuthMiddleware(h.AdminSiteList))
	mux.HandleFunc("GET "+base+"/admin/stats/{site}/{$}",
		h.AuthMiddleware(h.AdminStats))
	// The crawler card's counters by day, as a CSV file: the statistics
	// page's data, so every role that opens the page may take it.
	mux.HandleFunc("GET "+base+"/admin/stats/crawlers.csv",
		h.AuthMiddleware(h.AdminCrawlersCSV))
	// "Read by AI": how often an AI read a page, for what, and whom it sent.
	// Statistics too, for every role.
	mux.HandleFunc("GET "+base+"/admin/ai-reads/{$}",
		h.AuthMiddleware(h.AdminAIReadsIndex))
	mux.HandleFunc("GET "+base+"/admin/api/funnel",
		h.AuthMiddleware(h.AdminFunnelJSON))
	mux.HandleFunc("GET "+base+"/admin/api/myip",
		h.AuthMiddleware(h.AdminMyIP))
	mux.HandleFunc("GET "+base+"/admin/api/now",
		h.AuthMiddleware(h.AdminNowJSON))
	mux.HandleFunc("POST "+base+"/admin/api/map-location/probe",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminMapLocationProbe)))
	mux.HandleFunc("POST "+base+"/admin/api/map-location",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminMapLocationSave)))
	// The ask page: every account reads it, asking and clearing take admin.
	mux.HandleFunc("GET "+base+"/admin/ask/{$}", h.AuthMiddleware(h.AdminAsk))
	mux.HandleFunc("POST "+base+"/admin/ask/send",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAskSend)))
	mux.HandleFunc("POST "+base+"/admin/ask/clear",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAskClear)))
	mux.HandleFunc("GET "+base+"/admin/ask/history/{$}", h.AuthMiddleware(h.AdminAskHistory))
	mux.HandleFunc("POST "+base+"/admin/ask/delete",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAskDelete)))
	mux.HandleFunc("GET "+base+"/admin/community-bans/{$}",
		h.AuthMiddleware(h.AdminCommunityBansIndex))
	mux.HandleFunc("POST "+base+"/admin/community-bans/mute-toggle",
		h.AuthMiddleware(h.AdminCommunityBansMuteToggle))
	mux.HandleFunc("GET "+base+"/admin/community-bans/removals",
		h.AuthMiddleware(h.AdminRemovalRequestsIndex))
	mux.HandleFunc("POST "+base+"/admin/community-bans/removals/{id}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminRemovalRequestPatch)))
	mux.HandleFunc("GET "+base+"/admin/api/community-bans/impact",
		h.AuthMiddleware(h.AdminCommunityBansImpact))
	mux.HandleFunc("GET "+base+"/admin/api/community-bans/detail",
		h.AuthMiddleware(h.AdminCommunityBansDetail))
	mux.HandleFunc("GET "+base+"/admin/api/community-bans/me/submissions",
		h.AuthMiddleware(h.AdminCommunityBansMySubmissions))
	mux.HandleFunc("POST "+base+"/admin/api/community-bans/vote",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminCommunityBansVote)))
	mux.HandleFunc("DELETE "+base+"/admin/api/community-bans/vote/{id}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminCommunityBansVoteDelete)))
	mux.HandleFunc("POST "+base+"/admin/api/community-bans/comment",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminCommunityBansComment)))
	mux.HandleFunc("DELETE "+base+"/admin/api/community-bans/comment/{id}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminCommunityBansCommentDelete)))
	mux.HandleFunc("DELETE "+base+"/admin/api/community-bans/submission/{id}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminCommunityBansSubmissionDelete)))
	mux.HandleFunc("GET "+base+"/admin/api/events/stream",
		h.AuthMiddleware(h.AdminEventsStream))
	// one-click promotion of a ghost site into settings.Sites.Defined (admin or above)
	mux.HandleFunc("POST "+base+"/admin/api/sites/promote",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminSitePromote)))
	// disable / enable a host in the inventory (admin or above)
	mux.HandleFunc("POST "+base+"/admin/api/hosts/toggle",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminHostToggle)))

	// settings (web editing UI): admin or above, the page as much as the
	// save.  A viewer could open it until 0.1.52, with every save button
	// answering 403; the role's pages are the dashboard and the statistics,
	// and the top nav (partial_nav.html) offers it only those.
	// The tab lives in the path (/admin/settings/sites/), mirroring the stats
	// convention (/admin/stats/{site}/).  Bare /admin/settings/ renders the
	// default (overview) tab.  {tab} never collides with the literal sub-routes
	// below: asn/suggest is two segments and save/export/snapshot are POST or
	// carry no trailing slash, so ServeMux routes them by specificity.
	mux.HandleFunc("GET "+base+"/admin/settings/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminSettingsIndex)))
	mux.HandleFunc("GET "+base+"/admin/settings/{tab}/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminSettingsIndex)))
	mux.HandleFunc("POST "+base+"/admin/settings/save",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminSettingsSave)))
	// Acknowledge held enforcement presets (dashboard upgrade-review banner).
	mux.HandleFunc("POST "+base+"/admin/upgrade-review/apply",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminUpgradeReviewApply)))
	// ASN custom-rule autocomplete: searches the installed ASN mmdb (org name /
	// AS number).  Read-only, but the settings page is its one caller, so it
	// takes the page's role.
	// A proposed custom rule as the tab's card, for the ask page's modal
	// (which saves it with section=custom-rules-add): admin or above, as
	// the save is.
	mux.HandleFunc("GET "+base+"/admin/settings/custom-rules/draft",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminCustomRuleDraftCard)))
	mux.HandleFunc("GET "+base+"/admin/settings/asn/suggest",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminASNSuggest)))
	// The country tab's estimate of the link-preview fetchers a proposed rule
	// set would stop (geo_preview_impact.go).  Read-only; the tab's role.
	mux.HandleFunc("GET "+base+"/admin/settings/geo/preview-impact",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminGeoPreviewImpact)))
	// per-site card endpoints for the Branding / Challenge tabs (= v2
	// scalar override surface).  Each writes one Sites[<host>] entry.
	mux.HandleFunc("POST "+base+"/admin/settings/branding/site/save",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminBrandingSiteSave)))
	mux.HandleFunc("POST "+base+"/admin/settings/branding/site/delete",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminBrandingSiteDelete)))
	mux.HandleFunc("POST "+base+"/admin/settings/challenge/site/save",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminChallengeSiteSave)))
	mux.HandleFunc("POST "+base+"/admin/settings/challenge/site/delete",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminChallengeSiteDelete)))
	// rate_limit / honeypot scalar wrappers (= v2 phase 2).  Same shape:
	// one Sites[<host>] entry per save / delete.  The list-style tabs
	// (= bypass_paths / protected_paths / honeypot URLs) parse all rows
	// in the main settings save, so they have no /site/ endpoint of their
	// own.
	// rate_limit per-site scalar routes (= site/save, site/delete) were
	// dropped in v2 step b: per-site rate variation now lives in RateZone
	// rows with a Site column instead of a per-host scalar wrapper.
	// webhook test send (notifications tab's "send test" button)
	mux.HandleFunc("POST "+base+"/admin/api/notify/test",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminNotifyTest)))
	mux.HandleFunc("POST "+base+"/admin/api/smtp/test",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminSMTPTest)))
	mux.HandleFunc("POST "+base+"/admin/api/iprange/sync",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminIPRangeSync)))
	// Schema updates left for the operator (an index build over a large
	// table): the notice on every page reads the first, its buttons post the
	// other two.  Seeing it takes a session; acting on it a superadmin.
	mux.HandleFunc("GET "+base+"/admin/api/schema-update",
		h.AuthMiddleware(h.AdminSchemaUpdateStatus))
	mux.HandleFunc("POST "+base+"/admin/api/schema-update/run",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminSchemaUpdateRun)))
	mux.HandleFunc("POST "+base+"/admin/api/schema-update/cancel",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminSchemaUpdateCancel)))
	// Database compaction (retention tab): the notice on every page reads the
	// first, the card's button and the notice's post the other two.
	mux.HandleFunc("GET "+base+"/admin/api/vacuum",
		h.AuthMiddleware(h.AdminVacuumStatus))
	mux.HandleFunc("POST "+base+"/admin/api/vacuum/run",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminVacuumRun)))
	mux.HandleFunc("POST "+base+"/admin/api/vacuum/cancel",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminVacuumCancel)))
	// 1-click DB-IP Lite install / refresh.  Calls the same library as
	// `unmask install-ipgeo` and reloads the in-process ipgeo Reader.
	// Accepts ?kind=country (default) or ?kind=asn.
	mux.HandleFunc("POST "+base+"/admin/api/ipgeo/install",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminIPGeoInstall)))

	// JA4 playground (visualize "what would happen if I entered this JA4 + UA?")
	mux.HandleFunc("GET "+base+"/admin/playground/{$}",
		h.AuthMiddleware(h.AdminPlayground))
	mux.HandleFunc("POST "+base+"/admin/api/playground/eval",
		h.AuthMiddleware(h.AdminPlaygroundEval))

	// The credential check an nginx asks by a subrequest while it runs a
	// configuration of 0.1.64 or older with Web Bot Auth or Privacy Pass on
	// (credential_check.go).  No auth.  Supports both GET / POST.
	//
	// It was forward-auth mode's decision endpoint as well.  That mode was
	// removed in 0.1.62, and the path answers a configuration left behind
	// with a pass: a 404 here is a 500 on every request such a
	// configuration guards.  One path, and only this one -- the fronts that
	// keep visitors off it do so by its name.
	mux.HandleFunc("GET "+base+"/api/check", h.CredentialCheck)
	mux.HandleFunc("POST "+base+"/api/check", h.CredentialCheck)

	// users management tab (superadmin only)
	mux.HandleFunc("GET "+base+"/admin/users/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminUsersIndex)))
	mux.HandleFunc("GET "+base+"/admin/users/new",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminUsersNew)))
	mux.HandleFunc("GET "+base+"/admin/users/{id}/edit",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminUsersEdit)))
	mux.HandleFunc("POST "+base+"/admin/users/save",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminUsersSave)))

	// persistent BAN tab (admin or above)
	mux.HandleFunc("GET "+base+"/admin/bans/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminBansIndex)))
	mux.HandleFunc("POST "+base+"/admin/bans/save",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminBansSave)))

	// "Let through" tab (admin or above): what the site answered without a
	// challenge, by ground, with the addresses to ban from.
	mux.HandleFunc("GET "+base+"/admin/let-through/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminLetThroughIndex)))

	// "Auto ban" tab (admin or above): the rules that ban by themselves from
	// what the access log shows, their settings and what they found.
	mux.HandleFunc("GET "+base+"/admin/auto-ban/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAutoBanIndex)))
	mux.HandleFunc("POST "+base+"/admin/auto-ban/save",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAutoBanSave)))

	// advisor candidates tab (admin or above): read-only suggestions + dismiss
	mux.HandleFunc("GET "+base+"/admin/advisor/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAdvisorIndex)))
	mux.HandleFunc("POST "+base+"/admin/advisor/dismiss",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAdvisorDismiss)))
	mux.HandleFunc("POST "+base+"/admin/advisor/undismiss",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAdvisorUndismiss)))
	// the click that asks the model (the page itself never does)
	mux.HandleFunc("POST "+base+"/admin/advisor/ai-run",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAdvisorAIRun)))
	// the page polls this while a run is out, then fills its rows in place
	mux.HandleFunc("GET "+base+"/admin/advisor/ai-status",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAdvisorAIStatus)))
	// and this while the candidate list itself is being computed, then reloads
	mux.HandleFunc("GET "+base+"/admin/advisor/status",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAdvisorStatus)))
	// model picker: the saved provider's model list (no overrides -- see handler)
	// what a fingerprint ban would hit (the BAN dialog asks before confirming)
	mux.HandleFunc("GET "+base+"/admin/api/ja4-collateral",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminJA4Collateral)))
	mux.HandleFunc("GET "+base+"/admin/api/ai-models",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAIModels)))

	// bot hunt tab: read by every signed-in role (a viewer gets the rankings
	// and the event log without the BAN and rule buttons, which hunt.html and
	// partial_events_table.html draw for CanWrite); the actions take admin.
	mux.HandleFunc("GET "+base+"/admin/hunt/{$}",
		h.AuthMiddleware(h.AdminHuntIndex))
	mux.HandleFunc("POST "+base+"/admin/hunt/action",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminHuntAction)))
	// ⇄ badge detail: a challenge session's recorded JA4/verdict history
	// (a read, for every role that reads the page).
	mux.HandleFunc("GET "+base+"/admin/hunt/ja4chain",
		h.AuthMiddleware(h.AdminHuntJA4Chain))

	// audit log viewer tab (admin or above)
	mux.HandleFunc("GET "+base+"/admin/audit/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminAuditIndex)))
	// audit rollback: re-applies a captured `before` snapshot.  Restricted
	// to superadmin since it overwrites the live config.
	mux.HandleFunc("POST "+base+"/admin/audit/restore",
		h.AuthMiddleware(h.RequireRole(user.RoleSuperadmin, h.AdminAuditRestore)))
	// the notification list (admin or above): the page, and the bell's
	// panel -- a POST, since opening either marks the list read
	mux.HandleFunc("GET "+base+"/admin/notices/{$}",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminNoticesIndex)))
	mux.HandleFunc("POST "+base+"/admin/notices/panel",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminNoticesPanel)))
	// Explicit snapshot capture (no mutation).  admin or above.
	mux.HandleFunc("POST "+base+"/admin/settings/snapshot",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminSettingsSnapshot)))
	// Export current settings as yaml file.  admin or above.
	mux.HandleFunc("GET "+base+"/admin/settings/export",
		h.AuthMiddleware(h.RequireRole(user.RoleAdmin, h.AdminSettingsExport)))

	// Change own password (available to every role; current password required).
	mux.HandleFunc("GET "+base+"/admin/profile/{$}",
		h.AuthMiddleware(h.AdminProfileIndex))
	mux.HandleFunc("POST "+base+"/admin/profile/save",
		h.AuthMiddleware(h.AdminProfileSave))

	// docs consolidated at unmask.sh/docs/ (in-admin docs would be duplicate maintenance, so removed).
	// Redirect legacy /admin/docs/ /admin/install/ traffic to external docs with 302.
	docsRedirect := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://unmask.sh/docs/", http.StatusFound)
	}
	mux.HandleFunc("GET "+base+"/admin/docs/{$}", h.AuthMiddleware(docsRedirect))
	mux.HandleFunc("GET "+base+"/admin/install/{$}", h.AuthMiddleware(docsRedirect))

	// health: liveness.  200 for as long as the process answers, whatever
	// else it has -- on purpose, and not to be turned into a readiness
	// check.  Load balancer health checks, the container HEALTHCHECK, the
	// gateway's entrypoint and doctor's self-curl all read 200 as "the
	// daemon is up", and a daemon without its database is up: it serves the
	// challenge pages they stand in front of.  A check that failed here
	// while a database is away would take every node sharing that database
	// out of rotation at once.
	mux.HandleFunc("GET "+base+"/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	})
	// readiness: 503 while the daemon runs without its database (a start
	// that could not open it; db_wait.go), 200 once it has one.  For a
	// monitor, and for an orchestrator that wants to know when statistics,
	// bans and the admin UI are there -- not for a health check that decides
	// whether visitors reach this node (see healthz).
	mux.HandleFunc("GET "+base+"/readyz", h.Readyz)

	// metrics (Prometheus text format).  bind=127.0.0.1 by default, so the
	// scraper (prometheus exporter / agent) typically reads from loopback.
	mux.HandleFunc("GET "+base+"/metrics", h.Metrics)

	return mux
}

func withAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, code: 200}
		next.ServeHTTP(rec, r)
		log.Printf("%s %s %d %s", handlers.LogSafe(r.Method), handlers.LogSafe(r.URL.Path), rec.code, time.Since(start))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (s *statusRecorder) WriteHeader(c int) {
	s.code = c
	s.ResponseWriter.WriteHeader(c)
}

// Unwrap lets http.ResponseController reach the connection through the
// wrapper.  Without it, a handler's SetWriteDeadline fails (silently, when
// its error is dropped) and the server's 60 s WriteTimeout stands: the
// assistant's answer, written after 61 s, went to a closed connection,
// nginx served its daemon-down 503, and the page said the question failed
// although the answer was stored.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Flush forwards the http.Flusher needed by streaming handlers such as SSE.
// No-op when the underlying ResponseWriter does not implement Flusher.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ----------------------------------------------------------------
// migrate: see migrate.go
// ----------------------------------------------------------------

// plannerStatsAutoLimit: the largest SQLite file we will ANALYZE automatically at
// migrate time.  ANALYZE reads every index end to end and holds a write lock for
// the whole run (60-70s on a 3.4GB database); under this size that is a few
// seconds.  Larger databases print a pointer to `unmask db-analyze` so the
// operator picks the moment.
const plannerStatsAutoLimit = 256 << 20 // 256 MiB

// seedPlannerStats builds the index statistics where they are wanted
// (db.PlannerStatsWanted): not on a new database, whose few events make for
// statistics that slow the pages down later.  Never fatal: a missing ANALYZE
// only costs speed, and `unmask doctor` flags it.
func seedPlannerStats(parent context.Context, conn *db.DB, cfg settings.DB) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	if wanted, _, err := conn.PlannerStatsWanted(ctx); err != nil || !wanted {
		return
	}
	// Fail SAFE on an unstatable path: treat it as large.  Auto-running ANALYZE
	// on a database whose size we could not check risks the 60-70s write lock on
	// a multi-GB file — the incident this guard exists for.
	fi, err := os.Stat(cfg.SQLitePath)
	if err != nil || fi.Size() > plannerStatsAutoLimit {
		size := "unknown size"
		if err == nil {
			size = fmt.Sprintf("%d MiB", fi.Size()>>20)
		}
		fmt.Printf("note: no query-planner statistics of a database this large (%s) — run `unmask db-analyze`\n"+
			"      while traffic is low (it holds a write lock for up to a minute).\n", size)
		return
	}
	if err := conn.RefreshPlannerStats(ctx); err != nil {
		fmt.Printf("note: could not build query-planner statistics (%v); run `unmask db-analyze` later\n", err)
		return
	}
	fmt.Println("query-planner statistics built")
}

// ----------------------------------------------------------------
// events (tail -f style streaming of unmask_event; exit on SIGINT)
// ----------------------------------------------------------------

func cmdEvents(args []string) error {
	fs := flag.NewFlagSet("events", flag.ExitOnError)
	configPath := fs.String("config", "", "path to config.yml")
	site := fs.String("site", "", "filter by site id (empty = all sites)")
	phase := fs.String("phase", "", "filter by phase (load / pow / verify_ok / etc.)")
	host := fs.String("host", "", "filter by host id (comma-separated for multiple; empty = all hosts)")
	since := fs.Int64("since", -1, "start id (-1 = from MAX(id) onward; 0 = everything)")
	pollMs := fs.Int("poll-ms", 1000, "polling interval in ms")
	ref := fs.String("ref", "", "look up the events carrying this support correlation id (the 'Ref' shown at the foot of the challenge / deny / ban page) and exit -- traces a blocked visitor's report back to its decision context")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	var hosts []string
	if h := strings.TrimSpace(*host); h != "" {
		hosts = strings.Split(h, ",")
	}

	s, err := loadSettings(*configPath)
	if err != nil {
		return err
	}
	conn, err := openDB(s)
	if err != nil {
		return err
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sigCh; cancel() }()

	// --ref: one-shot lookup of a support correlation id, then exit (no tail).
	// The ref is the operator's hook from a "I'm blocked / the page won't load"
	// report to the exact serve event + its decision (verdict / flags / payload).
	if want := strings.ToLower(strings.TrimSpace(*ref)); want != "" {
		if !validRef(want) {
			return fmt.Errorf("invalid ref %q (16 digits, 0-9 and a-f, as the page shows them)", want)
		}
		rows, err := events.FetchByRef(ctx, conn, want, 50)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			fmt.Fprintf(os.Stderr, "no events for ref %s\n", want)
			return nil
		}
		for _, ev := range rows {
			fmt.Printf("[%d] %s phase=%s verdict=%s flags=%d host=%s site=%s ip=%s ja4=%s\n      path=%s ua=%q\n      payload=%s\n",
				ev.ID, ev.Date, ev.Phase, ev.Verdict, ev.Flags, ev.Host, ev.Site, ev.IP, ev.JA4,
				ev.Path, truncForCLI(ev.UA, 100), ev.Payload)
		}
		return nil
	}

	sinceID := *since
	if sinceID < 0 {
		mx, err := events.MaxID(ctx, conn)
		if err != nil {
			return err
		}
		sinceID = mx
		fmt.Fprintf(os.Stderr, "tailing unmask_event from id=%d (tail)\n", sinceID)
	}

	pollDur := time.Duration(*pollMs) * time.Millisecond
	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "stopped")
			return nil
		default:
		}
		const batch = 200
		rows, err := events.FetchSince(ctx, conn, sinceID, 0, *site, *phase, hosts, batch)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			fmt.Fprintf(os.Stderr, "fetch error: %v\n", err)
			time.Sleep(pollDur)
			continue
		}
		for _, r := range rows {
			// reason surfaces WHY a challenge / decision fired.  Prefer the
			// forced-challenge cause (payload force_reason, e.g. rate_limit /
			// honeypot) and fall back to the general reason field (e.g. a
			// bv_rebind_reject's ja4_mismatch / asn_veto, which sets `reason` not
			// `force_reason`) so those rows aren't printed as reason=-.  Stays
			// greppable: `unmask events --since 0 | grep reason=rate_limit`.
			reason := r.ForceReason
			if reason == "" {
				reason = r.Reason
			}
			if reason == "" {
				reason = "-"
			}
			fmt.Printf("[%d] %s %-9s host=%-12s site=%-8s ip=%-15s ja4=%s verdict=%s flags=%d reason=%-10s ua=%q\n",
				r.ID, r.Date, r.Phase, r.Host, r.Site, r.IP, r.JA4, r.Verdict, r.Flags, reason, truncForCLI(r.UA, 60))
			if r.ID > sinceID {
				sinceID = r.ID
			}
		}
		if len(rows) == batch {
			continue // more are there: a pause now would fall behind a busy site
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pollDur):
		}
	}
}

func truncForCLI(s string, n int) string {
	if len(s) > n {
		return logsafe.Cut(s, n) + "…"
	}
	return s
}

// validRef gates the `--ref` lookup value to exactly what newRef mints: 16 hex
// chars, no separator.  Besides catching typos it keeps the value free of
// SQL/LIKE metacharacters before it reaches FetchByRef's pattern.
func validRef(s string) bool {
	if len(s) != 16 {
		return false
	}
	for _, c := range s {
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}

// ----------------------------------------------------------------
// config-init
// ----------------------------------------------------------------

func cmdConfigInit(args []string) error {
	fs := flag.NewFlagSet("config-init", flag.ExitOnError)
	out := fs.String("out", "-", "output path (- = stdout); a file that exists is left as it is")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	bv := randHex(24)
	cb := randHex(24)
	as := randHex(24)
	body := fmt.Sprintf(`# unmask config (generated by unmask config-init)
db:
  driver: sqlite
  sqlite_path: /var/lib/unmask/unmask.sqlite
  # mariadb:
  #   host: 127.0.0.1
  #   port: 3306
  #   user: unmask
  #   password: ""
  #   database: unmask

secret:
  # _bv cookie HMAC key.  If leaked, change it, re-render nginx (unmask render-nginx) and reload nginx.
  bv_secret: %q
  # How the pass cookie is signed: HMAC-SHA256 with a 128-bit signature.  The nginx module verifies
  # it from 0.1.58 on.  If a node that verifies this site's passes runs an older module, name what
  # that module verifies instead until it is upgraded and restarted: sha256 (0.1.53+) or sha1.
  sig_hash: sha256-128
  # math captcha token HMAC-SHA256 base
  captcha_secret_base: %q
  # Admin session / CSRF key.  The daemon's own: it is never rendered into the nginx config, so no
  # nginx node holds it.  If leaked, change it; every operator then signs in again.
  admin_secret: %q

challenge:
  # Per-site challenge knobs live under default: (the multi-site v2 shape); a
  # site overrides the whole set via a sites: { <host>: {...} } block.  Fields
  # placed directly under challenge: are NOT read by the loader.
  default:
    pow_cookie_valid_seconds: 604800       # 7 days
    captcha_cookie_valid_seconds: 1209600  # 14 days
    debug_rate_limit_per_5min: 20
    challenge_html_path: ""   # empty -> use the embedded version inside the binary
    captcha:
      provider: builtin
      builtin_score_threshold: 0.8   # behavioral pass threshold (builtin only)

server:
  bind: 127.0.0.1
  port: 9477
  base_path: /unmask
  # access_log: "off"   # the daemon's own line per request (method, path, status, time); on by default

global:
  # Stale-browser tier: escalate a UA pinned to an outdated Chrome (Chromium-
  # family) major to a CAPTCHA — a distributed-scraper tell.  OFF by default,
  # because the same UA also belongs to real visitors who simply have not
  # updated, and they would meet a CAPTCHA on a site that has never seen a bot.
  # Review it on the UA-filter tab and turn it on there once you can see what it
  # would catch on your own traffic.  Uses a built-in current-stable baseline,
  # so no other setting is required; set current_chrome_major to override.
  stale_browser_challenge: false

nginx:
  # seen_version drives ONLY the settings UI's "NEW since your last save" badge
  # (which presets a later release added); it does not gate anything.
  seen_version: v%s

  # Upgrade-review policy.  "review" (the fresh-install default) holds back what
  # a LATER release tightens -- a new default-on challenge / deny / honeypot
  # preset, or a setting of yours that would stop more than it did -- until you
  # acknowledge the upgrade, so a plain "dnf upgrade" never silently tightens
  # what your site blocks.  RESCUE / bypass presets (search-bot rescue) are never
  # held.  Review and apply on the dashboard or with "unmask upgrade-review".
  # Set "apply" to have all of it at once on upgrade (no review step).
  upgrade_review_policy: review
  # Enforcement acknowledged up to this version.  Advances only when you apply an
  # upgrade (settings "apply" / "unmask upgrade-review --apply"), never on an
  # ordinary save.  Seeded to the install version so nothing ships held on day
  # one -- only what a LATER release tightens waits for review.
  enforcement_reviewed_version: v%s

# Authentication is the internal user DB.  Create the first admin through the
# setup wizard (= open /unmask/admin/ after install; the one-time token printed
# by the package install / found in /var/lib/unmask/.setup-token guards it), or
# from the shell: unmask user create.
# CLI management: unmask user create / reset-password / set-role / delete
`, bv, cb, as, Version, Version)

	if *out == "-" {
		fmt.Print(body)
		return nil
	}
	return writeNewConfig(*out, body)
}

// writeNewConfig writes config-init's file where there is none.  One that
// exists holds the install's settings and keys, and a running daemon takes a
// replaced one up within seconds: every setting back to its default, and a new
// bv_secret that nginx does not have.  A symbolic link is refused as well
// (O_EXCL), and a write that fails (a full disk) leaves no half-written file,
// which the package's next run would take for the install's.
func writeNewConfig(path, body string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists and is left as it is: it holds this install's settings and keys.  Change it in the admin or with an editor (without -out, this command prints a new config to copy from); to start over, move it away first", path)
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func randHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

// (bootstrapInitialAdmin was removed in v0.1.  Admin creation is now
// unified to either the install wizard or the CLI sub-command
// `unmask user create`.)
