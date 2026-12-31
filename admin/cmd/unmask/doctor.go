// `unmask doctor` — self-check right after install / upgrade.
//
// Each check reports one line of [OK] / [WARN] / [ERR], or [SKIP] where it
// could not look.  Prints a summary at the end; if any [ERR] is present, exits
// with code 1 (= machine-checkable from automation).
//
// Checks:
//  1. config.yml is readable / parses
//  2. nginxconf.Render() dry-run succeeds
//  3. DB pings + the major tables exist
//  4. If the IP-geo mmdb path is set, the file is readable
//  5. The dir of ban_file_path is writable
//  6. If challenge_html_path is set, the file is readable
//  7. challenge cookie validity windows are sensible
//  8. nginx output_dir is writable
//
// and, of the running daemon: whether it answers, how fast, and whether it has
// its database (readyz).
package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	iofs "io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/assets"
	"github.com/unmask-sh/unmask/admin/internal/banfile"
	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/handlers"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/logsafe"
	"github.com/unmask-sh/unmask/admin/internal/moduletrial"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/nginxpath"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A check that could not look -- doctor is the daemon's user, and some of what
// it asks after is root's -- is a "skip": it is no fault of the install, and
// it says how to look.
type doctorCheck struct {
	level   string // "ok" | "skip" | "warn" | "err"
	title   string
	message string
}

func (c doctorCheck) String() string {
	mark := "[OK]"
	switch c.level {
	case "skip":
		mark = "[SKIP]"
	case "warn":
		mark = "[WARN]"
	case "err":
		mark = "[ERR]"
	}
	if c.message == "" {
		return fmt.Sprintf("%s  %s", mark, c.title)
	}
	return fmt.Sprintf("%s  %s — %s", mark, c.title, c.message)
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	configPath := fs.String("config", os.Getenv("UNMASK_CONFIG"), "path to config.yml")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	checks := []doctorCheck{}
	addOK := func(t, m string) { checks = append(checks, doctorCheck{"ok", t, m}) }
	addSkip := func(t, m string) { checks = append(checks, doctorCheck{"skip", t, m}) }
	addWarn := func(t, m string) { checks = append(checks, doctorCheck{"warn", t, m}) }
	addErr := func(t, m string) { checks = append(checks, doctorCheck{"err", t, m}) }

	resolved := settings.ResolvePath(*configPath)
	fmt.Printf("unmask doctor (config: %s)\n\n", resolved)

	// 1. load + parse config
	s, err := settings.Load(resolved)
	if err != nil {
		msg := err.Error()
		// config.yml is usually root/admin-owned (it holds bv_secret etc.),
		// so a plain-user run hits EACCES.  Nudge toward sudo rather than
		// leaving the operator to decode "permission denied".
		if errors.Is(err, iofs.ErrPermission) {
			msg += " — try: sudo unmask doctor"
		}
		addErr("config load", msg)
		_ = printSummary(checks)
		return errors.New("doctor failed at config load")
	}
	addOK("config load", resolved)
	masked := settings.MaskedSecrets(resolved)
	checkMaskedSecrets(masked, s.MaskedLeft(), addOK, addErr)
	s = keepRenderedKey(s, masked)

	// The automatic bans' settings (BAN > Auto ban): a value written by hand
	// that the form would refuse resolves to its default, or to a rule that
	// is off, without a word -- said here.
	if err := s.AutoBan.Check(); err != nil {
		addWarn("auto ban", err.Error()+"; the default is used in its place, and a mode that is not one leaves the rule off")
	}

	// Upgrade review: surface what a later release tightens and the "review"
	// policy holds back, so that it is not silently off forever.  Empty under
	// the "apply" policy or when nothing is held.
	if held := nginxconf.HeldEnforcementPresets(s); len(held) > 0 {
		addWarn("upgrade review", fmt.Sprintf("%d tightening change(s) of an upgrade held pending review (without effect until acknowledged): %s — run `unmask upgrade-review` to list and apply them", len(held), heldIDs(held)))
	}

	// Probe nginx so the render dry-run below resolves the same rate-compose flow
	// as the daemon, and flag a rate_compose_mode this nginx cannot do.
	dryOK, ngxVer, ngxDetected := nginxconf.DetectDryRunSupport()
	if ngxDetected {
		nginxconf.SetDryRunSupported(dryOK)
		nginxconf.SetNginxVersion(ngxVer)
	}
	checkCredentials(s, ngxVer, addWarn)
	switch diag := nginxconf.DiagnoseComposeMode(s, ngxVer, ngxDetected, dryOK); diag.Level {
	case nginxconf.ComposeDiagError:
		addErr(diag.Label, diag.Message)
	case nginxconf.ComposeDiagWarn:
		addWarn(diag.Label, diag.Message)
	case nginxconf.ComposeDiagOK:
		if diag.Message != "" {
			addOK(diag.Label, diag.Message)
		}
	}
	// What the rendered fail-open can tell a daemon that is down from one
	// whose answer nginx could not use: it depends on the nginx, and an
	// operator on an old one should be able to read which they have.
	if ngxDetected {
		addOK("daemon-down fail-open", nginxconf.DescribeDaemonDownTest(s, ngxVer))
	}

	// What the daemon pulled, as render-nginx loads it: the dry run below is
	// compared with the files the daemon rendered, and the checks of the load
	// balancers and of the bans on CDN addresses read the CDN list.
	loadPulled(s, func(what string, err error, instead string) {
		addWarn(what, fmt.Sprintf("%v (the render is checked %s)", err, instead))
	})

	// 2. nginxconf render dry-run.  Render into a private 0700 temp dir and
	// remove it -- the rendered http.inc carries bv_secret, so writing it into
	// the shared, predictable os.TempDir() (0644) would leak the key to every
	// local user.  (Mirrors render-nginx -dry-run.)
	if tmpDir, terr := os.MkdirTemp("", "unmask-doctor-"); terr != nil {
		addErr("nginx-rendered.conf render", terr.Error())
	} else {
		defer os.RemoveAll(tmpDir)
		// Under the plugin's fail-safe the live files are the degraded
		// render (no module); render the dry run the same way, or the
		// freshness check below reads the difference as a stale config.
		if liveDir := strings.TrimSpace(s.Nginx.OutputDir); liveDir != "" {
			if b, rerr := os.ReadFile(filepath.Join(liveDir, nginxconf.FailsafeMarker)); rerr == nil {
				_ = os.WriteFile(filepath.Join(tmpDir, nginxconf.FailsafeMarker), b, 0o600)
			}
		}
		if err := nginxconf.Render(s, tmpDir, Version); err != nil {
			addErr("nginx-rendered.conf render", err.Error())
		} else {
			addOK("nginx-rendered.conf render (dry-run)", "")
			// 2c. render freshness: does the conf nginx actually loads match what
			// config.yml renders NOW?  A hand-edit to config.yml that skips
			// `render-nginx` (or the web UI) leaves nginx serving the stale conf --
			// the config change is silently not in effect.  Compare the fresh
			// dry-run to the live output_dir copy, ignoring the generated_at /
			// unmask_version stamp lines (which differ every render even when the
			// substance is identical, so an mtime check would false-positive on a
			// hourly community-bans write-back that re-Saves without re-rendering).
			checkRenderFreshness(tmpDir, s.Nginx.OutputDir, addWarn, addOK)
			// 2c'. and the bypass list nginx's module reads as it runs,
			// against the one the dry-run left beside its files.
			checkBypassListFreshness(nginxconf.PreviewBypassPath(s, tmpDir), nginxconf.BypassRuntimePathOf(s),
				func(cur []byte) ([]byte, []string) { return nginxconf.BypassListInUse(s, cur) }, addWarn, addOK)
		}
	}

	// 2b. community-bans map_hash sizing.  When enforcement is active, the ipja4
	// maps need map_hash_bucket_size >= 256 (IPv6 keys ~76 chars).  http.inc emits
	// it unless the host nginx.conf already declares one -- which may be too small.
	if w := nginxconf.MapHashAdvice(s); w != "" {
		addWarn("nginx map_hash", w)
	} else if s.CommunityBans.ApplyActive() {
		addOK("nginx map_hash", "community-bans maps sized (host or http.inc)")
	}

	// 2b'. a container gateway still on the published sample's defaults.
	checkGatewaySample(addOK, addWarn)

	// 2c. crawler IP-range freshness (doctor_crawler_ranges.go).
	checkCrawlerRanges(s, nginxconf.SyncDefaultDir, time.Now(), addOK, addWarn)

	// 2d. crawler patterns with no rescue path at all (set to "none" on the
	// UA-filter tab AND the backing range presets inactive).  The standing
	// policy never lands here -- it needs the presets live to act -- so this
	// is always the product of explicit choices, but a genuine crawler is
	// judged like any other client, which usually means an SEO accident.  A
	// crawler set to "black" is left out: stopping it is what was asked for.
	if none := unrescuedCrawlers(s.Nginx); len(none) > 0 {
		addWarn("crawler rescue", fmt.Sprintf(
			"%d crawler UA pattern(s) have NO rescue path (set to Normal checks + range presets inactive) — a genuine crawler is judged like any other client and usually challenged: %s. Set it to Pass on the UA-filter tab or enable the vendor's range preset on the Bypass IPs tab.",
			len(none), strings.Join(none, ", ")))
	}

	// 2d2. feed signature: what the last pull established.  Recorded by the
	// pull itself in snapshot-meta.json -- "the daemon verified a signature"
	// is a fact about that pull, not something doctor can re-derive offline.
	if b, err := os.ReadFile(filepath.Join(nginxconf.SyncDefaultDir, "snapshot-meta.json")); err == nil {
		var meta struct {
			GeneratedAt string `json:"generatedAt"`
			Signature   string `json:"signature"`
		}
		if json.Unmarshal(b, &meta) == nil && meta.Signature != "" {
			if strings.HasPrefix(meta.Signature, "verified:") {
				addOK("feed signature", fmt.Sprintf("last sync verified (key %s, doc %s)",
					strings.TrimPrefix(meta.Signature, "verified:"), meta.GeneratedAt))
			} else {
				// Only a hub of the operator's own, or a file they imported: the
				// published feed is refused without its signature.
				addOK("feed signature", fmt.Sprintf(
					"last sync was unsigned (%s) — a document from your own hub or an imported file, taken on trust; the published feed is always verified", meta.GeneratedAt))
			}
		}
	}

	// 2e. auto address-verification (autobypass.go): say what it derived.
	// How old the address data is, the crawler IP ranges line says
	// (checkCrawlerRanges); the derivation goes on whatever its age.
	if s.Nginx.BypassIPAutoFromUAEnabled() {
		if auto := nginxconf.AutoBypassPresetIDs(s.Nginx); len(auto) > 0 {
			ids := make([]string, 0, len(auto))
			for id := range auto {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			addOK("auto range verification", fmt.Sprintf(
				"%d preset(s) enabled from the UA policy: %s",
				len(ids), strings.Join(ids, ", ")))
		}
	}

	// 2e'. the published lists of the crawlers the UA filter stops: what
	// became of each (bypass_lists.go).
	checkStoppedCrawlers(s, addOK, addWarn)

	// 2f. names held to their vendor's addresses (uagate.go), likewise.  The
	// gate is in the configuration rendered for the nginx module, and the
	// line says so.
	if gates := nginxconf.RangeGatedUA(s.Nginx); len(gates) > 0 {
		addOK("address-checked names", fmt.Sprintf(
			"the rendered nginx configuration passes %d name(s) only from the addresses their vendor publishes: %s",
			len(gates), strings.Join(rangeGateNames(gates), ", ")))
	}

	// 3. DB ping + tables
	conn, err := openDB(s)
	if err != nil {
		addErr("DB connect", err.Error())
	} else {
		defer conn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := conn.PingContext(ctx); err != nil {
			addErr("DB ping", err.Error())
		} else {
			addOK("DB ping", string(s.DB.Driver))
		}
		// Confirm the major tables exist (= a 1-row SELECT without error is OK).
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel2()
		checkTables(ctx2, conn, addOK, addWarn, addErr)
		checkBansOnCDNEgress(conn, s, addOK, addWarn)
		// DB write access.  A DB the daemon can read but not write keeps
		// serving challenges (config + HMAC only) while recording NOTHING —
		// empty stats with a healthy-looking gate.  The classic cause is a
		// root-owned unmask.sqlite left behind by running `unmask migrate` as
		// root.  What is provable depends on the backend:
		//   - MariaDB: permissions ride the DSN credentials — the same ones
		//     the daemon uses — so a live no-op write (PK seek, O(1)) is
		//     definitive in both directions, whoever runs doctor.
		//   - SQLite: permissions ride the FILE owner, and doctor's own uid
		//     (root writes anywhere; another user may fail where the daemon
		//     succeeds) makes a live probe misleading — compare the file owner
		//     against the packaged service user (unmask) instead, which is
		//     definitive regardless of who runs doctor.
		if conn.Driver != db.DriverSQLite {
			ctxW, cancelW := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancelW()
			if _, werr := conn.ExecContext(ctxW, `DELETE FROM unmask_event WHERE id = -1`); werr != nil {
				addErr("DB write", fmt.Sprintf("cannot write (%v) — challenges keep serving but no events/stats are recorded; check the DB user's grants", werr))
			} else {
				addOK("DB write", "writable with the configured credentials")
			}
		} else if s.DB.SQLitePath != "" {
			owner, ownerOK := fileOwnerUID(s.DB.SQLitePath)
			svc, svcErr := user.Lookup("unmask")
			switch {
			case ownerOK && svcErr == nil && strconv.FormatUint(uint64(owner), 10) != svc.Uid:
				addWarn("DB file owner", fmt.Sprintf("%s is not owned by the unmask user — a daemon running as unmask cannot record events (stats stay empty, challenges still serve); run: chown unmask: %s*%s", s.DB.SQLitePath, s.DB.SQLitePath, thenRestartUnmask()))
			case ownerOK && svcErr == nil:
				addOK("DB write", "DB file owned by the unmask user")
			default:
				// Source/dev install without an unmask system user: the
				// admin UI's retention tab runs an in-daemon probe, which is
				// the definitive check there.
				addOK("DB write", "no unmask system user — see the write check on the admin retention tab")
			}
		}
		checkPlannerStats(conn, addOK, addWarn)
		checkSchema(s, conn, addOK, addWarn, addErr)
		checkHostIDPinned(s, conn, addOK, addWarn)
		checkEventsRetention(s, conn, addOK, addWarn)
		checkRebuildIndexes(conn, addWarn)
		checkWALSize(conn, addOK, addWarn)
		checkAggregateStatus(conn, addOK, addWarn)
		checkNamedRescue(conn, addOK, addWarn)
		checkAggregateWindows(conn, addOK, addWarn)
		checkDBAgainstMemory(s, conn, addOK, addWarn)
		checkVacuum(conn, addOK, addWarn)
	}

	// 4. IP-geo mmdb (= optional).  When set, check existence + freshness
	// (WARN at 35+ day age — DB-IP publishes monthly so anything older
	// indicates a missed cron run) and surface vendor / build date.
	if s.IPGeo.MMDBPath == "" && s.IPGeo.MMDBASNPath == "" {
		addWarn("IP-geo mmdb", "not set (= no per-country chart / ASN popover); run `unmask install-ipgeo` to fetch DB-IP Lite (CC BY 4.0)")
	} else {
		r := ipgeo.Open(s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath)
		checkMMDBPath("IP-geo city mmdb", s.IPGeo.MMDBPath, addOK, addWarn, addErr)
		if s.IPGeo.MMDBASNPath != "" {
			checkMMDBPath("IP-geo ASN mmdb", s.IPGeo.MMDBASNPath, addOK, addWarn, addErr)
		}
		if r != nil {
			r.Close()
		}
	}
	// What the country and ASN filters go by.
	checkRestingAxes(s, addOK, addWarn)
	// The link-preview fetchers' second check rides the ASN mmdb.
	checkPreviewVerify(s, addOK, addWarn)

	// 4.5. Geo rule sanity: every rule's country must be a known ISO code
	// (= ipgeo master).  Catches typos like "JA" instead of "JP" silently
	// neutralizing a rule.
	checkGeoRules(s, addOK, addWarn)

	// 4.55. The rule lists as config.yml holds them: a pattern whose marker
	// was stored twice matches nothing, and a title or chain column of
	// another length than its list belongs to other rows
	// (doctor_patterns.go).
	checkPatternLists(s, addOK, addWarn)

	// 4.6. Roaming rebind: surface how the silent-rebind gates resolve.  The
	// feature still works without an ASN mmdb (the per-lineage cap alone
	// bounds replay), but the operator should know the ASN veto is inactive
	// and how to enable it.
	if s.Rebind.RebindEnabled() {
		if v := strings.TrimSpace(s.Rebind.ASNVeto); v != "" && v != "auto" && v != "off" {
			addWarn("roaming rebind", fmt.Sprintf("rebind.asn_veto %q is not auto|off; treated as auto", v))
		} else if s.Rebind.ASNVetoResolved() == "auto" && s.IPGeo.MMDBASNPath == "" {
			addWarn("roaming rebind", "active without the ASN veto (= per-lineage cap only); set ipgeo.mmdb_asn_path to also pin rebinds to the solve-time network")
		} else if s.Rebind.ASNVetoResolved() == "off" {
			addOK("roaming rebind", "active, ASN veto off (= per-lineage cap only)")
		} else {
			addOK("roaming rebind", "active with ASN veto + per-lineage cap")
		}
	} else {
		addOK("roaming rebind", "disabled (rebind.disabled: true); IP changes re-challenge")
	}

	// 4.6b. Stale-browser tier: the current-major baseline is operator-
	// maintained (unmask can't discover it), so a value left frozen slowly
	// widens the net as real stable advances.  Surface the effective threshold
	// and warn when the toggle is on but the baseline is missing (= inert) or
	// looks stale itself.
	if s.Global.StaleBrowserChallenge {
		cur := s.Global.CurrentChromeMajorResolved()
		threshold := cur - s.Global.StaleBrowserLagN()
		src := fmt.Sprintf("current %d", cur)
		if s.Global.CurrentChromeMajor <= 0 {
			// Riding the shipped baseline: it only goes stale in the safe
			// direction (challenges fewer browsers as it ages), but flag it so
			// an operator on an old binary can set current_chrome_major to keep
			// the net current.
			src = fmt.Sprintf("current %d — built-in baseline (set current_chrome_major to track newer Chrome releases)", cur)
		}
		addOK("stale-browser tier", fmt.Sprintf("active: challenge Chrome-family major <= %d (%s, lag %d) with %s",
			threshold, src, s.Global.StaleBrowserLagN(), s.Global.StaleBrowserResolvedAction()))
	}

	// 4.7. Admin allowlists: empty = "allow all" (reasonable behind a trusted
	// proxy, but easy to leave open by accident).  Surface it so the operator
	// knows the admin UI is reachable from any IP / Host (A-1 / A-2).
	checkAllowlist("admin IP allowlist", s.Nginx.AdminAllowedIPs, s.Nginx.AdminAllowedIPsDisabled,
		"admin UI reachable from any IP; set nginx.admin_allowed_ips (or rely on an upstream network ACL)", addOK, addWarn)
	checkAllowlist("admin Host allowlist", s.Nginx.AdminAllowedHosts, s.Nginx.AdminAllowedHostsDisabled,
		"any Host header accepted for the admin UI; set nginx.admin_allowed_hosts when serving admin on a dedicated hostname", addOK, addWarn)

	// 5. ban file directory writable
	if p := s.Nginx.Honeypot.BanFilePath; p != "" {
		dir := filepath.Dir(p)
		if err := writableDir(dir); err != nil {
			addErr("ban file dir", err.Error())
		} else {
			addOK("ban file dir", dir)
		}
	} else {
		addWarn("ban file path", "not set (= honeypot persistent BAN feature disabled)")
	}
	// 5b. ban file readable by nginx's worker.  The module reads the list
	// from the worker, which runs as nginx.conf's `user`, not as the
	// daemon; through 0.1.53-rc12 the package's 0750 data directory stopped
	// it there, and nginx enforced no ban while the admin showed every ban
	// as in force.
	checkBanFileWorkerRead(s, addOK, addWarn, addErr)
	checkLogSocketShare(s, addOK, addWarn)

	// 6. challenge html override (= optional).  Doctor reports the global
	// default only; per-site challenge_html_path overrides are surfaced in
	// the admin UI's per-site card list.
	chDefault := s.Challenge.Default
	if p := chDefault.ChallengeHTMLPath; p != "" {
		if _, err := os.Stat(p); err != nil {
			addErr("challenge html override", err.Error())
		} else {
			addOK("challenge html override", p)
		}
	}

	// 7. challenge settings sanity.  Per-kind validity windows resolved via
	// the helpers so an unset value falls back to its hard default.
	checkPassLifetime("pow_cookie_valid_seconds", chDefault.PowCookieValidSecondsResolved(), addOK, addWarn)
	checkPassLifetime("captcha_cookie_valid_seconds", chDefault.CaptchaCookieValidSecondsResolved(), addOK, addWarn)
	if line, ok := scoreThresholdLine(chDefault.CaptchaProvider); ok {
		addOK("captcha.builtin_score_threshold", line)
	} else {
		addWarn("captcha.builtin_score_threshold", line)
	}

	// 8. nginx output_dir writable
	if p := s.Nginx.OutputDir; p != "" {
		if err := writableDir(p); err != nil {
			addErr("nginx output_dir", err.Error())
		} else {
			addOK("nginx output_dir", p)
		}
	} else {
		addWarn("nginx output_dir", "not set (= cannot save from the web UI)")
	}

	// 9. Ensure the secret is not still the default (= a weak seed lets attackers forge cookies)
	if !slices.Contains(masked, "secret.bv_secret") { // a mask is said above (checkMaskedSecrets)
		checkBVSecret(s, resolved, settings.BVSecretSidecarPath(), addOK, addWarn, addErr)
	}

	// 10. notifications url (= optional)
	if !s.Notifications.Disabled && s.Notifications.URL != "" {
		if !strings.HasPrefix(s.Notifications.URL, "https://") && !strings.HasPrefix(s.Notifications.URL, "http://") {
			addErr("notifications.url", "does not start with https:// or http://")
		} else {
			addOK("notifications.url", s.Notifications.Format)
		}
	}

	// 10b. over-block breaker alert deliverability.  The breaker is armed by
	// default, but its trip alert only reaches the operator through the
	// webhook or mail; with neither configured, a trip shows nowhere but the
	// daemon log and the admin overview banner -- the shape of an
	// incident where a challenge loop over-blocked visitors for hours before
	// anyone looked.  (Mail delivery also needs alert recipients on admin
	// users; this check covers the transport being configured at all.)
	if !s.OverBlock.Disabled {
		if via := overBlockAlertRoute(s); via != "" {
			addOK("over-block alerts", "deliverable via "+via)
		} else {
			addWarn("over-block alerts", "the breaker is armed but its trip alert has nowhere to go (no webhook URL, no SMTP host) — a challenge-loop trip only shows in the daemon log and the admin overview banner. Configure Settings → Notifications, or SMTP.")
		}
	}
	// 10c. The alert for the nginx module stripped by the plugin's
	// fail-safe (protection off: checkNativeFailsafe) goes by the same
	// transports, and is the one alert every install should be able to
	// deliver -- the state it reports has no symptom a visitor would notice.
	if via := overBlockAlertRoute(s); via != "" {
		addOK("nginx module alerts", "deliverable via "+via)
	} else {
		addWarn("nginx module alerts", "when the plugin's fail-safe strips the nginx module (protection off), the alert has nowhere to go (no webhook URL, no SMTP host): it shows only in the daemon log, the admin's notification list and this doctor. Configure Settings → Notifications, or SMTP.")
	}

	// 11. what runs on this host: the daemon's files, its bind, the nginx that
	// loads the rendered configuration, and the daemon itself.
	checkDataOwnership(s, addOK, addWarn)
	checkChallengeAssets(addOK, addWarn)
	checkAdminBind(s, addOK, addWarn, addErr)
	checkRealIP(conn, s, addOK, addWarn, addErr)
	conf := readNginxConfig(s)
	conf.tellUnread(addSkip)
	checkRealIPFrom(conf, s, addOK, addWarn)
	checkForwardAuthRemoved(conf, s, addWarn, addErr)
	checkNativeFailsafe(s.Nginx.OutputDir, addWarn, addErr)
	checkTriedModule(ngxVer, s.Nginx.OutputDir, addOK)
	checkNginxRuns(addWarn)
	checkNginxConfTest(conf, addOK, addSkip, addErr)
	checkSelfBuiltNginx(addOK, addWarn)
	checkSitesWired(conf, s, addWarn, addErr)
	checkNginxStaleLibs(addSkip, addWarn)
	checkNginxErrorLog(nginxErrorLogPath(conf), addOK, addSkip, addWarn)
	checkNginxReloadLag(s, addOK, addSkip, addWarn)
	checkSigHashModule(s, addOK, addWarn)
	checkPowDifficultyRange(s, addWarn)
	checkCaptchaKeys(s, addWarn)
	checkReusePassWindow(s, addWarn)
	checkPatternIssues(s, addWarn)
	checkNginxProtectScope(conf, s, addOK, addWarn)
	checkHTTP3JA4(conf, addWarn)
	checkHTTPSRedirectApplied(s, addOK, addWarn)
	checkHTTPSRedirectHealthCheck(s, addOK, addWarn)
	checkBVSecretSync(s, addOK, addWarn)
	checkAdminSecretNotRendered(s, resolved, addOK, addWarn, addErr)

	checkDBTransport(s, addOK, addWarn)
	daemonReads := false // nginx's lines, which it does with a database only
	checkDaemonHasDB(s, func(t, m string) { daemonReads = true; addOK(t, m) }, addErr)
	checkDaemonAnswers(s, addOK, addSkip, addWarn, addErr)
	checkLogFeed(s, daemonReads, addOK, addWarn)

	return printSummary(checks)
}

// checkAdminBind warns when the admin API (cleartext HTTP — TLS is the front
// proxy's job) is bound to something routable.  A loopback / unix bind keeps
// it private; a wildcard (0.0.0.0 / ::) or routable IP exposes the cleartext
// admin port directly.
// checkDataOwnership reports files under the daemon's directories that its
// service user cannot write.  These are the residue of management commands run
// as root before the privilege drop existed (or with UNMASK_NO_PRIVDROP set),
// and they fail in ways that do not look like a permission problem: a
// root-owned mmdb makes every country lookup return nothing while the file
// itself is present and current, and a root-owned render output makes a
// settings save appear to succeed while nginx keeps serving the old config.
//
// doctor is the right place for it precisely because doctor was the tool that
// missed it: reading a file as root says nothing about whether the daemon can.
// Package-deployed challenge assets: the paths the RPM / deb install to.  The
// runtime does NOT read them -- 0.1.32 made the embedded copies authoritative
// -- so they are checked here only because a copy that differs is an edit
// nobody is serving.  Vars so the doctor test can point them at fixtures.
var (
	challengeAssetHTMLPath = "/usr/share/unmask/challenge/challenge.html"
	challengeAssetJSPath   = "/usr/share/unmask/challenge/challenge.js"
)

// checkChallengeAssets compares the package-deployed challenge assets against
// the ones embedded in this binary, and reports a difference as an edit that
// is going nowhere.
//
// The check was written for the opposite world.  A deployed copy used to WIN
// at serve time, which is how 2026-08-02 happened: the fleet ran a new binary
// while every node served the previous day's challenge.js, so a proof-of-work
// fix reached nobody.  0.1.32 answered that by making the embedded assets
// authoritative, and this check kept its old wording for three weeks -- it
// told operators visitors were running the deployed file when the runtime had
// stopped reading it.  A doctor that is confidently wrong is worse than one
// that is silent, so the message now says what actually happens.
//
// The check still earns its place, for the case the runtime's own one-shot
// startup log covers: an operator who customised the packaged file and cannot
// see why their edit does nothing.  doctor is where they can ask on demand,
// and the answer names both exits -- delete the file, or point
// challenge_html_path / challenge_js_path at it.
//
// It is NOT a warning.  doctor has two levels, and a warning has to mean
// "this needs your attention"; here nothing does, because the install serves
// this binary's assets whatever sits in that directory.  The packaging drops
// the file as a template to copy, and a binary upgraded ahead of its package
// makes it differ with no mistake involved -- which on a fleet deployed by
// swapping the binary is every node, permanently.  A warning nobody can clear
// is how a tool teaches people to stop reading it, and the next one that
// matters goes with it.
// overBlockAlertRoute reports how an over-block trip alert -- or the nginx
// module's fail-safe alert, which takes the same route -- can reach the
// operator: "webhook", "mail", "webhook + mail", or "" when no transport can
// deliver.  Notifications.Disabled gates both transports (notifier's OverBlock
// returns before either path when the section is off), and each channel's
// pause flag mutes just that one -- a paused channel is configured but not a
// route.
func overBlockAlertRoute(s settings.Settings) string {
	if s.Notifications.Disabled {
		return ""
	}
	via := ""
	// The breaker's alert goes to the critical hook when there is one and to
	// the first otherwise, so either is a route.
	if (s.Notifications.URL != "" || s.Notifications.CriticalURL != "") && !s.Notifications.WebhookDisabled {
		via = "webhook"
	}
	if s.SMTP.Host != "" && !s.Notifications.MailDisabled {
		if via != "" {
			via += " + "
		}
		via += "mail"
	}
	return via
}

func checkChallengeAssets(addOK, addWarn func(t, m string)) {
	type pair struct {
		name     string
		deployed string
		embedded string
	}
	var ignored, missing, current []string
	for _, p := range []pair{
		{"challenge.html", challengeAssetHTMLPath, "static/challenge.html"},
		{"challenge.js", challengeAssetJSPath, "static/challenge.js"},
	} {
		onDisk, err := os.ReadFile(p.deployed)
		if err != nil {
			// Not deployed at all is the normal case for a binary install: the
			// embedded copy is served and cannot go stale.
			missing = append(missing, p.name)
			continue
		}
		want, err := assets.Static.ReadFile(p.embedded)
		if err != nil {
			continue
		}
		if bytes.Equal(onDisk, want) {
			current = append(current, p.name)
			continue
		}
		ignored = append(ignored, fmt.Sprintf("%s (%s)", p.name, p.deployed))
	}
	if len(ignored) == 0 {
		switch {
		case len(current) > 0:
			addOK("challenge assets", fmt.Sprintf("deployed %s match this binary", strings.Join(current, " + ")))
		case len(missing) > 0:
			addOK("challenge assets", "none deployed on disk; serving the copies embedded in this binary")
		}
		return
	}
	addOK("challenge assets", fmt.Sprintf(
		"%s differ from the copies embedded in this binary and are NOT being served — the embedded copies are, so visitors are on this binary's assets. "+
			"An edit to those files is doing nothing: delete them, or set challenge.challenge_html_path / challenge.challenge_js_path to those paths if it was deliberate.",
		strings.Join(ignored, ", ")))
}

// checkHostIDPinned: an install names itself in the events table with
// server.host_id, and when that is unset the name is the OS hostname.  A
// hostname is not a stable identifier: rename the machine and the daemon
// simply starts writing under the new one, so the install's history becomes
// two histories with nothing on any page saying they are the same install.
// Seen on 2026-08-26, where the bot-hunt log's host pill -- which exists to
// mark exactly this and is therefore invisible almost always -- appeared
// because one install had become two.
//
// It cannot warn on every default install, since most machines are never
// renamed and a warning that fires everywhere is one nobody reads.  So it is
// gated on the database already holding more than one host id.  That state has
// two readings -- this machine was renamed, or several nodes share the
// database -- and this deliberately does not guess between them, because the
// remedy is the same either way and the operator knows which it is.
// checkEventsRetention: is the events prune keeping up?  Two signals, both
// cheap: the oldest row (one indexed MIN) against the retention window, and
// the prune's own last-run record.  An install whose prune stopped completing
// showed it only in the daemon log for five days while the file grew to 36 GB
// (2026-09-08); the file size alone cannot say (SQLite never shrinks it).
func checkEventsRetention(s settings.Settings, conn *db.DB, addOK, addWarn func(t, m string)) {
	retention := s.EventsRetentionDays
	if retention <= 0 {
		addOK("events retention", "unlimited (events_retention_days = 0): nothing is pruned")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	oldest, err := dashboard.OldestEventTS(ctx, conn)
	if err != nil {
		addWarn("events retention", fmt.Sprintf("could not read the oldest event (%v) — a locked or slow database; check the retention tab", err))
		return
	}
	var rec db.PruneRecord
	hasRec, _ := conn.LoadMaintState(ctx, db.MaintEventsPrune, &rec)
	var problems []string
	if oldest > 0 {
		age := int(time.Since(time.Unix(oldest, 0)).Hours() / 24)
		// Two days of slack: the prune runs hourly, the cutoff moves daily.
		if age > retention+2 {
			problems = append(problems, fmt.Sprintf("the oldest event is %d days old against a %d-day window (backlog: %d days not yet pruned)", age, retention, age-retention))
		}
	}
	if hasRec {
		switch {
		case rec.CompletedAt == 0 && rec.Err != "":
			problems = append(problems, fmt.Sprintf("the prune has not completed yet; last run ended with: %s", rec.Err))
		case rec.CompletedAt > 0 && time.Since(time.Unix(rec.CompletedAt, 0)) > 48*time.Hour:
			problems = append(problems, fmt.Sprintf("the prune last completed %s ago (last run: %s)", time.Since(time.Unix(rec.CompletedAt, 0)).Round(time.Hour), pruneRunSummary(rec)))
		}
	}
	if len(problems) > 0 {
		addWarn("events retention", strings.Join(problems, "; ")+" — the daemon prunes hourly and continues where it stopped; to clear a large backlog at once, stop the daemon and run `unmask db-prune -mode rebuild -vacuum`")
		return
	}
	msg := fmt.Sprintf("%d-day window", retention)
	if oldest > 0 {
		msg += fmt.Sprintf(", oldest event %dd ago", int(time.Since(time.Unix(oldest, 0)).Hours()/24))
	}
	if hasRec && rec.CompletedAt > 0 {
		msg += ", prune completed " + time.Since(time.Unix(rec.CompletedAt, 0)).Round(time.Minute).String() + " ago (" + pruneRunSummary(rec) + ")"
	} else if hasRec {
		msg += ", prune last ran " + time.Since(time.Unix(rec.StartedAt, 0)).Round(time.Minute).String() + " ago"
	}
	addOK("events retention", msg)
}

// checkWALSize: the write-ahead log next to a SQLite database is meant to
// stay small (64 MB after a checkpoint).  A large one means checkpoints are
// not completing -- a reader holds an older snapshot -- and it is what makes
// a stop slow and the next start slower (10.7 GB on 2026-09-08).
// checkRebuildIndexes: indexes an interrupted `db-prune -mode rebuild` left
// to create.  The event queries run without them -- the hunt page, the
// aggregate, the prune -- until the next rebuild creates them first.
func checkRebuildIndexes(conn *db.DB, addWarn func(t, m string)) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pending, err := events.PendingRebuildIndexes(ctx, conn)
	if err != nil || len(pending) == 0 {
		return
	}
	names := make([]string, 0, len(pending))
	for _, ix := range pending {
		names = append(names, ix[0])
	}
	addWarn("events rebuild", fmt.Sprintf("an interrupted `unmask db-prune -mode rebuild` left %d index(es) of unmask_event to create (%s): the event queries run without them.  "+
		"Stop unmask and run `unmask db-prune -mode rebuild` again; it creates them first.", len(pending), strings.Join(names, ", ")))
}

func checkWALSize(conn *db.DB, addOK, addWarn func(t, m string)) {
	if conn.Driver != db.DriverSQLite {
		return
	}
	if warn, msg := walSizeVerdict(conn.WALPath(), conn.WALSize()); warn {
		addWarn("DB write-ahead log", msg)
	} else {
		addOK("DB write-ahead log", msg)
	}
}

// checkAggregateStatus: where the hourly aggregate stands.  The stats page's
// 30-day cards read the rollup once a pass has completed and fall back to
// raw scans of unmask_event until then -- scans that cannot finish on a
// large table (every card past its budget) -- and nothing named that state
// anywhere.  doctor runs outside the daemon,
// so it reads the cursor from the database instead of the in-process flag.
func checkAggregateStatus(conn *db.DB, addOK, addWarn func(t, m string)) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := dashboard.ReadAggregateStatus(ctx, conn)
	if err != nil {
		addWarn("DB hourly aggregate", fmt.Sprintf("could not read the rollup cursor (%v)", err))
		return
	}
	if warn, msg := aggregateStatusVerdict(a, time.Now()); warn {
		addWarn("DB hourly aggregate", msg)
	} else {
		addOK("DB hourly aggregate", msg)
	}
}

func aggregateStatusVerdict(a dashboard.AggregateStatus, now time.Time) (warn bool, msg string) {
	if a.Events == 0 {
		return false, "no events yet"
	}
	hopeless := a.Events > dashboard.RawScanCeiling
	consequence := "the stats page's 30-day cards read raw events until it catches up"
	if hopeless {
		consequence = fmt.Sprintf("the stats page's 30-day cards show 'aggregating' until it catches up (%s events is past the %s a raw 30-day scan can finish)", humanCount(a.Events), humanCount(dashboard.RawScanCeiling))
	}
	if !a.HasCursor {
		return true, "no pass has completed yet: " + consequence + " -- the daemon folds events every minute; a backlog this size takes a while, and a locked database stops it (see the retention line)"
	}
	if !a.CaughtUp() {
		age := ""
		if !a.UpdatedAt.IsZero() {
			age = fmt.Sprintf(", cursor last advanced %s ago", humanAge(now.Sub(a.UpdatedAt)))
		}
		return true, fmt.Sprintf("%s events behind%s: %s", humanCount(a.Backlog), age, consequence)
	}
	msg = "caught up"
	if !a.UpdatedAt.IsZero() {
		msg += fmt.Sprintf(" (cursor advanced %s ago)", humanAge(now.Sub(a.UpdatedAt)))
	}
	return false, msg
}

// checkPlannerStats: the statistics SQLite plans its reads by (sqlite_stat1).
// The advice to build them comes when they matter, and not on the day of the
// install, where every doctor used to give it: taken of a handful of events
// they slow the pages down later (db.PlannerStatsWanted).
func checkPlannerStats(conn *db.DB, addOK, addWarn func(name, msg string)) {
	const name = "DB planner stats"
	if conn.Driver != db.DriverSQLite {
		addOK(name, "n/a (InnoDB maintains its own index statistics)")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	const low = "Run `unmask db-analyze` while traffic is low (it holds the write lock while it reads the indexes: a minute or more on a large DB)"
	switch wanted, taken, err := conn.PlannerStatsWanted(ctx); {
	case err != nil:
		// A locked or slow DB must WARN, not silently drop the check line --
		// that is exactly the state where the stats may be degrading.
		addWarn(name, fmt.Sprintf("could not check (%v) — if the stats/hunt pages are slow, run `unmask db-analyze` while traffic is low", err))
	case wanted && taken == 0:
		addWarn(name, "no index statistics (sqlite_stat1): a view of one site reads the events of every site, and takes longer the more there are.  "+
			low+", or compact with `unmask db-vacuum`, which builds them with the daemon's writes held.")
	case wanted:
		addWarn(name, fmt.Sprintf("the index statistics (sqlite_stat1) are from when there were %s events, and there are %s or more now: SQLite still plans its reads for a small table, and goes through whole indexes.  %s.",
			humanCount(taken), humanCount(db.PlannerStatsFrom), low))
	case taken == 0:
		addOK(name, fmt.Sprintf("none, and not needed yet: they matter from about %s events on", humanCount(db.PlannerStatsFrom)))
	default:
		addOK(name, "index statistics present")
	}
}

// checkSchema: what this binary's migrations make of the database.  Up to
// date on nearly every install; a schema update left for the operator (an
// index build over a large table, which the daemon does not run at startup)
// is a warning with the command that applies it; one that is running is said
// to be; and a migration that is pending for any other reason is an error:
// the daemon's start failed to apply it, which its log explains, and what
// reads the columns it adds fails until it is.
func checkSchema(s settings.Settings, conn *db.DB, addOK, addWarn, addErr func(t, m string)) {
	pending, err := db.PendingMigrations(conn)
	if err != nil {
		addWarn("DB schema", fmt.Sprintf("could not read the migration state (%v)", err))
		return
	}
	if newest, newer, err := db.NewerMigration(conn); err == nil && newer {
		addWarn("DB schema", fmt.Sprintf("a newer unmask has updated this database (to schema %d) and this one, %s, does not know what changed there: "+
			"install that version again, or restore the backup from before the update", newest, Version))
		if len(pending) == 0 {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rec, hasRec, _ := conn.LoadSchemaUpdate(ctx)
	now := time.Now()
	alive := hasRec && conn.SchemaUpdateAlive(ctx, rec, now)
	// What waits is what the daemon left at its start: every deferrable
	// migration still pending.  Not estimated afresh against the threshold:
	// one whose estimate has since dropped under it still waits for a run.
	var left []db.PendingMigration
	for _, m := range pending {
		if m.Deferrable {
			left = append(left, m)
		}
	}
	switch level, msg := schemaVerdict(pending, left, rec, alive, now, conn.SchemaUpdateHoldsWrites()); level {
	case "err":
		addErr("DB schema", msg)
	case "warn":
		addWarn("DB schema", msg)
	default:
		addOK("DB schema", msg)
	}
}

// alive: the record's run is still going (db.SchemaUpdateAlive).
// holdsWrites: the run keeps the daemon's writes out while it builds
// (db.SchemaUpdateHoldsWrites), which a reader who is about to change a
// setting wants to know.
func schemaVerdict(pending, left []db.PendingMigration, rec db.SchemaUpdateRecord, alive bool, now time.Time, holdsWrites bool) (level, msg string) {
	if alive {
		meanwhile := "the challenge is served meanwhile"
		if holdsWrites {
			meanwhile += "; in the admin UI, changes to users and manual bans wait (settings can be saved)"
		}
		return "ok", fmt.Sprintf("an update is being applied (started %s ago by %s on %s; expected to take %s) -- %s",
			humanAge(now.Sub(time.Unix(rec.StartedAt, 0))), rec.By, rec.Host,
			db.EstimateRange(time.Duration(rec.EstLowSec)*time.Second, time.Duration(rec.EstHighSec)*time.Second), meanwhile)
	}
	if len(pending) == 0 {
		return "ok", "up to date"
	}
	var low, high time.Duration
	var names []string
	for _, m := range left {
		low, high = low+m.EstLow, high+m.EstHigh
		if m.Builds() {
			names = append(names, m.Name)
		}
	}
	last := ""
	if rec.State == db.SchemaUpdateFailed {
		last = fmt.Sprintf("; the last attempt failed: %s", rec.Reason())
	}
	if len(left) == len(pending) {
		what := "estimated " + db.EstimateRange(low, high)
		if len(names) > 0 {
			what = strings.Join(names, ", ") + ": " + what
		}
		return "warn", fmt.Sprintf("%d update(s) wait for you (%s) -- the daemon runs without them and did not apply them at its start; apply from the admin UI (the notice at the top of every page) or with `sudo unmask migrate`%s",
			len(left), what, last)
	}
	return "err", fmt.Sprintf("%d migration(s) that this version needs are not applied, so signing in to the admin, and whatever else reads what they add, can fail -- the daemon applies them when it starts, and later by itself when another process held the database then; its log says why that failed (\"db: migrate failed at startup\"); `sudo unmask migrate` applies them now, with the daemon running", len(pending)-len(left))
}

// checkAggregateWindows: every aggregate table's oldest row against the
// window the hourly prune enforces.  One table the prune did not cover grew
// to 102 days before it was noticed as slowness (2026-09-10); the audit turns
// that into a line.
func checkAggregateWindows(conn *db.DB, addOK, addWarn func(t, m string)) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, err := dashboard.AuditAggregateWindows(ctx, conn)
	if err != nil {
		addWarn("DB aggregate windows", fmt.Sprintf("could not measure (%v)", err))
		return
	}
	var rec db.AggregatePruneRecord
	hasRec, _ := conn.LoadMaintState(ctx, db.MaintAggregatePrune, &rec)
	if warn, msg := aggregateWindowsVerdict(ws, rec, hasRec, time.Now()); warn {
		addWarn("DB aggregate windows", msg)
	} else {
		addOK("DB aggregate windows", msg)
	}
}

// pruneFresh is how recent the last completed prune has to be for a table
// that is still past its window to be the prune's fault: the prune runs
// hourly, so one that completed within this long has been over the table.
const pruneFresh = 90 * time.Minute

// aggregateWindowsVerdict words the audit.  A table past its window means one
// of three things, and they call for different words:
//
//   - the prune completed a moment ago and the table is still over: the prune
//     is not trimming it.  That is the finding the audit exists for.
//   - the prune failed on it: say which table and why.
//   - no prune has completed lately: there is nothing to blame on the prune
//     yet.  This is every install shortly after an upgrade from a version
//     that did not prune the table -- the rows piled up under the old version,
//     and the new one trims them on its first run, minutes after the daemon
//     starts.  Read as "the prune is not trimming it", that state sent an
//     operator to report a defect that was about to fix itself.
func aggregateWindowsVerdict(ws []dashboard.AggregateWindow, rec db.AggregatePruneRecord, hasRec bool, now time.Time) (warn bool, msg string) {
	var over []string
	measured := 0
	for _, w := range ws {
		if w.Empty {
			continue
		}
		measured++
		if w.Over {
			over = append(over, fmt.Sprintf("%s (oldest row %dd, kept %dd)", w.Table, int(w.OldestAge.Hours()/24), w.KeepDays))
		}
	}
	if len(over) == 0 {
		return false, fmt.Sprintf("%d table(s) within their windows", measured)
	}
	what := strings.Join(over, ", ") + " past the window"
	if hasRec && len(rec.Failed) > 0 {
		var why []string
		for table, e := range rec.Failed {
			why = append(why, table+": "+e)
		}
		sort.Strings(why)
		return true, fmt.Sprintf("%s -- the last hourly prune (%s ago) failed on %s; the other tables were pruned, and it tries again every hour",
			what, humanAge(now.Sub(time.Unix(rec.StartedAt, 0))), strings.Join(why, "; "))
	}
	if !hasRec || rec.CompletedAt == 0 {
		return false, what + " -- no prune has completed under this version yet.  The daemon prunes these tables a few minutes after it starts and every hour after that: look again in an hour (nothing to do if the daemon is running)"
	}
	age := now.Sub(time.Unix(rec.CompletedAt, 0))
	if age < pruneFresh {
		return true, fmt.Sprintf("%s -- the hourly prune completed %s ago and is not trimming it; it grows without bound and slows the cards that read it", what, humanAge(age))
	}
	return true, fmt.Sprintf("%s -- the hourly prune last completed %s ago; it runs while the daemon does, so check that the daemon is running and what its log says about \"hourly aggregate prune\"", what, humanAge(age))
}

// humanAge: a duration as an operator reads it -- minutes up to two days,
// days and hours past that (406h46m is 17 days).
func humanAge(d time.Duration) string {
	if d < 48*time.Hour {
		return d.Round(time.Minute).String()
	}
	days := int(d.Hours() / 24)
	hours := int(d.Hours()) - days*24
	if hours == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd %dh", days, hours)
}

func humanCount(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.0fk", float64(n)/1_000)
	}
	return fmt.Sprintf("%d", n)
}

func walSizeVerdict(path string, size int64) (warn bool, msg string) {
	if size >= db.WALLargeBytes {
		return true, fmt.Sprintf("%s is %s — checkpoints are not completing: a long-running reader (a dashboard query, a process holding a snapshot) keeps it from shrinking. The daemon trims it every 5 minutes when it can; a stop that is killed leaves it, and the next start replays it (minutes for every few GB, nginx serving fail-open meanwhile)", path, humanBytesCLI(size))
	}
	if size == 0 {
		return false, "none (checkpointed and truncated)"
	}
	return false, fmt.Sprintf("%s (%s)", humanBytesCLI(size), path)
}

func pruneRunSummary(rec db.PruneRecord) string {
	s := fmt.Sprintf("%d rows in %d chunks", rec.Deleted, rec.Chunks)
	if rec.BusyRetries > 0 {
		s += fmt.Sprintf(", %d busy retries", rec.BusyRetries)
	}
	if rec.Err != "" {
		s += ", ended: " + rec.Err
	}
	return s
}

func checkHostIDPinned(s settings.Settings, conn *db.DB, addOK, addWarn func(t, m string)) {
	resolved := resolveHostID(s.Server.HostID)
	if strings.TrimSpace(s.Server.HostID) != "" {
		addOK("host id", fmt.Sprintf("pinned to %q in config, so renaming this machine cannot split its history", resolved))
		return
	}
	// HostInventory rather than a SELECT DISTINCT: the plain GROUP BY full-scans
	// a covering index over the whole event table (~34s cold in production), and
	// that function is the one place where the cheap enumeration lives.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hosts, err := dashboard.HostInventory(ctx, conn)
	if err != nil {
		// Do not go quiet on a timeout: an unreadable answer is not a clean bill
		// of health, and this is cheap advice that costs nothing to follow.
		addWarn("host id", fmt.Sprintf(
			"server.host_id is unset, so this install records as %q (its OS hostname), and the recorded host ids could not be read to check for a split (%v) -- pin it with `server.host_id: %s` in config.yml either way",
			resolved, err, resolved))
		return
	}
	if len(hosts) <= 1 {
		addOK("host id", fmt.Sprintf("unset, so this install records as %q (its OS hostname); one name in the database", resolved))
		return
	}
	// The latest first (HostInventory's order), and not all of a hundred.
	const most = 5
	names := make([]string, 0, most+1)
	for _, h := range hosts[:min(len(hosts), most)] {
		names = append(names, h.HostID)
	}
	if more := len(hosts) - most; more > 0 {
		names = append(names, fmt.Sprintf("and %d more", more))
	}
	addWarn("host id", fmt.Sprintf(
		"this database holds %d host ids (%s) and server.host_id is unset here, so this install records under its OS hostname (%s) -- either this machine was renamed, or it is a container, which has a new hostname each time it is made anew, and its own history is now split across those names; or several nodes share the database.  All are settled the same way, by pinning `server.host_id` on each node so a later rename cannot move it",
		len(hosts), strings.Join(names, ", "), resolved))
}

func checkDataOwnership(s settings.Settings, addOK, addWarn func(t, m string)) {
	uid, gid, name, err := daemonIdentity()
	if err != nil {
		return // no data dir yet: nothing to own
	}
	paths := []string{dataDirForOwner}
	// A SQLite database kept elsewhere: the files named after it (-wal, -shm,
	// the locks), not the directory, which others may use too.  With MariaDB
	// there is none: the setup wizard leaves the path empty then, and the
	// directory of "" is whichever one doctor was started in.
	if p := strings.TrimSpace(s.DB.SQLitePath); p != "" && (s.DB.Driver == "" || s.DB.Driver == string(db.DriverSQLite)) &&
		!strings.HasPrefix(filepath.Clean(p), dataDirForOwner+string(filepath.Separator)) {
		files, _ := filepath.Glob(p + "*")
		paths = append(paths, files...)
	}
	bad := withoutRootsOwn(ownershipProblems(paths, uid, gid), dataDirForOwner)
	if len(bad) == 0 {
		addOK("data ownership", fmt.Sprintf("every file under %s is usable by the daemon user (%s)", dataDirForOwner, name))
		return
	}
	show := bad
	const maxShow = 5
	suffix := ""
	if len(show) > maxShow {
		show, suffix = show[:maxShow], fmt.Sprintf(" (+%d more)", len(bad)-maxShow)
	}
	// By name where they are few, else what is under the directories, root's
	// own part of them left alone (rootsOwn).  -h: the daemon's user writes
	// there, and a link of its making must not lead root elsewhere.
	fix := fmt.Sprintf("sudo chown -h %s %s", name, strings.Join(show, " "))
	if suffix != "" {
		fix = fmt.Sprintf("sudo find %s -path %s -prune -o ! -user %s -exec chown -h %s {} +",
			strings.Join(paths, " "), filepath.Join(dataDirForOwner, rootsOwn[0]), name, name)
	}
	addWarn("data ownership", fmt.Sprintf(
		"%d file(s) under the daemon's directories are not writable by its user (%s): %s%s — left by a command run as root; fix with `%s` (the CLI now drops to that user by itself)",
		len(bad), name, strings.Join(show, ", "), suffix, fix))
}

// checkTables: can the tables everything else rests on be read?
func checkTables(ctx context.Context, conn *db.DB, addOK, addWarn, addErr func(t, m string)) {
	tables := []string{"unmask_event", "unmask_ban", "unmask_user"}
	var missing []string
	failed := false
	for _, table := range tables {
		var one int
		err := conn.QueryRowContext(ctx, "SELECT 1 FROM "+table+" LIMIT 1").Scan(&one)
		switch {
		case err == nil || errors.Is(err, sql.ErrNoRows):
		case db.IsMissingTable(err):
			missing = append(missing, table)
		case !failed: // the others have the same cause, as a rule
			failed = true
			say := addErr
			if ctx.Err() != nil {
				say = addWarn
			}
			say("DB tables", fmt.Sprintf("%s could not be read: %v", table, err))
		}
	}
	switch {
	case len(missing) > 0:
		addErr("DB tables", fmt.Sprintf("missing: %s; `unmask migrate` creates them, and so does a start of the daemon", strings.Join(missing, ", ")))
	case !failed:
		addOK("DB tables", strings.Join(tables, " / "))
	}
}

// checkAllowlist: who may reach the admin UI.  Only the rows that are on
// count, for nginx as here: with every one switched off the list is empty.
func checkAllowlist(title string, rows []string, off []bool, open string, addOK, addWarn func(t, m string)) {
	on := len(settings.EnabledValues(rows, off))
	switch {
	case len(rows) == 0:
		addWarn(title, "empty = "+open)
	case on == 0:
		addWarn(title, fmt.Sprintf("%d entr(ies), all switched off = %s", len(rows), open))
	case on < len(rows):
		addOK(title, fmt.Sprintf("%d entr(ies), %d more switched off", on, len(rows)-on))
	default:
		addOK(title, fmt.Sprintf("%d entr(ies)", on))
	}
}

// scoreThresholdLine: the score the built-in CAPTCHA passes a visitor at, and
// whether it is one the settings page takes.  A value under the default is the
// operator's choice, or the default of the version the install was set up
// with, which its file keeps over the updates: the line says which side of
// today's default it is on.
func scoreThresholdLine(c settings.Captcha) (line string, ok bool) {
	if th := c.BuiltinScoreThreshold; th < 0 || th > 1 {
		return fmt.Sprintf("value %.2f is outside (0.0-1.0)", th), false
	}
	th := c.BuiltinScoreThresholdResolved()
	line = fmt.Sprintf("%.2f", th)
	if th < settings.DefaultBuiltinScoreThreshold && (c.Provider == "" || c.Provider == "builtin") {
		line += fmt.Sprintf(" (the default is %.2f: under it, a visitor with one sign of a machine can pass without the arithmetic; settings > CAPTCHA)",
			settings.DefaultBuiltinScoreThreshold)
	}
	return line, true
}

// checkPassLifetime: how long a pass cookie holds, within what the settings
// page takes.
func checkPassLifetime(key string, sec int, addOK, addWarn func(t, m string)) {
	if sec < 60 || sec > 365*86400 {
		addWarn(key, fmt.Sprintf("%d seconds is outside what the settings page takes (1 minute to 365 days)", sec))
		return
	}
	n, unit := sec, "second"
	for _, u := range []struct {
		sec  int
		name string
	}{{86400, "day"}, {3600, "hour"}, {60, "minute"}} {
		if sec%u.sec == 0 {
			n, unit = sec/u.sec, u.name
			break
		}
	}
	addOK(key, fmt.Sprintf("%d %s (= %d seconds)", n, plural(n, unit, unit+"s"), sec))
}

// rootsOwn is what is root's by design under the data dir, not residue:
// plugin/ is where unmask-plugin-nginx's placer (run as root by the package
// and before every nginx start) keeps its notes of what it placed and for
// which nginx, and the module itself on a host whose /usr is read-only.  root
// removes files by what those notes say, so the daemon's user must not be
// able to write them -- and the `chown -R` this check advises for real
// residue would hand it exactly that.  The marker of the placer's fail-safe
// is written by it too, and the check of its own (checkNativeFailsafe) says
// what it means; a chown would not take it away.  Nor would one last on the
// time of the reload timer's last reload (rpm/scripts/nginx-reload-if-stale.sh,
// root's): the next reload writes that file anew.
var rootsOwn = []string{"plugin", filepath.Join("nginx", nginxconf.FailsafeMarker), filepath.Join("nginx", ".last-reload")}

// withoutRootsOwn drops from paths what is, or lies in, one of rootsOwn under
// dataDir.
func withoutRootsOwn(paths []string, dataDir string) []string {
	var out []string
next:
	for _, p := range paths {
		for _, d := range rootsOwn {
			root := filepath.Join(dataDir, d)
			if p == root || strings.HasPrefix(p, root+string(filepath.Separator)) {
				continue next
			}
		}
		out = append(out, p)
	}
	return out
}

func checkAdminBind(s settings.Settings, addOK, addWarn, addErr func(t, m string)) {
	rawBind := strings.TrimSpace(s.Server.Bind)
	if strings.HasPrefix(rawBind, "/") {
		addErr("admin bind", fmt.Sprintf("server.bind is %s: without `unix:` in front the daemon takes a path for a host name and does not start.  Write `bind: unix:%s`", rawBind, rawBind))
		return
	}
	isUnix := strings.HasPrefix(rawBind, "unix:")
	// The host alone: "[::1]" is the loopback address like "::1".
	bindHost := s.Server.TCPHost()
	if !isUnix {
		if h, _, err := net.SplitHostPort(rawBind); err == nil {
			bindHost = h
		}
	}
	// An empty bind is not the loopback default: Load fills that in only when
	// the key is absent, and a `bind: ""` written out listens on every
	// interface (TCPHost "" -> ":<port>").  It used to be called loopback here.
	loopback := isUnix || bindHost == "127.0.0.1" ||
		strings.HasPrefix(bindHost, "127.") || bindHost == "::1" || bindHost == "localhost"
	if loopback {
		addOK("admin bind", rawBind+" (loopback/unix — not directly exposed)")
		return
	}
	what := fmt.Sprintf("server.bind=%q is not loopback/unix", rawBind)
	if bindHost == "" {
		what = `server.bind is "", which listens on every interface`
	}
	addWarn("admin bind exposure", what+"; the admin API talks cleartext HTTP, so a routable bind exposes it without TLS. Bind to 127.0.0.1 or a unix socket and front it with a TLS-terminating proxy.")
}

// checkRealIP: with a trusted LB configured (native mode) the LB's
// X-Client-JA4 is trusted, but the visitor's address still comes from
// $remote_addr unless nginx rewrites it from the LB's header
// (set_real_ip_from + real_ip_header).  Without that every visitor resolves
// to the LB's address and challenge / ban / rate-limit hit all of them at
// once.  The vhost is not readable here, but the events tell: an address
// inside the LB's own ranges is the LB connecting, so an hour of events
// whose addresses all fall there means nothing is restored, and an hour
// with addresses from outside means it is.  Without events there is nothing
// to tell by, and the reminder stands.
//
// One address from outside and no other is the shape of the other way it
// goes wrong: nginx reads past the proxies but stops at the load balancer's
// own address, which some load balancers (Google's) write into
// X-Forwarded-For after the visitor's, so every visitor is that address.  A
// quiet site can show the same with one real visitor, so it is a warning
// that names the address and says what to compare it with.
func checkRealIP(conn *db.DB, s settings.Settings, addOK, addWarn, addErr func(t, m string)) {
	if len(s.Nginx.TrustedLBPresets) == 0 && len(s.Nginx.TrustedLBExtra) == 0 {
		return
	}
	const title = "real client IP (LB)"
	const remind = "confirm nginx has set_real_ip_from + real_ip_header for it, otherwise every visitor resolves to the LB's IP and challenge / ban / rate-limit hit all clients at once"
	if conn == nil {
		addWarn(title, "a trusted LB is configured; "+remind)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	since := time.Now().UTC().Add(-time.Hour).Format("2006-01-02 15:04:05")
	rows, err := conn.QueryContext(ctx, `SELECT ip_address FROM unmask_event WHERE date_created > ? GROUP BY ip_address LIMIT 500`, since)
	if err != nil {
		addWarn(title, "a trusted LB is configured; "+remind+" (the events could not be read: "+err.Error()+")")
		return
	}
	defer rows.Close()
	total, inside, outsider := 0, 0, ""
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		total++
		if ok, _ := nginxconf.IsTrustedLBIP(net.IP(raw).String(), s.Nginx); ok {
			inside++
		} else {
			outsider = net.IP(raw).String()
		}
	}
	switch {
	case total-inside == 1:
		addWarn(title, fmt.Sprintf("every request of the last hour from outside the load balancer's ranges came from one address, %s.  If that is the load balancer's own address (the one visitors connect to), list it as a trusted LB of your own: the load balancer writes it into X-Forwarded-For after the visitor's, and until it is listed every visitor is that address", outsider))
	case total == 0:
		addWarn(title, "a trusted LB is configured and no request of the last hour says whether nginx restores the client address; "+remind)
	case inside == total:
		addErr(title, fmt.Sprintf("every client address of the last hour (%d distinct) is the load balancer's own: nginx is NOT restoring the client address. Add set_real_ip_from + real_ip_header for the LB, or challenge / ban / rate-limit hit all clients at once", total))
	default:
		addOK(title, fmt.Sprintf("nginx restores the client address: %d distinct addresses in the last hour, %d of them the load balancer's own", total, inside))
	}
}

// checkNginxRuns warns where nginx is installed and no process of it runs.
// The daemon's unit hides other users' processes (ProtectProc=invisible) and
// pid 1 with them: from in there nothing can be said.  Nor in a container
// that is there for the daemon alone, its pid 1: the image has an nginx for
// the gateway's sake, and the one that serves is in another container.
func checkNginxRuns(addWarn func(t, m string)) {
	if _, err := exec.LookPath("nginx"); err != nil || nginxMasterPID() != 0 {
		return
	}
	first := strings.Fields(procCmdline(1))
	if len(first) == 0 || len(first) > 1 && filepath.Base(first[0]) == "unmask" && first[1] == "serve" {
		return
	}
	addWarn("nginx", "not running: this host has nginx installed and no process of it, so it serves nothing")
}

// checkNginxConfTest runs `nginx -t` against the LIVE host config (not the
// isolated dry-run render above) and surfaces the result -- the highest-signal
// install-time check that the actually-wired config loads.  A failing nginx -t
// means the operator's nginx cannot reload AND, when the error references unmask,
// the plugin's place-module fail-safe may have stripped the native wiring (silent
// unprotect -- the 2026-06-28 map_hash class).  Skipped when nginx is not on PATH
// (admin-only box).
//
// doctor is the daemon's user by now, whoever started it, and nginx -t opens
// what root alone may: its log, the hosts' keys, the ports below 1024.  It
// complains of the log first, at [alert], whatever else is the matter, and
// stops at the first [emerg]: that line says whether it was a permission it
// stopped at, which tells nothing about the configuration, or a fault.  Where
// "syntax is ok" came before it, the configuration was read to its end, by
// every module: nginx says so and only then opens its pid file, the logs and
// the addresses.
//
// To its end, as far as that user sees it: an include with a wildcard passes
// over a directory he may not list and says nothing.  What nginx found, good
// or bad, is then said of a part (conf.unread): a fault in there goes unseen,
// and a map or a module that is in there is missed elsewhere.
func checkNginxConfTest(conf nginxConfig, addOK, addSkip, addErr func(t, m string)) {
	nginxBin, err := exec.LookPath("nginx")
	if err != nil {
		return // no nginx on this host -> nothing to validate
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, terr := exec.CommandContext(ctx, nginxBin, "-t").CombinedOutput()
	msg := nginxErrLine(string(out))
	read := strings.Contains(string(out), " syntax is ok")
	denied := os.Geteuid() != 0 && deniedByOS(msg)
	switch {
	case ctx.Err() != nil:
		addSkip("nginx -t", "no answer within 5 seconds.  `nginx -t` as root tells whether the configuration loads.")
	case os.Geteuid() != 0 && len(conf.unread) > 0:
		stopped := ""
		if terr != nil && !read {
			stopped = " (it stopped at: " + msg + ")"
		}
		addSkip("nginx -t", fmt.Sprintf("not validated: %s, the user these checks run as, may not read all that nginx.conf includes (named above), and nginx passes over that without a word%s.  `nginx -t` as root tells whether the configuration loads.", runsAs(), stopped))
	case terr == nil:
		addOK("nginx -t", "live host config valid")
	case read && pidDirMissing(msg):
		addOK("nginx -t", "nginx reads the whole configuration (\"syntax is ok\").  It stops there because the directory of its pid file is missing, which nginx's service makes when it starts.")
	case read && denied:
		addOK("nginx -t", "nginx reads the whole configuration (\"syntax is ok\").  The logs and the addresses it names come after that and take root: `nginx -t` as root tries them too.")
	case denied:
		addSkip("nginx -t", fmt.Sprintf("not validated: it needs root, and stopped for %s, the user these checks run as (%s).  `nginx -t` as root tells whether the configuration loads.", runsAs(), msg))
	case strings.Contains(msg, "unmask"):
		addErr("nginx -t", "live config FAILS and the error references unmask ("+msg+"). Run `unmask render-nginx` then `sudo nginx -t`; a duplicate/bad directive trips the plugin fail-safe and silently disables native protection (see the 'native module disabled' check above if it already fired).")
	default:
		addErr("nginx -t", "live nginx config FAILS to load ("+msg+") — nginx cannot reload until fixed; run `sudo nginx -t` for the full output.")
	}
}

// deniedByOS: the system did not let this process do what the line reports,
// which root may.  "Read-only file system" is what the daemon's unit makes of
// it, for a doctor the admin starts (ProtectSystem=strict).
//
// The last four are of modules that open files through a library of their own
// and do not say why they could not: ModSecurity's rules, its debug log and
// its Unicode map, the GeoIP databases.  Such a file may be missing as well,
// and that is for root to find out.
func deniedByOS(line string) bool {
	line = strings.ToLower(line)
	for _, why := range []string{
		"permission denied", "operation not permitted", "read-only file system",
		"failed to open ", "failed to locate the unicode map file",
		"error opening the specified maxmind db file", "geoip_open(",
	} {
		if strings.Contains(line, why) {
			return true
		}
	}
	return false
}

// pidDirMissing: the line is about a pid file whose directory in /run is not
// there.  nginx's service makes it (Alpine's /run/nginx), so that is how a host
// looks whose nginx has not been started since the boot.
func pidDirMissing(line string) bool {
	_, path, _ := strings.Cut(line, `open() "`)
	path, why, _ := strings.Cut(path, `" failed `)
	return strings.HasPrefix(why, "(2:") && (strings.HasPrefix(path, "/run/") || strings.HasPrefix(path, "/var/run/"))
}

// checkSelfBuiltNginx: an nginx built from source -- by hand, by a hosting
// panel -- reads nothing of unmask's until its nginx.conf includes unmask's
// two directories: the packages do not edit that file (rpm/scripts, the
// nginx-layout block), they say which lines to add.  Said again here, for as
// long as one is missing: with neither, the module is not loaded and the
// rendered configuration is not read, the site's own includes of server.inc
// then stop `nginx -t`, and with the first alone no request is challenged.
// Whose nginx it is goes by `nginx -V`, as it does for the packages.
func checkSelfBuiltNginx(addOK, addWarn func(t, m string)) {
	if _, err := exec.LookPath("nginx"); err != nil {
		return
	}
	if !nginxpath.SelfBuilt("") {
		return
	}
	conf := nginxpath.ConfPath("")
	noMain, noHTTP, readable, unread := nginxpath.MissingOwnIncludes(conf)
	// What the daemon's user could not read, the plugin's placer -- root,
	// before every start of nginx's service -- has: its note stands in.
	if !readable || ((noMain || noHTTP) && len(unread) > 0) {
		if miss, at, ok := nginxpath.IncludeNote(); ok {
			when := at.Format("2006-01-02 15:04")
			if len(miss) == 0 {
				addOK("self-built nginx", conf+" includes unmask's module and http directories (as unmask-plugin-nginx found when it last placed the module, "+when+"; the daemon's user cannot read that file itself)")
				return
			}
			noMain, noHTTP, readable, unread = false, false, true, nil
			for _, m := range miss {
				if m == "main" {
					noMain = true
				} else {
					noHTTP = true
				}
			}
		}
	}
	switch {
	case !readable:
		addWarn("self-built nginx", "this nginx was not installed from a package, and its configuration ("+conf+
			") could not be read to see whether it includes unmask's directories: it needs `include "+
			nginxpath.OwnMainDir+"/*.conf;` as its first line and `include "+nginxpath.OwnHTTPDir+"/*.conf;` as the first line inside http { }")
	case !noMain && !noHTTP:
		addOK("self-built nginx", conf+" includes unmask's module and http directories")
	case len(unread) > 0:
		// The daemon's user could not open every file that configuration
		// includes: a line that looks missing may be in one of them.
		addWarn("self-built nginx", fmt.Sprintf("could not read %d file(s) that %s includes (%s, ...) to see whether unmask's directories are included: "+
			"`sudo nginx -T | grep /usr/share/unmask/nginx` shows the two lines when they are there -- `include %s/*.conf;` as the first line and `include %s/*.conf;` as the first line inside http { }",
			len(unread), conf, unread[0], nginxpath.OwnMainDir, nginxpath.OwnHTTPDir))
	default:
		var lines []string
		if noMain {
			lines = append(lines, "`include "+nginxpath.OwnMainDir+"/*.conf;` as its first line")
		}
		if noHTTP {
			lines = append(lines, "`include "+nginxpath.OwnHTTPDir+"/*.conf;` as the first line inside http { } (ahead of the sites)")
		}
		addWarn("self-built nginx", "this nginx was not installed from a package, so its "+conf+
			" is not edited for it: add "+strings.Join(lines, " and ")+
			", then `nginx -t` and restart nginx — until then nginx does not load the module or the rendered configuration, and no request is challenged")
	}
}

// checkNginxProtectScope names the locations that answer without protect.inc
// where their server includes it in another one (uncoveredLocations).  At
// server level it covers them all and there is nothing to say: its lines run
// before nginx picks a location, and they leave unmask's own addresses alone
// (the challenge page, its script, the verify API), so the challenge can be
// solved -- unless a line of the server's own, above the include, ends the
// rewrite step first (warnLinesAhead).
//
// An [OK] line: leaving a location out is also how an API is excluded, and a
// warning has to mean "this needs your attention".
func checkNginxProtectScope(conf nginxConfig, s settings.Settings, addOK, addWarn func(t, m string)) {
	tellUncoveredLocations(conf.text, s.Nginx, addOK)
	warnLinesAhead(conf.text, addWarn)
	// And the regex locations whose $1..$9 unmask's maps reset.
	warnNumberedCaptures(conf.text, addWarn)
	// And servers whose sign-on is one of two ways in.
	warnSignOnOrAddress(conf.text, addWarn)
	// And error pages that do not go with a request sent back from the challenge.
	warnErrorPages(conf.text, addWarn)
	// And sites whose own access log ended with the include of server.inc.
	warnAccessLogs(conf.text, addWarn)
}

// nginxErrLine returns the first emerg/error line of `nginx -t` output, falling
// back to the last non-empty line.
func nginxErrLine(out string) string {
	var last string
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		last = ln
		if strings.Contains(ln, "[emerg]") || strings.Contains(ln, "[error]") {
			return ln
		}
	}
	return last
}

// checkTriedModule names the module an nginx newer than the package runs: the
// one built for an earlier patch release, which place-module.sh has tried with
// this nginx and placed.  Of a trial that failed the fail-safe's reason tells
// (checkNativeFailsafe).
func checkTriedModule(ngxVer, outputDir string, addOK func(t, m string)) {
	n, ok := moduletrial.ReadNote(moduletrial.NotePath)
	if !ok || n.Failed != "" || n.Nginx.String() != ngxVer || nginxconf.FailsafeActive(strings.TrimSpace(outputDir)) {
		return
	}
	addOK("nginx module", fmt.Sprintf("nginx %s is newer than this unmask-plugin-nginx and runs its module for nginx %s, which was tried with this nginx before it was put in place (%s, %d answers checked). "+
		"Nothing to do: a later unmask-plugin-nginx has a module built for nginx %s, and replaces it",
		n.Nginx, n.Module, n.Tried.Local().Format("2006-01-02 15:04:05"), n.Checks, n.Nginx))
}

// checkNativeFailsafe reports an error (protection is off) when the plugin's
// place-module fail-safe stripped the nginx module (no bundled module matches the host nginx, or `nginx -t`
// failed referencing unmask) and left its marker (nginxconf.FailsafeMarker)
// beside the rendered files.  In that state nginx starts and the admin UI is
// reachable, but protection is OFF -- the configuration is rendered DEGRADED,
// without the module's directives and gates (what the 2026-06-28 map_hash
// regression left behind, with no symptom an operator would notice).
// place-module clears the marker on the next `nginx -t` that passes with the
// module wired, and renders the full configuration again; its presence means
// the module is still out now.  The marker counts from the render dir and
// from the package dir place-module writes to (nginxconf.FailsafeState).
// A marker that is there for a build of nginx is a warning of its own: the
// nginx that runs has the module, and a reload is what would take it away.
func checkNativeFailsafe(outputDir string, addWarn, addErr func(t, m string)) {
	dir := strings.TrimSpace(outputDir)
	if dir == "" {
		dir = nginxconf.FailsafePackageDir
	}
	if src, building := nginxconf.FailsafeBuilding(dir); building {
		_, _, since := nginxconf.FailsafeState(dir)
		addWarn("nginx is being built", fmt.Sprintf("another nginx is being built in %s, and the plugin has taken its module out of the configuration on disk for that build's nginx -t (since %s). "+
			"The nginx that runs keeps the module and the configuration it has loaded: protection is on. "+
			"Do not reload nginx now -- it would load the configuration without the module. "+
			"When the build is over the module and the full configuration are put back without your doing anything.",
			src, since.Format("2006-01-02 15:04:05")))
		return
	}
	active, reason, since := nginxconf.FailsafeState(dir)
	if !active {
		return // no marker: the module is wired
	}
	// Is the configuration on disk the degraded one?  Where the render failed
	// under the fail-safe, place-module has put files with nothing in them in
	// the place of the full ones, which nginx cannot load without the module.
	degraded := false
	if b, err := os.ReadFile(filepath.Join(dir, "http.inc")); err == nil {
		degraded = strings.Contains(string(b), "NATIVE FAIL-SAFE ACTIVE")
	}
	msg := fmt.Sprintf("the plugin's place-module fail-safe stripped the nginx module (marker written %s", since.Format("2006-01-02 15:04:05"))
	if reason != "" {
		msg += ", cause: " + reason
	}
	msg += ")."
	// Whether the nginx that runs is one that was running before that, and
	// has the module still.  This comes first: it is about what not to do,
	// whatever another line of the report asks for.
	switch after, at := moduleSinceFailsafe(dir, since); {
	case after == renderwatch.ModuleGone:
		msg += fmt.Sprintf(" nginx runs without it (last line without the module: %s): protection is off.", at.Local().Format("2006-01-02 15:04:05"))
	case strings.HasPrefix(reason, nginxconf.FailsafeOtherOpenSSL):
		// The one cause under which a restart can be what is needed: an nginx
		// that runs on that OpenSSL with the module of another one loaded,
		// which an unmask before 0.1.64 placed, dies at every HTTPS
		// connection.  One that was started before nginx was replaced runs on
		// the OpenSSL from before, and is well.  Its log lines are the same.
		msg += " If HTTPS connections fail now, the module that the running nginx has loaded is what fails them: RESTART NGINX. " +
			"If they work, that nginx runs without the module, or it was started on the OpenSSL from before and goes on protecting the sites: then do not reload or restart it before the cause is fixed."
	case after == renderwatch.ModuleKept:
		msg += fmt.Sprintf(" The nginx that is running still has the module loaded and goes on protecting the sites (its access log named the module at %s). "+
			"DO NOT RELOAD OR RESTART IT before the cause is fixed, even where another line here asks for it: it would load the configuration on disk, which is without the module.",
			at.Local().Format("2006-01-02 15:04:05"))
	case after == renderwatch.ModuleUnheard:
		msg += " No line of nginx's access log says yet whether the nginx that is running has the module still. If it was running with it before that, it has, and protects the sites until its next reload or restart: do neither before the cause is fixed."
	}
	if nginxconf.FailsafeInert(dir) {
		// nginx reads nothing of unmask at the http level either: the
		// nginx.conf of an nginx built from source without the include
		// lines, a build that came after them, or a build that cannot read
		// unmask's files at all (no realip module), which gets none.  Or it
		// reads them and refuses them with the module out as well: a size of
		// the map hash set by the host's own files behind http.inc.  The
		// marker says which.
		why := nginxconf.FailsafeInertWhy(dir)
		if why == "" {
			why = "nginx does not read unmask's http directory"
		}
		msg += " The configuration is rendered INERT (" + why + "): http.inc, server.inc and protect.inc hold nothing for nginx to act on or to refuse, so with that configuration the sites serve as they would without unmask, nothing is challenged, banned or rate-limited, and the admin UI answers on the daemon's own port only."
	} else if degraded {
		msg += " The configuration on disk is the DEGRADED one (without the module): an nginx that loads it starts and the admin UI is reachable, but nothing is challenged, banned or rate-limited."
	} else {
		msg += " The configuration could NOT be rendered without the module (`unmask render-nginx` failed), so its files were emptied: an nginx that loads them reads nothing of unmask's, the sites serve as they would without it, and the admin UI answers on the daemon's own port only. Run `unmask render-nginx` (its error says what is in the way) and `nginx -t`."
	}
	msg += " Fix the cause (an nginx the plugin has no module for: install a plugin build that has one, or build the module for it; a config error: fix it; an nginx built from source that was built again: see the `self-built nginx` check for the include lines it needs; an nginx built without --with-http_realip_module: build it with that option), then run `sh /usr/share/unmask/plugin/place-module.sh` or restart nginx (systemd runs it before each start): once `nginx -t` passes with the module wired, the marker clears and the full configuration is rendered."
	addErr("native module disabled (fail-safe)", msg)
}

// checkNginxStaleLibs warns when the running nginx still maps libraries that a
// package already replaced on disk -- the state in which `nginx -s reload` is
// not merely insufficient but harmful, because it forks fresh workers from a
// master that kept the unlinked mapping and those workers can segfault.
//
// Silent when there is nothing to report (an alarm, not a status line), and
// where no nginx runs.  One that runs and could not be looked into is said to
// be: silence would read as a clean install.  Only root reads the
// /proc/<pid>/maps of root's nginx, so that is every doctor root did not start
// -- the admin's and the assistant's among them.  Where root did and could not
// look either, it is a warning.
func checkNginxStaleLibs(addSkip, addWarn func(t, m string)) {
	paths, checked := staleNginxLibs()
	if !checked {
		if pid := nginxMasterPID(); pid != 0 {
			say, how := addSkip, "`sudo unmask doctor` looks."
			if droppedFromRoot != "" || os.Geteuid() == 0 {
				say, how = addWarn, "After a package upgrade, restart nginx rather than reload it."
			}
			say("nginx's loaded files", fmt.Sprintf(
				"not checked: what the running nginx has loaded (/proc/%d/maps) could not be looked into, "+
					"so a library that a package replaced since nginx started would not show here. %s", pid, how))
		}
		return
	}
	if len(paths) == 0 {
		return
	}
	restart := "Restart nginx"
	if cmd := serviceCommand("nginx", "restart"); cmd != "" {
		restart = "Run `" + cmd + "`"
	}
	addWarn("nginx running on outdated files", fmt.Sprintf(
		"the running nginx is still executing %d %s whose contents no longer match the file on disk, "+
			"or that could not be compared (%s) — a package upgrade replaced %s after nginx started. "+
			"`nginx -s reload` does NOT re-exec the master, so it keeps the stale mapping and every "+
			"worker forked from it inherits the same image; when a replaced library is one the C library "+
			"reloads at runtime, those workers segfault mid-response and clients see an empty reply. "+
			"%s — a reload will not clear this. "+
			"(A reinstall that wrote back identical bytes is not reported.)",
		len(paths), plural(len(paths), "file", "files"),
		staleNginxLibsList(paths), plural(len(paths), "it", "them"), restart))
}

// thenRestartUnmask continues a command line with this host's restart of the
// daemon, or says it in words where there is no command to name.
func thenRestartUnmask() string {
	if cmd := serviceCommand("unmask", "restart"); cmd != "" {
		return "  &&  " + cmd
	}
	return ", and restart unmask"
}

// checkHTTPSRedirectApplied warns when nginx.https_redirect is enabled but the
// rendered server.inc carries no 301 block — the operator turned the setting on
// and never re-rendered (or the render failed), so plaintext HTTP requests are
// still being challenged instead of redirected.  The same stale-render class as
// the bv_secret desync below, for the redirect option.  Silent when the option
// is off or nothing is rendered yet (fresh install — the render checks above
// already cover that).
func checkHTTPSRedirectApplied(s settings.Settings, addOK, addWarn func(t, m string)) {
	if !s.Nginx.HTTPSRedirect {
		return
	}
	dir := strings.TrimSpace(s.Nginx.OutputDir)
	if dir == "" {
		dir = "/var/lib/unmask/nginx"
	}
	b, err := os.ReadFile(filepath.Join(dir, "server.inc"))
	if err != nil {
		return
	}
	if strings.Contains(string(b), "return 301 https://") {
		addOK("https redirect", "enabled and present in the rendered server.inc")
		return
	}
	addWarn("https redirect", "nginx.https_redirect is enabled but the rendered server.inc has no 301 block — the render predates the setting. Run `unmask render-nginx`, then reload nginx; until then plaintext HTTP requests are still challenged instead of redirected.")
}

// httpsRedirectProbeURL is the plaintext-HTTP URL checkHTTPSRedirectHealthCheck
// probes as a health checker.  A package var so tests can override it.
var httpsRedirectProbeURL = "http://127.0.0.1:80/"

// checkHTTPSRedirectHealthCheck probes the plaintext HTTP port as a
// load-balancer health checker would — a GoogleHC user-agent, no
// X-Forwarded-Proto (health probes reach the backend directly, bypassing the
// LB proxy that would set it) — and warns if it gets a 301.  A 301 to a health
// check is a FAILED check: the LB marks the node unhealthy and drops it from
// rotation, so its traffic (and stats) go silent.  This is what stopped a
// node's recording before the load-balancer-health redirect exemption
// existed.  With that exemption on (the default) the probe is not redirected and
// this is silent; it fires only when the redirect is on and the exemption was
// turned off (or a custom config leaves the probe uncovered).  A 421 is the
// gateway's refusal of a hostname that is not on its list
// (gateway-server.inc), and as failed a check.  Best-effort: silent when the
// redirect is off or nginx is not reachable on the port.
func checkHTTPSRedirectHealthCheck(s settings.Settings, addOK, addWarn func(t, m string)) {
	if !s.Nginx.HTTPSRedirect {
		return
	}
	// GCP/AWS/k8s health probes hit the plaintext HTTP backend on :80; a
	// non-80 plaintext port is rare enough that a missed probe (silent) beats
	// parsing nginx -T for the listen port.  A package var so tests can point
	// it at an httptest server.
	req, err := http.NewRequest(http.MethodGet, httpsRedirectProbeURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "GoogleHC/1.0")
	// Hit a declared vhost when one exists so the probe reaches a server block
	// that includes server.inc (= carries the redirect); otherwise the default
	// server answers, which is still a valid signal for single-site installs.
	if len(s.Sites.Defined) > 0 {
		req.Host = s.Sites.Defined[0]
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		// Don't follow the redirect -- we want to observe the 301 itself.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return // nginx not listening on :80 here, or unreachable -- nothing to assert
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound {
		addWarn("https redirect health check", "a load-balancer health check (GoogleHC user-agent) on :80 is answered with a "+strconv.Itoa(resp.StatusCode)+" redirect — a health check that gets a 3xx is a FAILED check, so the load balancer will drop this node from rotation and its traffic (and stats) stop. Enable the \"Load-balancer health checks\" redirect exemption under Settings > Network (it is on by default), or point the LB health check at the HTTPS port.")
		return
	}
	if resp.StatusCode == http.StatusMisdirectedRequest {
		addWarn("https redirect health check", "a load-balancer health check (GoogleHC user-agent) on :80 that asks for \""+req.Host+"\" is refused with 421: the gateway answers only for the hostnames listed under Settings > Gateway, and a load balancer that gets this answer drops the node from rotation. Have the health check ask for a listed hostname, or for /unmask/healthz, which is answered whatever the Host (with a 503 while this daemon is down). A check that asks by address is let through by the \"Load-balancer health checks\" redirect exemption under Settings > Network (it is on by default).")
		return
	}
	addOK("https redirect health check", "a GoogleHC health check on :80 is not redirected (the load-balancer-health exemption is working)")
}

// checkMaskedSecrets names the secrets config.yml holds as the mask of an
// exported settings file (settings.MaskedSecrets).  Two kinds of them: those
// this host has a value for, which the daemon puts into the file when it reads
// it, so that what is left to report is a file it has not read or could not
// write; and those left, which somebody has to enter again.
func checkMaskedSecrets(masked []string, left []settings.MaskedSecret, addOK, addErr func(t, m string)) {
	if back := maskedBack(masked, left); len(back) > 0 {
		addErr("masked secrets", "config.yml is an exported settings file: it has ***REDACTED*** in place of "+strings.Join(back, ", ")+". "+
			"This host has the values, and unmask puts them into the file when it reads it (within seconds while it runs): start it, or see its log for why it could not write the file.")
	}
	off, idle := handlers.MaskedSecretsOff(left)
	if len(off) > 0 {
		addErr("masked secrets", "config.yml has ***REDACTED*** in place of values this host does not have, and what needs them is off: "+strings.Join(off, ", ")+". "+
			"Enter each again, in the admin or in config.yml.")
	}
	if len(idle) > 0 {
		addOK("masked secrets", "still ***REDACTED*** in config.yml, and nothing needs them now: "+strings.Join(idle, ", "))
	}
}

// checkBVSecret: the key the passes are signed with is set, and is not one
// anybody could guess.  The config is read as it is written first, because
// Load() fills in a key it leaves out: the one kept at sidecar, which every
// process shares, or, where that file cannot be read or written, one of each
// process's own, with which render-nginx and the daemon sign differently and
// every visitor loops on the challenge.  The advice is for the file the
// install has: a new one from config-init has none of its other settings.
func checkBVSecret(s settings.Settings, cfgPath, sidecar string, addOK, addWarn, addErr func(t, m string)) {
	file := cfgPath
	if file == "" {
		file = "config.yml"
	}
	setIt := "Set secret.bv_secret in " + file + " to a random string (`openssl rand -hex 24` prints one), then run `unmask render-nginx` and reload nginx at once: until nginx has the new key, a visitor who passes the challenge is challenged again."
	switch sec := s.Secret.BVSecret; {
	case !settings.RawBVSecretPresent(cfgPath):
		if kept, err := os.ReadFile(sidecar); err == nil && strings.TrimSpace(string(kept)) == sec {
			addOK("bv_secret", "not in "+file+"; the daemon and render-nginx share the key kept at "+sidecar)
			return
		}
		addErr("bv_secret", "not set in "+file+", and the key kept in its place at "+sidecar+" cannot be read or written -- the daemon and render-nginx then each make up one of their own, and every visitor loops on the challenge. "+setIt)
	case isDefaultSecret(sec):
		addErr("bv_secret", "still a sample value, with which anyone can sign a pass. "+setIt)
	case len(sec) < 16:
		addWarn("bv_secret", "too short (= recommend 16+ chars)")
	default:
		addOK("bv_secret", "set (length="+fmt.Sprint(len(sec))+")")
	}
}

// checkBVSecretSync compares the bv_secret baked into the rendered http.inc
// against the daemon's config.  A mismatch means the rendered nginx config is
// stale: the native plugin verifies the _bv cookie against http.inc's secret
// while the daemon signs with its config secret, so every _bv is rejected and
// the visitor loops on the challenge: the root cause of a past incident.
// A reload won't fix it (the module isn't reloaded either); it needs a
// re-render plus an nginx restart.  The daemon runs the same check at startup
// (main.go) so a deploy that forgets the restart surfaces in the log too.
func checkBVSecretSync(s settings.Settings, addOK, addWarn func(t, m string)) {
	if strings.TrimSpace(s.Secret.BVSecret) == "" {
		return // nothing to compare against
	}
	rendered := nginxconf.RenderedBVSecret(s.Nginx.OutputDir)
	if rendered == "" {
		return // not rendered (fresh install) or directive absent
	}
	if rendered == s.Secret.BVSecret {
		addOK("bv_secret sync", "rendered http.inc matches the daemon config")
		return
	}
	addWarn("bv_secret desync", "http.inc's unmask_bv_secret differs from the daemon config — the rendered nginx config is stale. Run `unmask render-nginx` and then RESTART nginx (a reload won't reload the module), otherwise the native plugin rejects every _bv the daemon issues and visitors loop on the challenge (the 2026-06-08 root cause).")
}

// renderedFileReadMax bounds what checkAdminSecretNotRendered reads per file:
// the render directory also holds the ban list, which grows with the bans.
const renderedFileReadMax = 64 << 20

// checkAdminSecretNotRendered: the admin key (secret.admin_secret) signs the
// admin's sessions and CSRF tokens, and what keeps it apart from bv_secret
// is that no nginx node holds it -- bv_secret is in every node's http.inc,
// and until 0.1.54 the session key derived from it, so one readable
// http.inc signed a superadmin session for every node.  Every file under
// nginx.output_dir is read; the key's value in any of them is an ERR, but
// for the daemon's own config.yml: the container renders into the directory
// it is in, and it is where the key belongs.  A copy the operator keeps of
// it (config.yml.bak) is left out as well while its owner alone can read it.
// The OK says where the key lives: config.yml, or the sidecar settings.Load
// keeps beside the runtime state.  Neither -- a key this process alone
// holds -- is a WARN, because every restart then signs every operator out.
func checkAdminSecretNotRendered(s settings.Settings, cfgPath string, addOK, addWarn, addErr func(t, m string)) {
	sec := strings.TrimSpace(s.Secret.AdminSecret)
	if sec == "" {
		return // nothing to look for (a Settings not from Load)
	}
	dir := s.Nginx.OutputDir
	if dir == "" {
		dir = "/var/lib/unmask/nginx"
	}
	files := 0
	found := ""
	cfg, _ := os.Stat(cfgPath)
	_ = filepath.WalkDir(dir, func(p string, d iofs.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() || info.Size() > renderedFileReadMax || os.SameFile(info, cfg) {
			return nil
		}
		if strings.HasPrefix(d.Name(), filepath.Base(cfgPath)) && info.Mode().Perm()&0o077 == 0 {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		files++
		if bytes.Contains(b, []byte(sec)) {
			found = p
		}
		return nil
	})
	if found != "" {
		addErr("admin_secret", "the admin key is written into "+found+" -- nginx must never hold it: whoever can read that file can sign an admin session. Rotate secret.admin_secret (every operator signs in again) and find what copied it there.")
		return
	}
	var where string
	switch {
	case settings.RawAdminSecretPresent(cfgPath):
		where = "config.yml"
	default:
		if _, err := os.Stat(settings.AdminSecretSidecarPath()); err != nil {
			addWarn("admin_secret", "not set in config.yml and no key is persisted at "+settings.AdminSecretSidecarPath()+" -- the daemon signs the admin's sessions with a key it alone holds, so every restart signs every operator out. Set secret.admin_secret (any random string) or make "+filepath.Dir(settings.AdminSecretSidecarPath())+" writable by the daemon.")
			return
		}
		where = "the sidecar " + settings.AdminSecretSidecarPath()
	}
	addOK("admin_secret", fmt.Sprintf("held by the daemon only (%s); absent from the %d rendered nginx files under %s", where, files, dir))
}

// checkRenderFreshness compares the freshly re-rendered conf (in freshDir,
// the doctor dry-run) against the live copy nginx loads (in outputDir).  A
// mismatch means config.yml has changed since the conf was last rendered --
// typically a hand-edit that skipped `render-nginx` -- so nginx is serving a
// stale conf and the config change is not in effect.  Compares http.inc +
// server.inc (the substantive native outputs); the daemon re-renders on every
// save, so a match is the normal state.
func checkRenderFreshness(freshDir, outputDir string, addWarn, addOK func(string, string)) {
	if outputDir == "" {
		return // output_dir unset already flagged elsewhere
	}
	var stale []string
	compared := 0
	for _, name := range []string{"http.inc", "server.inc"} {
		fresh, e1 := os.ReadFile(filepath.Join(freshDir, name))
		live, e2 := os.ReadFile(filepath.Join(outputDir, name))
		if e1 != nil || e2 != nil {
			continue // not rendered yet / not this mode -- nothing to compare
		}
		compared++
		// The rendered conf echoes its own output dir in a usage-example
		// comment, so a dry-run into a temp dir always differs on that line;
		// normalize the fresh copy's dir back to the live one before comparing.
		// The render id (rv=) hashes the files with that dir in them, so it
		// differs too, and no normalizing brings it back: it is left out.
		freshS := nginxconf.MaskRenderID(strings.ReplaceAll(stripRenderStamps(fresh), freshDir, outputDir))
		liveS := nginxconf.MaskRenderID(stripRenderStamps(live))
		if freshS != liveS {
			stale = append(stale, name+" ("+firstDifference(liveS, freshS)+")")
		}
	}
	switch {
	case compared == 0:
		// No live conf to compare (fresh install pre-render, or output_dir empty).
		// Silent: the render dry-run above already reports render health.
	case len(stale) > 0:
		addWarn("nginx render freshness", fmt.Sprintf(
			"%s in %s %s out of date with config.yml — a config change has not been applied to nginx. Run `unmask render-nginx` then reload nginx (the web UI does this automatically on save).",
			strings.Join(stale, "; "), outputDir, plural(len(stale), "is", "are")))
	default:
		addOK("nginx render freshness", "rendered conf matches config.yml")
	}
}

// checkBypassListFreshness: does the bypass list nginx's module reads as it
// runs hold what config.yml renders now?  The module's answer wins over the
// static geo in http.inc whenever it has a list, so a list the daemon could
// not write -- a full disk, a read-only file system, permissions -- keeps an
// older one in force while http.inc itself is fresh, and the render that
// failed to write it succeeded otherwise.  freshPath is the list doctor's own
// dry-run wrote; livePath the one the module reads ("" = it reads none).
//
// A published list that was turned off stays in the live one until nginx is
// reloaded (nginxconf/bypass_hold.go).  inUse says which do, and what the live
// list should say with them (nginxconf.BypassListInUse).
func checkBypassListFreshness(freshPath, livePath string, inUse func(cur []byte) ([]byte, []string), addWarn, addOK func(string, string)) {
	if freshPath == "" || livePath == "" {
		return
	}
	fresh, err := os.ReadFile(freshPath)
	if err != nil {
		return // the dry-run wrote none: nothing to compare
	}
	live, err := os.ReadFile(livePath)
	switch {
	case errors.Is(err, iofs.ErrNotExist):
		// No list: the module takes the ranges in http.inc, checked above.
		return
	case err != nil:
		addWarn("bypass list freshness", fmt.Sprintf("cannot read %s: %v", livePath, err))
		return
	}
	kept := ""
	if want, held := inUse(live); len(held) > 0 {
		fresh = want
		kept = "; no longer on, and kept in it until nginx has loaded the configuration without: " + strings.Join(held, ", ")
	}
	if bytes.Equal(live, fresh) {
		addOK("bypass list freshness", fmt.Sprintf("%s matches config.yml (%d entries)%s", livePath, bypassEntries(fresh), kept))
		return
	}
	addWarn("bypass list freshness", fmt.Sprintf(
		"%s is not what config.yml renders (%s; %d entries in it, %d rendered) — nginx's module decides who skips the challenge by this file as it runs, so the difference is in force: a range taken out of the settings may still be let through. The daemon writes it at every render, and its log says why it could not (\"bypass list for the module not written\"). Fix the cause, then run `unmask render-nginx` (no reload needed).",
		livePath, firstDifference(string(live), string(fresh)), bypassEntries(live), bypassEntries(fresh)))
}

// bypassEntries counts the addresses and ranges in a bypass list: its lines
// that are neither blank nor a comment.
func bypassEntries(b []byte) int {
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			n++
		}
	}
	return n
}

// firstDifference summarises how the live conf and a fresh render diverge, so
// the warning says WHAT changed rather than only that something did.  Without
// it an operator has no way to tell a real pending change from a check that
// rendered under different inputs -- which is how a false "stale" reading cost
// an afternoon of looking for a config edit nobody had made.
func firstDifference(live, fresh string) string {
	ll := strings.Split(live, "\n")
	fl := strings.Split(fresh, "\n")
	for i := 0; i < len(ll) && i < len(fl); i++ {
		if ll[i] != fl[i] {
			return fmt.Sprintf("first change at line %d: %s -> %s",
				i+1, truncLine(ll[i]), truncLine(fl[i]))
		}
	}
	// Identical up to the shorter one: the difference is purely length.
	return fmt.Sprintf("%d lines live vs %d rendered", len(ll), len(fl))
}

// truncLine keeps a sample line short enough for one terminal row, and marks
// an empty line so "-> " does not read as a truncation.
func truncLine(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(blank)"
	}
	if len(s) > 60 {
		return logsafe.Cut(s, 57) + "..."
	}
	return s
}

// stripRenderStamps removes the per-render generated_at / unmask_version
// header lines so two renders of the SAME config compare equal (those stamps
// change every render even when the substance is identical).
func stripRenderStamps(b []byte) string {
	lines := strings.Split(string(b), "\n")
	out := lines[:0]
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "#  generated_at:") || strings.HasPrefix(t, "#  unmask_version:") ||
			strings.HasPrefix(t, "# generated_at:") || strings.HasPrefix(t, "# unmask_version:") {
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// checkBansOnCDNEgress: automatic bans that sit on a CDN's origin-facing
// address (cdn package: CloudFront, Cloudflare, Fastly, the operator's own
// ranges).  Such an address is every customer of the CDN's -- a site behind
// it fetches its own images and scripts from there -- so the daemon leaves
// these bans out of nginx's file and its own check, and says here that it
// did; a scan that arrived through the CDN is not banned by address.
func checkBansOnCDNEgress(conn *db.DB, s settings.Settings, addOK, addWarn func(t, m string)) {
	if conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rows, err := conn.QueryContext(ctx,
		`SELECT ip, COALESCE(source,'') FROM unmask_ban
		  WHERE ip <> '' AND COALESCE(banned_by,'') = '' AND (expires_at = 0 OR expires_at > ?)`, time.Now().Unix())
	if err != nil {
		return
	}
	defer rows.Close()
	extra := cdn.ParsePrefixes(s.Nginx.CDNEgressExtra)
	byCDN := map[string]int{}
	total := 0
	for rows.Next() {
		var ip, source string
		if err := rows.Scan(&ip, &source); err != nil {
			return
		}
		if v, ok := cdn.Match(ip, extra); ok {
			byCDN[cdn.Name(v)]++
			total++
		}
	}
	if total == 0 {
		addOK("bans on CDN egress", "none of the active automatic bans sits on a CDN's origin-facing address")
		return
	}
	parts := make([]string, 0, len(byCDN))
	for name, n := range byCDN {
		parts = append(parts, fmt.Sprintf("%s %d", name, n))
	}
	sort.Strings(parts)
	if s.Nginx.CDNEgressBan {
		addWarn("bans on CDN egress", fmt.Sprintf("%d automatic ban(s) sit on a CDN's origin-facing address (%s) and are enforced, since settings > Network says to ban CDN egress; "+
			"a site behind that CDN fetches its images and scripts from the same address", total, strings.Join(parts, ", ")))
		return
	}
	addWarn("bans on CDN egress", fmt.Sprintf("%d automatic ban(s) sit on a CDN's origin-facing address (%s): left out of nginx's ban file and the daemon's check, "+
		"so the scans that placed them are not banned by address -- their requests still meet the honeypot's answer and the challenge. "+
		"Behind a CDN, trusted_lb_realip (settings > Network) makes the bans land on the visitor instead", total, strings.Join(parts, ", ")))
}

// checkBanFileWorkerRead: can nginx's worker -- nginx.conf's `user`, with
// its groups and any ACL on the path -- pass through every directory above
// the ban list and read it?  And the run-time bypass list beside it
// ($unmask_bypass_ip_rt): one the worker cannot read leaves the ranges in
// http.inc in force, which only a reload brings up to date.  Nothing to say
// without a list (none written yet) or without nginx on this host.
func checkBanFileWorkerRead(s settings.Settings, addOK, addWarn, addErr func(t, m string)) {
	checkWorkerReads("ban file worker read", s.Nginx.Honeypot.BanFilePath, "the ban list",
		"nginx enforces no ban", s, addOK, addWarn, addErr)
	checkWorkerReads("bypass list worker read", nginxconf.BypassRuntimePath(s.Nginx.Honeypot.BanFilePath), "the bypass list",
		"nginx goes by the ranges it loaded last, and a change waits for its next reload", s, addOK, addWarn, addErr)
}

// checkWorkerReads: the one check above, for the list at p.  so is what
// follows where the worker cannot read it.
func checkWorkerReads(label, p, list, so string, s settings.Settings, addOK, addWarn, addErr func(t, m string)) {
	if p == "" {
		return
	}
	if _, err := os.Stat(p); err != nil {
		return
	}
	v := banfile.Check(p, s.Nginx.ConfPath)
	switch {
	case errors.Is(v.Err, banfile.ErrNoNginx):
		return
	case v.Err != nil:
		addWarn(label, v.Err.Error()+" — cannot tell whether nginx's worker reads "+p)
	case v.OK:
		addOK(label, banfile.Describe(v, list))
	default:
		addErr(label, banfile.Describe(v, list)+", so "+so+". Fix: `"+strings.Join(banfile.FixCommands(v), "; ")+
			"` (the package sets this from 0.1.53-rc13 on); nginx reads the list again on the next request, no reload needed.")
	}
}

func writableDir(p string) error {
	if p == "" {
		return errors.New("path empty")
	}
	st, err := os.Stat(p)
	if err != nil {
		// Try the parent dir (= if a file path was passed in).
		parent := filepath.Dir(p)
		if pst, perr := os.Stat(parent); perr == nil && pst.IsDir() {
			return tryTouch(parent)
		}
		return err
	}
	if !st.IsDir() {
		return tryTouch(filepath.Dir(p))
	}
	return tryTouch(p)
}

func tryTouch(dir string) error {
	f, err := os.CreateTemp(dir, ".unmask-doctor-*")
	if err != nil {
		return fmt.Errorf("write check failed: %v", err)
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return nil
}

func isDefaultSecret(s string) bool {
	if s == "" {
		return true
	}
	for _, sample := range []string{"change_me", "CHANGE_ME", "default", "secret"} {
		if strings.EqualFold(s, sample) {
			return true
		}
	}
	return false
}

func printSummary(checks []doctorCheck) error {
	var ok, skip, warn, errCount int
	for _, c := range checks {
		fmt.Println(c.String())
		switch c.level {
		case "ok":
			ok++
		case "skip":
			skip++
		case "warn":
			warn++
		case "err":
			errCount++
		}
	}
	notChecked := ""
	if skip > 0 {
		notChecked = fmt.Sprintf(", %d not checked", skip)
	}
	fmt.Printf("\n%d ok, %d warn, %d err%s\n", ok, warn, errCount, notChecked)
	if errCount > 0 {
		return fmt.Errorf("doctor: %d errors", errCount)
	}
	return nil
}

// checkMMDBPath inspects one mmdb file and reports vendor / build / age.
// Empty path is a no-op (= caller has filtered already).
// fileOwnerUID returns the owning uid of path (false when it cannot stat or
// the platform stat carries no uid — doctor is linux-first, so this is rare).
func fileOwnerUID(path string) (uint32, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return sys.Uid, true
}

func checkMMDBPath(title, path string,
	addOK, addWarn, addErr func(t, m string)) {
	if path == "" {
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			addWarn(title, path+" missing — run `unmask install-ipgeo` to fetch DB-IP Lite")
		} else {
			addErr(title, err.Error())
		}
		return
	}
	_ = st
	info, ierr := ipgeo.InspectMMDB(path)
	if ierr != nil {
		// File exists but not valid mmdb (= corrupt or wrong format).
		addErr(title, path+" exists but is not a valid mmdb: "+ierr.Error())
		return
	}
	msg := path
	if info.Vendor != "" {
		msg += " (" + info.Vendor
		if info.DatabaseType != "" {
			msg += " · " + info.DatabaseType
		}
		msg += ")"
	}
	if !info.BuildTime.IsZero() {
		// DB-IP publishes a monthly edition dated the first of the month, so
		// the current month's is current however many days old; past 35
		// days a refresh was missed.  Said as an edition, not an age: "10
		// days old" read as stale to the assistant.
		ageDays := int(time.Since(info.BuildTime).Hours() / 24)
		msg += fmt.Sprintf(" · build %s", info.BuildTime.Format("2006-01-02"))
		if ageDays > 35 {
			addWarn(title, msg+fmt.Sprintf(" (%d days old) — stale; DB-IP publishes a monthly edition; run `unmask install-ipgeo` (cron)", ageDays))
			return
		}
		msg += " (the current monthly edition)"
	}
	addOK(title, msg)
}

// checkGeoRules validates that every Nginx.Geo.Rules entry uses an ISO
// 3166-1 alpha-2 code from the master list.  Unknown codes silently
// neutralize the rule (LookupRule never matches), so we surface them as
// WARN with a fix hint.
func checkGeoRules(s settings.Settings,
	addOK, addWarn func(t, m string)) {
	rules := s.Nginx.Geo.Rules
	if len(rules) == 0 {
		return
	}
	var unknown []string
	for _, r := range rules {
		if !ipgeo.IsValidCountry(r.Country) {
			unknown = append(unknown, r.Country)
		}
	}
	if len(unknown) > 0 {
		addWarn("Geo rules", fmt.Sprintf("unknown country code(s): %s — these rules are silently inactive", strings.Join(unknown, ", ")))
		return
	}
	addOK("Geo rules", fmt.Sprintf("%d rule(s), all country codes valid", len(rules)))
}

// checkDBAgainstMemory: the database's live bytes against the memory this
// process may use.  Reads that walk the whole table -- the seven-day
// collateral of a fingerprint ban, a raw stats scan, the prune's own passes
// -- pull the table through the page cache.  While the live database fits in
// memory that is a one-off cost; past it every such read goes to disk and
// evicts whatever else the box was keeping there.  Two incidents came out of
// this shape: a 35 GB file whose prune transactions locked every writer
// (2026-09-08), and a node that died of memory and swap exhaustion while a
// seven-day scan was running (2026-09-15).  Neither database was doing
// anything wrong; both were large for their box and nothing said so.
func checkDBAgainstMemory(s settings.Settings, conn *db.DB, addOK, addWarn func(t, m string)) {
	if conn.Driver != db.DriverSQLite {
		return // a server database has its own memory, and its own tuning
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sp, err := conn.Space(ctx)
	if err != nil {
		addWarn("DB size against memory", fmt.Sprintf("could not measure the database (%v)", err))
		return
	}
	mem := db.SQLiteMemPlanFor(s.DB).MemLimit
	warn, msg := dbMemoryVerdict(sp.LiveBytes, sp.FileBytes, mem)
	if warn {
		addWarn("DB size against memory", msg)
	} else {
		addOK("DB size against memory", msg)
	}
}

// dbMemoryShare is the fraction of the box's memory past which a whole-table
// read can no longer be served from cache.  Half is deliberately early: at
// that point a scan still completes, it just starts costing disk and taking
// the cache with it, which is when retention is worth shortening rather than
// after the box is in trouble.
const dbMemoryShare = 2

func dbMemoryVerdict(live, file, mem int64) (warn bool, msg string) {
	if mem <= 0 {
		return false, fmt.Sprintf("%s in use (memory limit unknown)", humanBytesCLI(live))
	}
	pct := float64(live) * 100 / float64(mem)
	size := fmt.Sprintf("%s in use of %s on disk, against %s of memory (%.0f%%)",
		humanBytesCLI(live), humanBytesCLI(file), humanBytesCLI(mem), pct)
	if live*int64(dbMemoryShare) <= mem {
		return false, size
	}
	return true, size + " — a read that walks the whole table (a seven-day scan, a 30-day stats card) " +
		"cannot be served from cache here: it goes to disk and evicts what else the box was caching. " +
		"Shorten events_retention_days on the retention tab, or give the host more memory"
}

// checkGatewaySample: a container gateway still carrying the published
// sample's defaults.  The compose file on the download page is a
// demonstration -- it proxies to a bundled example app and answers for
// localhost -- and an override file is what makes it a deployment.  Bring
// the stack up without that override and the gateway runs, answers its
// health check and serves the challenge page, so nothing looks wrong; only
// the site is missing (2026-09-13, fifteen hours).  The nginx container
// writes what its environment carries into the shared run directory, which
// is what this reads.
func checkGatewaySample(addOK, addWarn func(t, m string)) {
	st := handlers.GatewayNginxStatus()
	if len(st) == 0 {
		return // not a container gateway (or no shared run directory)
	}
	warn, msg := gatewaySampleVerdict(st)
	if warn {
		addWarn("gateway container config", msg)
	} else {
		addOK("gateway container config", msg)
	}
}

// sampleUpstreamHost is the service name the published compose file gives its
// demonstration backend.  A deployment points the gateway at its own origin.
const sampleUpstreamHost = "app"

func gatewaySampleVerdict(st map[string]string) (warn bool, msg string) {
	up := strings.TrimSpace(st["upstream_env"])
	name := strings.TrimSpace(st["server_name_env"])
	var bad []string
	if h := upstreamHost(up); h == sampleUpstreamHost {
		bad = append(bad, "the upstream is the sample's bundled example app ("+up+")")
	}
	if name == "localhost" {
		bad = append(bad, "it answers for localhost only, so every other name is refused")
	}
	if len(bad) == 0 {
		detail := "upstream " + up
		if up == "" {
			detail = "upstream from the Gateway tab"
		}
		if name != "" {
			detail += ", answering for " + name
		}
		return false, detail
	}
	return true, strings.Join(bad, "; ") +
		" — this is the published compose sample's configuration. Bring the stack up with your override file as well " +
		"(docker compose -f docker-compose.yml -f <your override>.yml up -d), or set the upstream and hostname on the Gateway tab"
}

// upstreamHost pulls the host out of an upstream value (scheme optional,
// port optional) without importing a URL parser for a value that may not be
// a URL at all.
func upstreamHost(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if _, rest, ok := strings.Cut(v, "://"); ok {
		v = rest
	}
	v, _, _ = strings.Cut(v, "/")
	if h, _, ok := strings.Cut(v, ":"); ok {
		return h
	}
	return v
}

// namedRescueWarnPerDay: past this many requests a day passed on a crawler's
// name alone, the claim is being used and doctor says so.  A genuine
// link-preview or search fetcher stays far below it.
const namedRescueWarnPerDay = 200

// checkNamedRescue: how much the last day let through on a crawler's name
// alone (unmask_crawler_named_hourly, the access-log reader's hourly count).
// A name is free to claim, and this is the one place outside the UA-filter
// tab that says how much is being claimed, and by which names.
func checkNamedRescue(conn *db.DB, addOK, addWarn func(t, m string)) {
	const title = "name-only crawler rescue"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	since := time.Now().Unix()/3600 - 24
	rows, err := conn.QueryContext(ctx,
		`SELECT crawler, SUM(cnt) AS n FROM unmask_crawler_named_hourly WHERE bucket_hour >= ? GROUP BY crawler ORDER BY n DESC`, since)
	if err != nil {
		addWarn(title, "could not read unmask_crawler_named_hourly: "+err.Error())
		return
	}
	defer rows.Close()
	total := 0
	var top []string
	for rows.Next() {
		var crawler string
		var n int
		if err := rows.Scan(&crawler, &n); err != nil {
			continue
		}
		total += n
		if len(top) < 3 {
			top = append(top, fmt.Sprintf("%s %d", crawler, n))
		}
	}
	if total == 0 {
		addOK(title, "no request in the last 24h passed on a crawler's name alone")
		return
	}
	msg := fmt.Sprintf("%d request(s) in the last 24h passed on a crawler's name alone (%s)", total, strings.Join(top, ", "))
	if total >= namedRescueWarnPerDay {
		addWarn(title, msg+" -- the name is free to claim; the UA-filter tab's Detail dialog shows which crawler and from how many addresses, and can set it to normal checks or stop it")
		return
	}
	addOK(title, msg)
}

// checkRestingAxes: the country filter and the ASN filter do nothing without
// the database each goes by (nginxconf.RestingAxes).  An operator who set one
// up believes it is in force, so it is said by the filter's name, beside the
// line on the file.  Nothing on a filter that has neither a rule nor a default
// action.
//
// The configuration on disk has a word in it (nginxconf.LeftOut): one written
// without a filter whose database looks fine, and one that has the rules yet
// of a database that went since.
//
// The custom rules with a condition on the country or on the network go by the
// same databases, and have a line of their own.
func checkRestingAxes(s settings.Settings, addOK, addWarn func(t, m string)) {
	missing := nginxconf.RestingAxes(s)
	left, known := nginxconf.LeftOut(nginxconf.LiveOutputDir(s))
	for _, a := range []struct {
		title, what, key string
		inUse            bool
		missing, left    error
	}{
		{"country filter", "the country rules, their rate limits and the default action", "ipgeo.mmdb_path", s.Nginx.Geo.InUse(), missing.Country, left.Country},
		{"ASN filter", "the ASN presets and rules, their rate limits and the default action", "ipgeo.mmdb_asn_path", s.Nginx.Asn.InUse(), missing.ASN, left.ASN},
	} {
		switch {
		case !a.inUse:
		case a.missing != nil && known && a.left == nil:
			addWarn(a.title, fmt.Sprintf("about to rest: the database it goes by cannot be used (%v), and %s are left out of nginx's configuration the next time it is written -- run `unmask install-ipgeo`, or set %s to a database (the Network tab)", a.missing, a.what, a.key))
		case a.missing != nil:
			addWarn(a.title, fmt.Sprintf("at rest: %s are left out of nginx's configuration and apply to nobody, because the database they go by cannot be used (%v) -- run `unmask install-ipgeo`, or set %s to a database (the Network tab)", a.what, a.missing, a.key))
		case a.left != nil:
			addWarn(a.title, fmt.Sprintf("at rest: nginx's configuration was written without %s, and they apply to nobody (%v).  The daemon writes it again within a minute of the database being back; if this stays, the file is damaged -- run `unmask install-ipgeo`, or set %s to another database (the Network tab)", a.what, a.left, a.key))
		default:
			addOK(a.title, "has a database to go by")
		}
	}
	byCountry, byNetwork := s.Nginx.CustomRulesGoBy()
	for _, a := range []struct {
		what, key     string
		inUse         bool
		missing, left error
	}{
		{"on the country", "ipgeo.mmdb_path", byCountry, missing.RulesCountry, left.RulesCountry},
		{"on the network (an AS number, a hosting company)", "ipgeo.mmdb_asn_path", byNetwork, missing.RulesASN, left.RulesASN},
	} {
		const title = "custom rules"
		switch {
		case !a.inUse:
		case a.missing != nil && known && a.left == nil:
			addWarn(title, fmt.Sprintf("the ones with a condition %s are about to hold for nobody: the database they go by cannot be used (%v), and nginx's configuration is written without its networks the next time -- run `unmask install-ipgeo`, or set %s to a database (the Network tab)", a.what, a.missing, a.key))
		case a.missing != nil:
			addWarn(title, fmt.Sprintf("the ones with a condition %s hold for nobody, because the database they go by cannot be used (%v) -- run `unmask install-ipgeo`, or set %s to a database (the Network tab)", a.what, a.missing, a.key))
		case a.left != nil:
			addWarn(title, fmt.Sprintf("the ones with a condition %s hold for nobody: nginx's configuration was written without their networks (%v).  The daemon writes it again within a minute of the database being back; if this stays, the file is damaged -- run `unmask install-ipgeo`, or set %s to another database (the Network tab)", a.what, a.left, a.key))
		default:
			addOK(title, fmt.Sprintf("the ones with a condition %s have a database to go by", a.what))
		}
	}
}

// checkPreviewVerify: whether the social networks' link-preview fetchers are
// verified by the network they call from (nginxconf/previewverify.go), which
// is what keeps a country or ASN rule from stopping them -- the fetchers are
// named crawlers calling from abroad, and a rule written against the world's
// scrapers takes them down with them.
func checkPreviewVerify(s settings.Settings, addOK, addWarn func(t, m string)) {
	const title = "link-preview fetchers"
	live := nginxconf.PreviewVerifiedPatterns(s.Nginx)
	if len(live) == 0 {
		addOK(title, "none passed on its name (the social-preview group is not white); nothing to verify")
		return
	}
	var names []string
	for _, f := range nginxconf.PreviewFetchers {
		if _, ok := live[f.Pattern]; ok {
			names = append(names, f.Pattern+" ("+f.ASNList()+")")
		}
	}
	who := strings.Join(names, ", ")
	// A filter at rest stops nobody (checkRestingAxes says so).
	n, rest := s.Nginx, nginxconf.RestingAxes(s)
	if rest.Country != nil {
		n.Geo = settings.GeoConfig{}
	}
	if rest.ASN != nil {
		n.Asn = settings.AsnConfig{}
	}
	if !nginxconf.NetAxisConfigured(n) {
		addOK(title, who+" pass on their name; no country or ASN rule is in force that could stop them")
		return
	}
	if err := ipgeo.ASNDBUsable(s.IPGeo.MMDBASNPath); err != nil {
		addWarn(title, fmt.Sprintf("%s cannot be verified by their network: the ASN mmdb (ipgeo.mmdb_asn_path) cannot be used (%v), so the country rules challenge them like any named crawler and shared links lose their previews -- set the ASN mmdb on the Network tab", who, err))
		return
	}
	addOK(title, who+" are verified by name and calling network (ASN mmdb) and exempt from the country / ASN rules")
}

// checkLogFeed: whether nginx's access log is received, where something that is
// on takes its bans from it (handlers.LogFeedNeeds): the setting may be off,
// and the daemon runs on when it could not open the socket.  daemonReads is
// false for a daemon that is down or has no database: no line is read then
// either, and the two checks before this one say why.
func checkLogFeed(s settings.Settings, daemonReads bool, addOK, addWarn func(t, m string)) {
	const title = "access-log feed"
	needs := handlers.LogFeedNeeds(s)
	stopped := " On, and stopped without it: " + strings.Join(needs, "; ") + "."
	if len(needs) == 0 {
		stopped = " Nothing that is on takes its bans from it."
	}
	if !s.NginxLog.On() {
		say := addWarn
		if len(needs) == 0 {
			say = addOK
		}
		say(title, "nginx's access log is not received: it is switched off (Settings -> Log management; nginx_log in config.yml)."+stopped)
		return
	}
	if !daemonReads {
		return
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: s.NginxLog.SocketPath, Net: "unixgram"})
	if err == nil {
		_ = c.Close()
		return // received; checkLogSocketShare has the rest
	}
	if errors.Is(err, os.ErrPermission) {
		return // not for this user to say
	}
	addWarn(title, fmt.Sprintf("nginx's access log is not received: nobody reads %s (%v). The daemon's log has the cause, from its start; fix it and restart unmask.%s", s.NginxLog.SocketPath, err, stopped))
}

// checkLogSocketShare: whether the access-log socket nginx's worker writes
// into is shared with it by group (0660, the worker's group) or open to
// every local user (0666), which lets any local process write lines into
// the daemon's counts.  Nothing to say when the daemon is not running (no
// socket) or the receiver is off.
func checkLogSocketShare(s settings.Settings, addOK, addWarn func(t, m string)) {
	p := s.NginxLog.SocketPath
	if !s.NginxLog.Enabled || p == "" {
		return
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return
	}
	perm := st.Mode().Perm()
	group := ""
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		group = strconv.Itoa(int(sys.Gid))
		if g, err := user.LookupGroupId(group); err == nil {
			group = g.Name
		}
	}
	if perm&0o002 != 0 {
		addWarn("access-log socket", fmt.Sprintf("%s is mode %#o: every local process can write lines into the daemon's counts. Set nginx_log.socket_group to the group nginx's worker runs as (the daemon must be a member of it -- the service unit adds it as a supplementary group) and restart unmask; the socket is then 0660, shared by group.", p, perm))
		return
	}
	addOK("access-log socket", fmt.Sprintf("%s is mode %#o, group %s", p, perm, group))
}
