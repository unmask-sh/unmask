// Web UI: /admin/settings/* — edit the nginx section of config.yml (and more)
// from the web.
//
// Only "runtime" values are editable. Bootstrap (= db / secret / listen) is not
// exposed to the web (= no form is rendered).
//
// Save flow:
//  1. receive POST → form parse → overlay onto a temporary Settings
//  2. validate (= regex compile / duplicates / empty values)
//  3. settings.Save() does the atomic write
//  4. nginxconf.Render() refreshes nginx-rendered*.conf immediately
//  5. update Handler.Settings (= in-memory copy) by mutex swap
//  6. redirect to dashboard (= banner asks the user to run "nginx -s reload")
package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	netmail "net/mail"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang"
	"github.com/unmask-sh/unmask/admin/internal/advisor"
	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/crawlerverify"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/mail"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/privacypass"
	"github.com/unmask-sh/unmask/admin/internal/relay"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// osStat: a var so tests can override it. Real implementation is os.Stat.
var osStat = os.Stat

// humanSize: format a byte size as KB / MB / GB.
func humanSize(n int64) string {
	const k = 1024
	switch {
	case n >= k*k*k:
		return fmt.Sprintf("%.1f GB", float64(n)/(k*k*k))
	case n >= k*k:
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	case n >= k:
		return fmt.Sprintf("%.1f KB", float64(n)/k)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// settingsMu serializes settings writers (the read-modify-publish sequences in
// mutateSettings, which every handler that writes config.yml goes through,
// and updateSettingsInMemory) so concurrent saves don't interleave.  Readers
// don't take it: they Load the atomic pointer via Handler.cfg() and get a
// race-free, consistent snapshot.
var settingsMu sync.Mutex

// errSettingsAnswered is returned by a mutateSettings callback that has
// already answered the request (the flash and redirect, or the JSON error)
// so the caller returns without saying anything more.  Nothing was saved.
var errSettingsAnswered = errors.New("settings: the mutator answered the request")

// mutateSettings is the one write path for config.yml.  Under settingsMu it
// loads the file, runs fn on the result, saves it and publishes the saved
// copy as the live settings, then hands that copy back for the caller to
// render or hot-swap from.  The load and the save used to run outside the
// lock in most handlers (the lock guarded only the publish), so two writers
// that overlapped -- the hub's token write-back and an operator's save, or
// two operators -- each saved their own copy of what they had read, and the
// one that saved first lost its change.
//
// The file's own lock (settings.Mutate) is held for the whole of it too:
// settingsMu serializes this process's writers, the file lock those of
// another -- the CLI's upgrade-review, which loads, changes and saves under
// the same lock.  With the lock inside Save only, as it was, the CLI could
// write between this load and this save, and its change was lost.
//
// fn returning an error saves nothing, and the error comes back as it was
// given, so a caller can tell its own (errSettingsAnswered, a "nothing to
// do") from a load or save failure, which carry a "load: " / "save: "
// prefix.  fn runs under the locks: it must not call UpdateSettings or
// mutateSettings again (a deadlock), and it should not wait on the network.
func (h *Handler) mutateSettings(fn func(*settings.Settings) error) (settings.Settings, error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	cur, err := settings.MutateOver(h.ConfigPath, *h.cfg(), fn)
	if err != nil {
		return cur, err
	}
	// cur is this call's own copy and nothing else holds its address, so the
	// pointer published here is never written to afterwards; the caller gets
	// a further copy.
	h.settingsPtr.Store(&cur)
	// The file is this save's now: the config watch does not read it back.
	h.noteConfigWritten()
	h.keepSecrets(cur)
	return cur, nil
}

// patternHasControl: does this path pattern carry a line break or another
// control character?  The renderer drops them from a map key (nginxQuote), so
// such a pattern would not break the config; it would be saved as typed
// and render as a different expression, matching paths the operator did
// not name.  Refused here, by name, as the UA and JA4 lists refuse theirs.
// (The quote and the backslash those lists also refuse in a regex are not
// refused for a path: the renderer escapes both since 0.1.53.)
func patternHasControl(p string) bool {
	return strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// AdminSettingsIndex: GET {base}/admin/settings/{tab}/ — renders the tabbed UI.
//
// The "tab" path segment selects one of network / search-bots / ja4-verdicts /
// sites; bare /admin/settings/ (no segment) lands on the overview tab.
// A "saved" query shows a banner telling the user to run "nginx -s reload".
func (h *Handler) AdminSettingsIndex(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	tab := r.PathValue("tab")
	switch {
	case settingsTabs[tab]:
		// ok
	case tab == "search-bots" || tab == "challenge-targets":
		tab = "ua-filter"
	default:
		// no / unknown tab -> the overview landing page.
		tab = "top"
	}

	// Advanced-gated tabs: when the master switch is off they're hidden from the
	// nav, so a direct URL hit lands the operator on the About tab (where the
	// master toggle lives) instead of an inert-looking form.
	if (tab == "web-bot-auth" || tab == "privacy-pass") && !h.snapshotSettings().Nginx.AdvancedEnabled {
		http.Redirect(w, r, h.cfg().Server.BasePath+"/admin/settings/about/", http.StatusSeeOther)
		return
	}

	// The page is built and rendered off the connection, within a budget
	// under the server's write timeout, and written whole: a render that
	// outran the timeout (the ASN counts, under load, before they were
	// kept) reached the browser as half a page -- the top, no save button,
	// no error.  Past the budget the operator gets an error that says so,
	// and the build goes on in the background for the next request.
	type rendered struct {
		header http.Header
		body   []byte
		err    error
	}
	done := make(chan rendered, 1)
	// The test hook is read here, on the request's goroutine, not inside the
	// render goroutine: a render abandoned past the budget keeps running after
	// the handler has returned, and a test that then resets the hook would
	// race with it.
	hook := settingsRenderHook
	settingsRenderPending.Add(1)
	go func() {
		out := rendered{header: http.Header{}}
		defer settingsRenderPending.Done()
		defer func() {
			if rec := recover(); rec != nil {
				out.err = fmt.Errorf("panic: %v", rec)
				log.Printf("settings render: PANIC recovered: %v\n%s", rec, debug.Stack())
			}
			done <- out
		}()
		hw := headerWriter{header: out.header}
		// The version these settings are at, for every form on the page to
		// carry (_base): a save from it after another one landed is merged,
		// not applied over it (settings_base.go).  Taken before the page's
		// values: some tabs count events for seconds after reading theirs, and
		// a save that landed meanwhile gave the older values the newer version.
		base := h.rememberSettingsBase(h.snapshotSettings())
		data := h.settingsViewData(hw, r, tab)
		data["SettingsBase"] = base
		if hook != nil {
			hook()
		}
		// The retention tab's compaction card shows a run in full; the top
		// bar's small sign of it (partial_vacuum.html) would only repeat it
		// there.
		if tab == "retention" {
			data["VacuumNotice"] = (*VacuumView)(nil)
		}
		h.addMeToData(r, data)
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, "settings.html", data); err != nil {
			out.err = err
			return
		}
		out.body = buf.Bytes()
	}()
	select {
	case out := <-done:
		if out.err != nil {
			log.Printf("settings render: %v", out.err)
			http.Error(w, "settings render error", http.StatusInternalServerError)
			return
		}
		for k, vs := range out.header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(out.body)
	case <-time.After(settingsRenderBudget):
		log.Printf("settings render: the %s tab took longer than %s to build; the page was not sent (the build goes on for the next request)", tab, settingsRenderBudget)
		lang := i18n.Resolve(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>unmask</title></head><body style=\"font-family:sans-serif;margin:2rem\"><p>%s</p></body></html>\n",
			template.HTMLEscapeString(i18n.T(lang, "err.settings_render_timeout")))
	}
}

// settingsRenderBudget is how long AdminSettingsIndex waits for the page:
// under the server's 60 s write timeout, with room to send it.
var settingsRenderBudget = 45 * time.Second

// settingsRenderPending counts the page builds still running, the abandoned
// ones included: a test that resets the hook or the budget waits for it, so
// no build outlives the test that started it.
var settingsRenderPending sync.WaitGroup

// settingsRenderHook runs in a settings page build, once the page's values are
// read; nil but in a test (a slow build, a save that lands during one).
var settingsRenderHook func()

// headerWriter is the ResponseWriter the page build writes its headers to
// (the flash cookies it clears), off the connection; the body is never
// written through it.
type headerWriter struct{ header http.Header }

func (w headerWriter) Header() http.Header         { return w.header }
func (w headerWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w headerWriter) WriteHeader(int)             {}

// heldMarks names the protections that came with an update and wait for the
// operator's review, by "category/id": their box is ticked and they are not in
// force, which only the overview page said.
func heldMarks(s settings.Settings) map[string]bool {
	out := map[string]bool{}
	for _, p := range nginxconf.HeldEnforcementPresets(s) {
		out[p.Category+"/"+p.ID] = true
	}
	return out
}

// settingsViewData: passes the per-tab data needed by the template.
// Takes w so flash cookies can be cleared (= readFlash drops them via Set-Cookie).
func (h *Handler) settingsViewData(w http.ResponseWriter, r *http.Request, tab string) map[string]any {
	full := h.snapshotSettings()
	// A rejected save leaves a draft of the rule-list rows the operator typed;
	// render those (over this local copy only, never saved) so the error page
	// shows their input, not the last-saved list.  Consumed once -- readFlash
	// deletes it -- so a later plain visit is unaffected.  The tab name is the
	// section name for every tab that carries rule-lists.
	var netDraft netDraftView
	if _, ok := ruleListRegistry[tab]; ok {
		if raw := draftFromFlash(readFlash(w, r, h.cfg().Server.BasePath, netListDraftFlash)); raw != "" {
			netDraft = overlaySectionDraft(&full, tab, raw)
		}
	}
	cur := full.Nginx
	// A country's row shows the action it is applied with: a word that is none,
	// in a config.yml written by hand, is one that inherits.
	cur.Geo.Rules = append([]settings.GeoRule(nil), cur.Geo.Rules...)
	for i := range cur.Geo.Rules {
		cur.Geo.Rules[i].Action = settings.NetActionWord(cur.Geo.Rules[i].Action)
	}
	seenVer := cur.SeenVersion
	// Operator's cookie TZ -- the `Format("...MST")` strings inside this view
	// (mtime / oldest event / oldest cookie minute) shift to it.  Falls back
	// to time.UTC when the cookie is empty / invalid.
	loc := resolveLocation(r)

	// The crawler card: each upstream group with its crawlers, how each is
	// set, and the vendor-range badges (ua_upstream_view.go).
	upstream := buildUpstreamView(cur)
	h.fillNamedRescue(r.Context(), &upstream)
	fillPreviewVerify(&upstream, h.snapshotSettings())
	fillRangeGate(&upstream, cur)

	// JA4 verdicts: same shape
	disabledV := toSet(cur.JA4Verdicts.DisabledPresets)
	ja4Groups := make([]map[string]any, 0, len(nginxconf.JA4VerdictGroups))
	for _, g := range nginxconf.JA4VerdictGroups {
		isNew := nginxconf.PresetIsNew(seenVer, g.AddedIn)
		enabled := !disabledV[g.ID]
		ja4Groups = append(ja4Groups, map[string]any{
			"ID":        g.ID,
			"Label":     g.Label,
			"Rules":     g.Rules,
			"Enabled":   enabled,
			"AddedIn":   g.AddedIn,
			"UpdatedIn": g.UpdatedIn,
			"IsNew":     isNew,
		})
	}
	// extra verdicts: row-UI struct slice (= same shape as UA filter + verdict column).
	ja4ExtraRules := pairJA4Rules(
		cur.JA4Verdicts.Extra,
		cur.JA4Verdicts.ExtraTitle,
		cur.JA4Verdicts.ExtraDisabled,
		cur.JA4Verdicts.ExtraCreatedAt,
		cur.JA4Verdicts.ExtraUpdatedAt,
	)

	// challenge target groups: same shape
	disabledTgt := toSet(cur.ChallengeTargets.DisabledPresets)
	tgtGroups := make([]map[string]any, 0, len(nginxconf.ChallengeTargetGroups))
	for _, g := range nginxconf.ChallengeTargetGroups {
		isNew := nginxconf.PresetIsNew(seenVer, g.AddedIn)
		enabled := !disabledTgt[g.ID]
		tgtGroups = append(tgtGroups, map[string]any{
			"ID":        g.ID,
			"Label":     g.Label,
			"Patterns":  g.Patterns,
			"Mode":      presetMode(g.Patterns),
			"Enabled":   enabled,
			"AddedIn":   g.AddedIn,
			"UpdatedIn": g.UpdatedIn,
			"IsNew":     isNew,
		})
	}

	// honeypot preset groups: same shape as search-bots etc.
	disabledHP := toSet(cur.Honeypot.DisabledPresets)
	honeypotGroups := make([]map[string]any, 0, len(nginxconf.HoneypotPresetGroups))
	for _, g := range nginxconf.HoneypotPresetGroups {
		isNew := nginxconf.PresetIsNew(seenVer, g.AddedIn)
		enabled := !disabledHP[g.ID]
		honeypotGroups = append(honeypotGroups, map[string]any{
			"ID":        g.ID,
			"Label":     g.Label,
			"Patterns":  g.Patterns,
			"Mode":      presetMode(g.Patterns),
			"Enabled":   enabled,
			"AddedIn":   g.AddedIn,
			"UpdatedIn": g.UpdatedIn,
			"IsNew":     isNew,
		})
	}

	// bypass paths preset groups: allowlist-path preset.
	//
	// Checked = the effective state (per-preset DefaultOn + the operator's
	// recorded deviations), via the shared EffectiveBypassPathPresets so the
	// UI shows exactly what the renderer acts on.  A
	// NEW preset (added after the operator's last save) renders unchecked and
	// inert regardless of its default; its default applies from the first
	// save after review.
	enabledBPath := nginxconf.EffectiveBypassPathPresets(cur.BypassPaths.EnabledPresets, cur.BypassPaths.DisabledPresets)
	bypassPathGroups := make([]map[string]any, 0, len(nginxconf.BypassPathPresetGroups))
	for _, g := range nginxconf.BypassPathPresetGroups {
		isNew := nginxconf.PresetIsNew(seenVer, g.AddedIn)
		enabled := enabledBPath[g.ID]
		pats := make([]string, 0, len(g.Rules))
		for _, r := range g.Rules {
			pats = append(pats, r.Pattern)
		}
		bypassPathGroups = append(bypassPathGroups, map[string]any{
			"ID":        g.ID,
			"Label":     g.Label,
			"Rules":     g.Rules,
			"Patterns":  pats,
			"Mode":      presetMode(pats),
			"Enabled":   enabled,
			"AddedIn":   g.AddedIn,
			"UpdatedIn": g.UpdatedIn,
			"IsNew":     isNew,
			"DefaultOn": g.DefaultOn,
			// SafeMethodsOnly: the group passes GET / HEAD / OPTIONS only.
			"SafeMethodsOnly": g.SafeMethodsOnly,
		})
	}

	// HTTPS-redirect exemption presets.  Checked = the effective state
	// (per-preset DefaultOn + deviations).  A missing exemption is the
	// dangerous state, so default-on exemptions apply on upgrade (a 301'd
	// health check drops the node from the LB).
	enabledRE := nginxconf.EffectiveRedirectExemptPresets(cur.HTTPSRedirectExempt.EnabledPresets, cur.HTTPSRedirectExempt.DisabledPresets)
	redirectExemptGroups := make([]map[string]any, 0, len(nginxconf.RedirectExemptPresetGroups))
	for _, g := range nginxconf.RedirectExemptPresetGroups {
		redirectExemptGroups = append(redirectExemptGroups, map[string]any{
			"ID":        g.ID,
			"Label":     g.Label,
			"MatchType": g.MatchType,
			"Enabled":   enabledRE[g.ID],
			"DefaultOn": g.DefaultOn,
			"AddedIn":   g.AddedIn,
			"UpdatedIn": g.UpdatedIn,
			"IsNew":     nginxconf.PresetIsNew(seenVer, g.AddedIn),
		})
	}
	redirectExemptRules := make([]map[string]any, 0, len(cur.HTTPSRedirectExempt.Rules))
	for _, rl := range cur.HTTPSRedirectExempt.Rules {
		mt := rl.Type
		if mt != nginxconf.RedirectExemptMatchUA {
			mt = nginxconf.RedirectExemptMatchPath
		}
		redirectExemptRules = append(redirectExemptRules, map[string]any{
			"Type":      mt,
			"Pattern":   rl.Pattern,
			"Title":     rl.Title,
			"Disabled":  rl.Disabled,
			"CreatedAt": rl.CreatedAt,
			"UpdatedAt": rl.UpdatedAt,
		})
	}

	// protected paths preset groups: protected-path preset (= unmask / common-admin).
	// Opt-in: only IDs in EnabledPresets render as checked.  Turning a preset
	// on inserts a CAPTCHA before admin login, so default OFF is the safe
	// choice -- operators must opt in explicitly.
	enabledPP := toSet(cur.ProtectedPaths.EnabledPresets)
	protectedPresetGroups := make([]map[string]any, 0, len(nginxconf.ProtectedPathPresetGroups))
	for _, g := range nginxconf.ProtectedPathPresetGroups {
		isNew := nginxconf.PresetIsNew(seenVer, g.AddedIn)
		enabled := enabledPP[g.ID]
		// The preset's dropdown shows the operator's pin, or "" for "follow the
		// tab default" -- which is what a shipped preset carries.
		mode := ""
		if m, ok := cur.ProtectedPaths.PresetMode[g.ID]; ok && nginxconf.IsValidProtectedMode(m) {
			mode = m
		}
		pats := make([]string, 0, len(g.Rules))
		for _, r := range g.Rules {
			pats = append(pats, r.Pattern)
		}
		protectedPresetGroups = append(protectedPresetGroups, map[string]any{
			"ID":        g.ID,
			"Label":     g.Label,
			"Rules":     g.Rules,
			"Patterns":  pats,
			"PatMode":   presetMode(pats),
			"Enabled":   enabled,
			"AddedIn":   g.AddedIn,
			"UpdatedIn": g.UpdatedIn,
			"IsNew":     isNew,
			"Mode":      mode,
		})
	}

	// AdminCaptchaGate: the "unmask itself" protected-path preset puts a CAPTCHA
	// in front of /unmask/admin/ -- it is on, and its mode, its own or the tab's
	// default, ends in one -- so switching to a domain-locked 3rd party CAPTCHA
	// can lock the operator out when the admin host is not in the provider's
	// allowed-domains list.  Drives the captcha-tab warning banner.
	adminCaptchaGate := enabledPP["unmask"] && nginxconf.ModeEndsInCaptcha(
		nginxconf.ResolveProtectedMode(cur.ProtectedPaths.PresetMode["unmask"], cur.ProtectedPaths))

	// bypass IP preset groups: enabled/disabled for official IP ranges + creationTime + count.
	// EnabledPresets is an opt-in list; a group is on when its ID appears in the set.
	enabledBP := toSet(cur.BypassIPEnabledPresets)
	// Auto-derived presets (autobypass.go): shown checked with a badge naming
	// the crawlers whose UA-pass justified them, so the row explains itself.
	// An excluded row shows its own badge -- an unchecked box with a recorded
	// reason reads differently from one nobody ever touched.
	autoBP := nginxconf.AutoBypassPresetIDs(cur)
	excludedBP := toSet(cur.BypassIPAutoExcluded)
	listStates := bypassListStates(full)
	bypassPresetGroups := make([]map[string]any, 0, len(nginxconf.BypassIPGroups))
	for i := range nginxconf.BypassIPGroups {
		g := &nginxconf.BypassIPGroups[i]
		isNew := nginxconf.PresetIsNew(seenVer, g.AddedIn)
		enabled := enabledBP[g.ID]
		ts := g.CreationTime().Unix()
		if ts < 0 {
			ts = 0
		}
		autoNames := make([]string, 0, len(autoBP[g.ID]))
		for _, pat := range autoBP[g.ID] {
			autoNames = append(autoNames, classify.CrawlerNameFromPattern(pat))
		}
		bypassPresetGroups = append(bypassPresetGroups, map[string]any{
			"ID":           g.ID,
			"Label":        g.Label,
			"Source":       g.Source,
			"Enabled":      enabled,
			"AutoEnabled":  len(autoNames) > 0 || listStates[g.ID].Auto,
			"AutoNames":    strings.Join(autoNames, ", "),
			"AutoExcluded": excludedBP[g.ID],
			"State":        listStates[g.ID],
			"AddedIn":      g.AddedIn,
			"UpdatedIn":    g.UpdatedIn,
			"IsNew":        isNew,
			"PrefixCount":  g.PrefixCount(),
			"CreationTime": ts,
		})
	}

	// Web Bot Auth operator presets: checkbox rows (checked = the host is in the
	// allowlist) + the allowlist entries that aren't a preset (custom rows).
	// AllowedOperators stays the source of truth; presets just populate it.
	wbaPresetHosts := map[string]bool{}
	wbaPresets := make([]map[string]any, 0, len(settings.WebBotAuthOperatorPresets))
	for _, p := range settings.WebBotAuthOperatorPresets {
		wbaPresetHosts[strings.ToLower(p.Host)] = true
		checked := false
		for _, op := range cur.WebBotAuth.AllowedOperators {
			if strings.EqualFold(strings.TrimSpace(op), p.Host) {
				checked = true
				break
			}
		}
		wbaPresets = append(wbaPresets, map[string]any{
			"Host": p.Host, "Label": p.Label, "Since": p.Since, "Checked": checked,
		})
	}
	wbaCustom := make([]string, 0, len(cur.WebBotAuth.AllowedOperators))
	for _, op := range cur.WebBotAuth.AllowedOperators {
		if !wbaPresetHosts[strings.ToLower(strings.TrimSpace(op))] {
			wbaCustom = append(wbaCustom, op)
		}
	}

	// Privacy Pass issuer presets: checkbox rows (checked = the preset ID is in
	// EnabledIssuerPresets).  Custom issuers render separately from .PrivacyPass.
	ppEnabled := toSet(cur.PrivacyPass.EnabledIssuerPresets)
	ppPresets := make([]map[string]any, 0, len(settings.PrivacyPassIssuerPresets))
	for _, p := range settings.PrivacyPassIssuerPresets {
		ppPresets = append(ppPresets, map[string]any{
			"ID": p.ID, "Label": p.Label, "IssuerName": p.IssuerName,
			"Since": p.Since, "KeyCount": len(p.SnapshotKeys), "Checked": ppEnabled[p.ID],
		})
	}

	ipgeoCur := h.snapshotSettings().IPGeo

	// Sites tab: the acceptance config + the ghost report (= sites observed in
	// the last 30 days that are not in Sites.Defined).  Computed only for that
	// tab so other settings pages don't pay for the query.
	sitesConfig := h.snapshotSettings().Sites
	hostsConfig := h.snapshotSettings().Hosts
	hostDisabled := map[string]bool{}
	for _, d := range hostsConfig.Disabled {
		hostDisabled[d] = true
	}
	var siteGhosts []GhostSite
	var hostInventory []dashboard.HostInfo
	var sitesTimedOut bool
	if tab == "sites" && !settingsOutlineLite(r) {
		// 10s, not 3s: ghostSites + HostInventory both count over
		// unmask_event, and on a large DB the old 3s budget expired -- the
		// template then gated out the host table / ghost list as a false "none
		// observed".  Share one budget across both (sequential) and flag a
		// timeout so the template can warn instead of lying about empty data.
		gctx, gcancel := context.WithTimeout(r.Context(), 10*time.Second)
		siteGhosts = h.ghostSites(gctx, 24*30)
		if h.DB != nil {
			hostInventory, _ = dashboard.HostInventory(gctx, h.DB)
		}
		sitesTimedOut = gctx.Err() != nil
		gcancel()
		// Ensure every disabled host is listed (= re-enablable) even if it has
		// no events left — otherwise it would be unreachable from the UI.
		present := map[string]bool{}
		for _, hi := range hostInventory {
			present[hi.HostID] = true
		}
		for _, d := range hostsConfig.Disabled {
			if !present[d] {
				hostInventory = append(hostInventory, dashboard.HostInfo{HostID: d})
			}
		}
	}

	// Retention tab: surface the current size of the data the retention
	// knobs will prune.  Cheap (= a few COUNT(*) / MIN() queries) but only
	// needed when this tab is being viewed, so gate the work on `tab`.
	var retentionView retentionStatsView
	if (tab == "retention" || tab == "performance") && !settingsOutlineLite(r) {
		// 10s, not 3s: COUNT(*)/MIN() over unmask_event is a full table scan, and
		// on a large sqlite DB (millions of rows -- web1-us hit 2.1M / 1.9GB) the
		// 3s budget expired, so retentionStats returned zeros and the template
		// gated out the WHOLE "current size" line -- row count, oldest, AND the
		// os.Stat DB size.  The DB-size line is now rendered independently of the
		// row count below, so a slow COUNT no longer hides the (cheap) file size.
		rctx, rcancel := context.WithTimeout(r.Context(), 10*time.Second)
		retentionView = h.retentionStats(rctx, resolveLocation(r))
		rcancel()
	}
	// Retention tab: the compaction card (vacuum.go) -- what a run would give
	// back and need, and the last run.
	var vacuumCard VacuumCard
	if tab == "retention" && !settingsOutlineLite(r) {
		role := ""
		if pay := SessionFromContext(r); pay != nil {
			role = pay.Role
		}
		vctx, vcancel := context.WithTimeout(r.Context(), 10*time.Second)
		vacuumCard = h.vacuumCard(vctx, role, i18n.Resolve(r))
		vcancel()
	}

	// Scope picker (= theme / challenge tabs): one form, one save button,
	// scope=<host> selects which BrandingValues / ChallengeValues record the
	// form reads + writes.  Empty / "default" means cur.Branding.Default +
	// cur.Challenge.Default.  An unknown host (= operator just typed it in
	// the "+ Add new host" prompt) seeds from Default so the new entry can be
	// saved with one click of [Save] -- the entry only gets created when the
	// form is actually submitted to /admin/settings/branding/site/save?site=
	// or /admin/settings/challenge/site/save?site=.
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	if scope == "default" {
		scope = ""
	}
	// Normalize exactly like the save handler does (lowercase, port stripped,
	// trailing dot dropped).  The scope picker's "add a host" prompt sends
	// whatever the operator typed, so "CodeZine.jp" or "codezine.jp:443" used
	// to render a page whose scope string could never match the key the save
	// wrote -- the form looked empty on return and a second save landed on a
	// different row than the first.
	if scope != "" {
		if n := normalizeSite(scope); n != "" && n != defaultSite {
			scope = n
		}
	}
	snap := h.snapshotSettings()
	scopeBranding := snap.Branding.Default
	scopeChallenge := snap.Challenge.Default
	// ownBranding: the record whose own logo file the logo control shows and
	// removes.  blankChallenge: what a field left blank comes to at this
	// scope -- the built-in value at the Default scope, Default's at a
	// site's -- for the placeholders.
	ownBranding := snap.Branding.Default
	blankChallenge := settings.ChallengeValues{}
	scopeIsSite := false
	if scope != "" {
		scopeIsSite = true
		// A site's form shows what the site gets: its record laid over
		// Default (settings.Shown), not the record -- which holds only what
		// the site set, so that every other field read as the built-in
		// value and a save of the form as shown stored that for the site.
		scopeBranding = snap.Branding.Shown(scope)
		scopeChallenge = snap.Challenge.Shown(scope)
		ownBranding = snap.Branding.Sites[scope]
		blankChallenge = snap.Challenge.Default
	}
	// The host whose own logo and pages the appearance tab shows.  None for
	// Default, and for a scope that is no address ("*.example.com"): the
	// site-scoped routes would answer it with a 404.
	previewSite := ""
	if scopeIsSite && testSiteHostRE.MatchString(scope) {
		previewSite = scope
	}
	// Sorted union of every host that has appeared anywhere in the config or
	// the dashboard's site picker.  Feeds both the scope picker (theme +
	// challenge tabs) and the per-row Site dropdowns on bypass / protected /
	// honeypot URLs / rate-limit zones, so the operator sees the same set
	// of suggestions across the settings page.  Sources:
	//   - Branding.Sites / Challenge.Sites keys (= already-configured per-
	//     site scalars)
	//   - per-row Site column on bypass / protected / honeypot URLs / zones
	//     (= sites the operator already typed somewhere else on this page)
	//   - observedSitesFilteredForPicker (= hosts the dashboard has seen
	//     traffic for, so a brand-new site that just started serving still
	//     shows up before the operator has typed it anywhere)
	scopeHostSet := map[string]bool{}
	for h := range snap.Branding.Sites {
		scopeHostSet[h] = true
	}
	for h := range snap.Challenge.Sites {
		scopeHostSet[h] = true
	}
	for _, p := range snap.Nginx.BypassPaths.Paths {
		if p.Site != "" {
			scopeHostSet[p.Site] = true
		}
	}
	for _, p := range snap.Nginx.ProtectedPaths.Paths {
		if p.Site != "" {
			scopeHostSet[p.Site] = true
		}
	}
	for _, u := range snap.Nginx.Honeypot.URLs {
		if u.Site != "" {
			scopeHostSet[u.Site] = true
		}
	}
	for _, z := range snap.RateLimit.Zones {
		if z.Site != "" {
			scopeHostSet[z.Site] = true
		}
	}
	for _, h := range h.observedSitesFilteredForPicker(r, h.cfg().Sites) {
		if h != "" {
			scopeHostSet[h] = true
		}
	}
	// Operator-declared sites (= Settings.Sites.Defined).  These are the
	// hosts the operator explicitly listed on the Sites tab and they should
	// stay visible in the scope picker even when no traffic has hit them
	// yet -- otherwise a brand new vhost the operator just declared would
	// not show up as a candidate until the first request lands.
	for _, host := range h.cfg().Sites.ActiveDefined() {
		if host != "" {
			scopeHostSet[host] = true
		}
	}
	// The scope currently being edited.  A host typed into the picker's "add"
	// prompt exists in none of the sources above until something about it is
	// saved, so without this the <select> had no matching <option> and fell
	// back to displaying "Default" -- while the banner beside it announced the
	// new host and the form edited that host's record.  An operator reading
	// the pulldown would believe they were editing Default, or re-pick from
	// the list and silently land on a different site.
	if scopeIsSite {
		scopeHostSet[scope] = true
	}
	scopeHosts := make([]string, 0, len(scopeHostSet))
	for h := range scopeHostSet {
		scopeHosts = append(scopeHosts, h)
	}
	sort.Strings(scopeHosts)

	staleAutoChrome, staleAutoChromeSrc := settings.AutoChromeBaseline()
	staleAutoFF, staleAutoFFSrc := settings.AutoFirefoxBaseline()

	return map[string]any{
		"Lang":                i18n.Resolve(r),
		"TZ":                  resolveTZ(r),
		"BasePath":            h.cfg().Server.BasePath,
		"Version":             h.Version,
		"VersionStatus":       h.versionStatus(),
		"VersionCheckEnabled": h.cfg().VersionCheckURLResolved() != "",
		"FeedSyncEnabled":     !h.cfg().Nginx.SyncDisabled,
		"ConfigPath":          h.ConfigPath,
		// Self host id (= identifies which machine in a shared DB / aggregated dashboard).
		// SelfHostID: resolved value (= config value → os.Hostname → "default", in priority order).
		// ConfiguredHostID: raw value from config.yml. Empty means the hostname fallback was used.
		"SelfHostID":       h.HostID,
		"ConfiguredHostID": h.cfg().Server.HostID,
		// OSHostname: the raw os.Hostname() — shown next to the "use the OS
		// hostname" radio so the operator sees what that option resolves to,
		// even while a custom id is configured.
		"OSHostname": func() string {
			n, _ := os.Hostname()
			if n == "" {
				return "default"
			}
			return n
		}(),
		// listen mode (= TCP / unix socket). Distinguished by the "unix:" prefix on bind.
		"ListenMode":     listenModeOf(h.cfg().Server),
		"ListenBind":     h.cfg().Server.Bind,
		"ListenPort":     h.cfg().Server.Port,
		"ListenSockPath": defStr(socketPathOf(h.cfg().Server), settings.DefaultListenSocket),
		"ListenSockMode": defStr(h.cfg().Server.SocketMode, "0660"),
		// Keep empty when unset (do NOT default to "nginx"): an empty value lets
		// the daemon auto-detect the web server's group at listen time, so
		// forcing "nginx" into the field would pin it and break apache hosts.
		"ListenSockGroup":         h.cfg().Server.SocketGroup,
		"EventsRetentionDays":     h.cfg().EventsRetentionDays,
		"AuditLogRetentionDays":   h.cfg().AuditLogRetentionDays,
		"NoticeRetentionDays":     h.cfg().NoticeRetentionDays,
		"AskHistoryRetentionDays": h.cfg().AskHistoryRetentionDays,
		"EventsBatchSize":         h.cfg().EventsBatchSize,
		"EventsBatchIntervalMs":   h.cfg().EventsBatchIntervalMs,
		"EventsDropped":           events.GlobalFlusherDropped(),
		"NginxLogEnabled":         h.cfg().NginxLog.Enabled,
		"LogFeed":                 h.logFeedView(i18n.Resolve(r)),
		"Retention":               retentionView,
		"VacuumCard":              vacuumCard,
		// Container gateway (settings > Gateway).  The tab exists only while
		// a gateway is configured; the certificate probe dials the gateway's
		// :443 and is done only when that tab is open.
		"Gateway":       h.cfg().Gateway,
		"GatewayActive": h.cfg().Gateway.Active(),
		"GatewayCerts": func() []gatewayCertEntryView {
			if !h.cfg().Gateway.Active() {
				return nil
			}
			return gatewayCertViews(h.cfg().Gateway, nginxOutDir(*h.cfg()), tab == "gateway")
		}(),
		"GatewayListenHTTP":  h.cfg().Gateway.ListenHTTP(),
		"GatewayListenHTTPS": h.cfg().Gateway.ListenHTTPS(),
		"GatewayHostsAll":    h.cfg().Gateway.HostnamesAll(),
		"GatewayHostnames":   gatewayHostnamesText(h.cfg().Gateway),
		"GatewayListWaits":   nginxconf.GatewayListWaits(*h.cfg()),
		"GatewayUncovered":   strings.Join(h.cfg().Gateway.UncoveredWarn(), " "),
		// This page came through the gateway, and so under a name its list
		// decides on, and not by the daemon's own port.
		"GatewayVia": r.Header.Get("X-Unmask-Local-Port") != "",
		"GatewayRefused": func() []nginxlog.RefusedName {
			if tab != "gateway" {
				return nil
			}
			return gatewayRefusedNames(h.cfg().Gateway, h.NginxLog.RefusedNames())
		}(),
		"GatewayLBs": func() []nginxconf.LBIPRange {
			if !h.cfg().Gateway.Active() {
				return nil
			}
			return nginxconf.EffectiveLBs(h.cfg().Nginx)
		}(),
		"GatewayNginx": func() map[string]string {
			if tab != "gateway" {
				return nil
			}
			return GatewayNginxStatus()
		}(),
		"GatewayACMEChoice": func() string {
			switch h.cfg().Gateway.ACMEDirectoryResolved() {
			case settings.ACMEDirectoryLetsEncrypt:
				return "production"
			case settings.ACMEDirectoryLetsEncryptStaging:
				return "staging"
			}
			return "custom"
		}(),
		"Tab":        tab,
		"TabHelpKey": tabHelpKey(tab),
		"Saved":      r.URL.Query().Get("saved") != "",
		// DeletedSite: the host whose per-site record a delete just dropped;
		// the banner names it in place of the generic "saved".  Only when the
		// redirect named one -- normalizeSite turns "" into the default site.
		"DeletedSite": deletedSiteParam(r),
		// SavedReload: whether the just-saved section ends up in the
		// rendered http.inc.  Drives the post-save banner copy: true =
		// "needs nginx -s reload on native mode"; false = "applies
		// immediately on every mode" (= admin-only sections).
		// SavedReload is driven purely by the conf diff the save handler
		// computed (= reload=1 appended iff the rendered nginx conf changed).
		// No per-section static list -- the deterministic renderer means any
		// conf-affecting field, in any section, flips this automatically.
		"SavedReload": r.URL.Query().Get("reload") == "1",
		// SavedRestart: a listen-side change (Server.*) was saved; it takes effect
		// only on `systemctl restart unmask` (serve reads these at start, not on
		// reload).  Independent of SavedReload -- a TCP<->socket switch needs both.
		"SavedRestart": r.URL.Query().Get("restart") == "1",
		// CredentialCleared: the stored credential the save just dropped
		// because its destination changed ("smtp_password" / "ai_api_key");
		// the banner asks for the new one.  Empty on every other save.
		"CredentialCleared": r.URL.Query().Get("credential_cleared"),
		"Error":             readFlash(w, r, h.cfg().Server.BasePath, "err"),
		"Cur":               cur,
		"AIAdvisor":         maskedAIAdvisor(h.snapshotSettings().AIAdvisor),
		"AIModelPresets":    advisor.ModelPresets(),
		// Where the prices and default efforts come from, and as of when.
		"AICatalog": aicatalog.Active(),
		// The list fetched last time, when it is the saved provider's: the
		// picker opens on it instead of the presets.
		"AIModelCache": h.loadModelCache(),
		// what an empty model means per provider (the picker's first option)
		"AIModelDefaults": map[string]string{
			"anthropic": settings.AIAdvisorConfig{Provider: "anthropic"}.ResolvedModel(),
			"openai":    settings.AIAdvisorConfig{Provider: "openai"}.ResolvedModel(),
			"ollama":    settings.AIAdvisorConfig{Provider: "ollama"}.ResolvedModel(),
		},
		// After a rejected save, open exactly the rows the operator added or
		// changed (matched by value), so they land on the input they were
		// fixing while the already-saved rows stay confirmed.  nil on a normal
		// load, so nothing auto-opens.
		"SecFocusSet": netDraft.Focus,
		// Locate the validation failure so the field's rows highlight the exact
		// one and print the message beside it.  ErrValue "" = the whole field
		// is at fault (a self-lockout owns no single row).
		"SecErrField": netDraft.ErrField,
		"SecErrValue": netDraft.ErrValue,
		"SecErrMsg":   netDraft.ErrMsg,
		"Global":      h.snapshotSettings().Global,
		// Monitor mode is stored on the challenge record but presented on the
		// operating-mode tab, so the template needs it alongside Global.
		"ObserveOnly": h.snapshotSettings().Challenge.Default.IsObserveOnly(),
		// Shipped current-Chrome-major baseline shown as the placeholder for the
		// stale-browser tier's optional override field.
		"StaleBrowserBaseline":     settings.DefaultCurrentChromeMajor,
		"StaleBrowserFFBaseline":   settings.DefaultCurrentFirefoxMajor,
		"StaleBrowserLagDefault":   settings.DefaultStaleBrowserLag,
		"StaleBrowserLagDefaultFF": settings.DefaultStaleBrowserLagFirefox, // judged per family; equal to Chromium's today by coincidence
		// Automatic-baseline rows: the value the tier would use with no manual
		// override, its origin (hub / builtin), when the last hub pull
		// happened (operator cookie TZ), and the exempt ESR majors.
		"StaleAutoChrome":    staleAutoChrome,
		"StaleAutoChromeSrc": staleAutoChromeSrc,
		"StaleAutoFF":        staleAutoFF,
		"StaleAutoFFSrc":     staleAutoFFSrc,
		"StaleHubFetchedAt": func() string {
			if hub, ok := settings.HubBrowserBaselines(); ok && !hub.FetchedAt.IsZero() {
				return hub.FetchedAt.In(loc).Format("2006-01-02 15:04")
			}
			return ""
		}(),
		"StaleESRList": func() string {
			var parts []string
			for _, m := range h.snapshotSettings().Global.FirefoxESRMajors() {
				parts = append(parts, strconv.Itoa(m))
			}
			return strings.Join(parts, ", ")
		}(),
		"IPGeoMMDBPath":        ipgeoCur.MMDBPath,
		"IPGeoMMDBASNPath":     ipgeoCur.MMDBASNPath,
		"AxisDB":               axisDBViewOf(tab, full, i18n.Resolve(r)),
		"AsnProviders":         h.asnProviderView(cur.Asn),
		"AsnCustomRules":       asnCustomRuleView(cur.Asn),
		"CloudHerds":           h.cloudHerdList(i18n.Resolve(r)),
		"AsnDefaultRate":       cur.Asn.DefaultRatePerMin,
		"AsnDefaultRuleAction": cur.Asn.ResolvedDefaultRuleAction(), // what a blank row action inherits
		"GeoDefaultRuleAction": cur.Geo.ResolvedDefaultRuleAction(),
		"GeoDefaultRate":       cur.Geo.DefaultRatePerMin,
		// The custom rules with their day's hit count and last hit (in
		// memory since the daemon started: CustomRuleHitsSince).
		"CustomRules":         h.customRuleViews(cur.CustomRules, i18n.Resolve(r)),
		"CustomRuleHitsSince": h.customRuleHitsSince(),
		"CustomRuleDraft": func() *customRuleView {
			draft := customRuleDraft(r.URL.Query(), i18n.Resolve(r), h.customRuleRateDefault(i18n.Resolve(r)))
			if draft != nil {
				draft.Rests = h.customRuleRests(i18n.Resolve(r))(draft.CustomRule)
			}
			return draft
		}(),
		"CustomRuleBlank": customRuleBlank(i18n.Resolve(r), h.customRuleRateDefault(i18n.Resolve(r))),
		// What an UNSET chain picker acts as: protected paths / the ja4 default
		// chain fall back to the rate-limit default chmode; surfaced so the
		// "(unset)" option can show the value it resolves to.
		"RateDefaultChMode": h.snapshotSettings().RateLimit.Default.ResolvedChallengeMode(),
		// What "inherit" resolves to on the ja4-verdicts and honeypot tabs: the
		// tab's own default, or the install's default chain while that is unset
		// -- the resolvers the serve path uses, so a row that pins nothing says
		// the chain it will run.
		"JA4DefaultActionLabel":      h.snapshotSettings().JA4DefaultChain(),
		"HoneypotDefaultActionLabel": h.snapshotSettings().HoneypotDefaultChain(),
		// The country and ASN axes: exempt paths, and the databases they go by.
		"GeoExemptRows":      bypassPathRows(cur.Geo.ExemptPaths), // country-axis exempt paths (RSS etc.)
		"AsnExemptRows":      bypassPathRows(cur.Asn.ExemptPaths), // ASN-axis exempt paths (RSS etc.)
		"IPGeoASNLoaded":     h.IPGeo != nil && h.IPGeo.ASNLoaded(),
		"IPGeoAutoUpdate":    ipgeoCur.AutoUpdate,
		"IPGeoAutoUpdateASN": ipgeoCur.AutoUpdateASN,
		"IPGeoRelayOff":      ipgeoCur.RelayListOff,
		"IPGeoRelay":         relayStatus(),
		// Custom-path candidates exclude files under /var/lib/unmask/ipgeo/
		// (= that directory belongs to the dbip radio; surfacing the same
		// file under "custom" would confuse the operator).
		"IPGeoCommonGeo": scanIPGeoPaths(ipgeoCommonGeoPaths, h.cfg().IPGeo.MMDBPath, "/var/lib/unmask/ipgeo/", loc),
		"IPGeoCommonASN": scanIPGeoPaths(ipgeoCommonASNPaths, h.cfg().IPGeo.MMDBASNPath, "/var/lib/unmask/ipgeo/", loc),
		// IPGeoMode / IPGeoASNMode: which radio is currently active.
		//   "dbip"   -> saved path matches DefaultMMDBPath / DefaultASNPath
		//   "custom" -> a non-default path
		//   "none"   -> empty (ASN only; country always has a value)
		"IPGeoMode":       ipgeoMode(h.cfg().IPGeo.MMDBPath, ipgeo.DefaultMMDBPath, false),
		"IPGeoASNMode":    ipgeoMode(h.cfg().IPGeo.MMDBASNPath, ipgeo.DefaultASNPath, true),
		"IPGeoDefault":    ipgeo.DefaultMMDBPath,
		"IPGeoASNDefault": ipgeo.DefaultASNPath,
		// Roaming: how many networks one _bv pass cookie stays valid on, and the
		// active new-IP rebind mode (strict / asn / any) for the radio group.
		// ASNDBLoaded drives the "asn mode but no ASN db -> behaves like any" note.
		"RoamingCap":    h.cfg().Rebind.MaxEntriesResolved(),
		"RoamingCapRaw": h.cfg().Rebind.MaxEntries,
		"RoamingMode":   h.cfg().Rebind.RebindMode(),
		"ASNDBLoaded":   h.IPGeo != nil && h.IPGeo.ASNLoaded(),
		// Active-row metadata for the in-line vendor / build / size badges.
		"IPGeoActiveInfo": func() IPGeoPathInfo {
			info, _ := buildIPGeoPathInfo(h.cfg().IPGeo.MMDBPath, loc)
			return info
		}(),
		"IPGeoASNActiveInfo": func() IPGeoPathInfo {
			info, _ := buildIPGeoPathInfo(h.cfg().IPGeo.MMDBASNPath, loc)
			return info
		}(),
		"LBPresets":       buildLBPresetView(cur),
		"LBExtras":        buildLBExtraView(cur),
		"LBRealIP":        cur.TrustedLBRealIP,
		"LBRealIPHost":    nginxconf.HostDeclaresRealIPHeader(*h.cfg()),
		"CDNEgress":       buildCDNEgressView(cur),
		"SearchBotsRules": pairRules(cur.SearchBots.Extra, cur.SearchBots.ExtraTitle, cur.SearchBots.ExtraDisabled, cur.SearchBots.ExtraCreatedAt, cur.SearchBots.ExtraUpdatedAt, nil),
		"Upstream":        upstream,
		"JA4Groups":       ja4Groups,
		"Held":            heldMarks(full),
		"StopsHeld":       nameSome(i18n.Resolve(r), nginxconf.StopsAwaitingReview(full.Nginx)),
		"DenyWaits":       denyWaitsKey(tab, full),
		"JA4Rules":        ja4ExtraRules,
		"JA4Verdicts":     cur.JA4Verdicts,
		"JA4PresetAction": cur.JA4Verdicts.PresetAction,
		"JA4ExtraAction":  padToLen(cur.JA4Verdicts.ExtraAction, len(cur.JA4Verdicts.Extra)),
		"ChallengeGroups": tgtGroups,
		"ChallengeRules":  pairRules(cur.ChallengeTargets.Extra, cur.ChallengeTargets.ExtraTitle, cur.ChallengeTargets.ExtraDisabled, cur.ChallengeTargets.ExtraCreatedAt, cur.ChallengeTargets.ExtraUpdatedAt, cur.ChallengeTargets.ExtraAction),
		// What "inherit" resolves to, so a row that pins nothing still says
		// which chain it will run rather than just "inherit".
		"ChallengeDefaultActionLabel": h.resolvedUABlacklistAction(),
		// What an UNSET black-list picker falls back to.  The live refresh
		// needs it to answer "unset" without a round-trip, and the picker's
		// own label needs it to stop naming a value nothing resolves to.
		"UABlacklistFallback":        h.snapshotSettings().RateLimit.Default.ResolvedChallengeMode(),
		"ChallengeTargets":           cur.ChallengeTargets,
		"ChallengePresetAction":      cur.ChallengeTargets.PresetAction,
		"HoneypotGroups":             honeypotGroups,
		"HoneypotTitleMax":           reasonRuleMax,
		"LabelMax":                   labelMax,
		"HoneypotRules":              honeypotURLRows(cur.Honeypot.URLs),
		"HoneypotDefaultBanDuration": cur.Honeypot.BanDurationSec,
		"Honeypot":                   cur.Honeypot,
		"HoneypotPresetAction":       cur.Honeypot.PresetAction,
		"BypassIPsRules":             pairBypassRules(cur.BypassIPs, cur.BypassIPsTitle, cur.BypassIPsDisabled, cur.BypassIPsCreatedAt, cur.BypassIPsUpdatedAt),
		"StatsExcludeRules":          pairStatsExcludeRules(cur.StatsExcludeIPs, cur.StatsExcludeIPsTitle),
		"CrawlerVerify":              cur.CrawlerVerify,
		"CrawlerVerifyForgedAction":  cur.CrawlerVerify.ResolvedForgedAction(),
		"CrawlerVerifyCrawlers":      crawlerVerifyCrawlerRows(cur.CrawlerVerify),
		"BypassPresetGroups":         bypassPresetGroups,
		"IPRangeSync":                h.IPRangeSyncStatus(),
		"ProtectedRules":             protectedPathRows(cur.ProtectedPaths.Paths),
		"BypassPathGroups":           bypassPathGroups,
		"PrivateNetworkCIDRs":        nginxconf.PrivateNetworkCIDRs,
		"GCPLBHealthCheckCIDRs":      nginxconf.GCPLBHealthCheckCIDRs,
		"StatsExcludePrivNetAddedIn": nginxconf.PrivateNetworkStatsExcludeAddedIn,
		"StatsExcludePrivNetIsNew":   nginxconf.PresetIsNew(seenVer, nginxconf.PrivateNetworkStatsExcludeAddedIn),
		"StatsExcludeGCPHCAddedIn":   nginxconf.GCPLBHealthCheckStatsExcludeAddedIn,
		"StatsExcludeGCPHCIsNew":     nginxconf.PresetIsNew(seenVer, nginxconf.GCPLBHealthCheckStatsExcludeAddedIn),
		"RedirectExemptGroups":       redirectExemptGroups,
		"RedirectExemptRules":        redirectExemptRules,
		// AdvancedEnabled: master reveal-gate for the Web Bot Auth + Privacy Pass
		// tabs.  Off => their nav links + top-page shortcuts are hidden and the
		// features are inert (see settings.Nginx.WebBotAuthActive/PrivacyPassActive).
		"AdvancedEnabled":    cur.AdvancedEnabled,
		"CredentialsOff":     nginxconf.CredentialsOff(h.SnapshotSettings()),
		"CredentialsNginx":   nginxconf.CredentialsNginx,
		"WebBotAuth":         cur.WebBotAuth,
		"WebBotAuthPresets":  wbaPresets,
		"WebBotAuthCustom":   wbaCustom,
		"PrivacyPass":        cur.PrivacyPass,
		"PrivacyPassPresets": ppPresets,
		// AdminIPsAllowAll: the IP allowlist contains a /0 entry, making it a
		// no-op (= same as empty).  The network tab shows a warning state line
		// so "restricted-looking but actually wide open" is visible at a glance.
		"AdminIPsAllowAll": adminIPsAllowAll(settings.EnabledValues(cur.AdminAllowedIPs, cur.AdminAllowedIPsDisabled)),
		// Active row counts for the three list state lines -- rows switched
		// off must not count toward "restricted to N entries" (all-off = the
		// list is effectively open, and the state line has to say so).
		"AdminIPsActive":        len(settings.EnabledValues(cur.AdminAllowedIPs, cur.AdminAllowedIPsDisabled)),
		"AdminHostsActive":      len(settings.EnabledValues(cur.AdminAllowedHosts, cur.AdminAllowedHostsDisabled)),
		"ProtectedPresetGroups": protectedPresetGroups,
		"AdminCaptchaGate":      adminCaptchaGate,
		"ProtectedPaths":        cur.ProtectedPaths,
		"ProtectedPresetMode":   cur.ProtectedPaths.PresetMode,
		"ProtectedDefaultMode":  cur.ProtectedPaths.DefaultMode,
		// What a blank row/preset actually runs, for the "(default: X)" labels.
		"ProtectedResolvedDefault": nginxconf.ResolveProtectedMode("", cur.ProtectedPaths),
		// What a blank TAB DEFAULT resolves to (= the shipped floor).  The tab's
		// live label refresh needs it to answer "unset" without a round-trip:
		// picking "unset" in the default picker has to name the same mode the
		// server would, and only this constant knows it.
		"ProtectedShippedDefault": nginxconf.ProtectedModeDefault,
		"BypassPathsRules":        bypassPathRows(cur.BypassPaths.Paths),
		// Dropdown options come from sites already observed in unmask_event
		// (= auto-complete).  Under "defined" mode, ghost sites are stripped so
		// the picker only suggests names the operator has already declared --
		// matches the ghost-sites filter applied in the dashboard / hunt picker.
		// On failure, continue with an empty list (= datalist works even when
		// empty, the field still accepts free input).
		"Sites": h.observedSitesFilteredForPicker(r, sitesConfig),
		// Sites tab: acceptance config (mode + defined list) + ghost report.
		"SitesConfig":     sitesConfig,
		"SiteModeDefined": sitesConfig.ResolvedMode() == settings.SiteModeDefined,
		"SiteGhosts":      siteGhosts,
		// Host inventory: every unmask instance that has written to the shared
		// DB.  HostDisabled marks the ids that are disabled (= hidden from the
		// picker + excluded from aggregation, toggled per row).
		"HostInventory": hostInventory,
		"HostDisabled":  hostDisabled,
		// SitesTimedOut: the ghostSites / HostInventory aggregates hit the
		// deadline, so an empty list is "couldn't read", not "nothing there".
		"SitesTimedOut": sitesTimedOut,
		// CAPTCHA provider settings (= used by the captcha tab).
		// Pulled from the Default record; the captcha tab edits the global
		// default only.  Per-site captcha provider override is part of the
		// per-site card UI on the challenge tab.
		"Captcha": h.snapshotSettings().Challenge.Default.CaptchaProvider,
		// Named beside the built-in CAPTCHA's threshold: an install set up
		// under an earlier default has that one in its file, and nothing else
		// would tell its operator that the default has moved.
		"DefaultScoreThreshold": settings.DefaultBuiltinScoreThreshold,
		// The records whose outside provider lacks a key, from a config.yml
		// written by hand or a restore: the save refuses one.
		"CaptchaKeysMissing": h.snapshotSettings().Challenge.CaptchaKeysMissing(),
		// Settings used by the challenge tab.  The wrapper is still passed
		// (= some helpers need .Challenge.Sites for the site pulldown) but
		// .ChallengeValues now follows the scope picker: scope="" / "default"
		// → cur.Challenge.Default; scope=<host> with an existing entry →
		// cur.Challenge.Sites[host]; scope=<host> with no entry → Default
		// (= seeds the new entry on first save).
		"Challenge":       snap.Challenge,
		"ChallengeValues": scopeChallenge,
		"ChallengeBlank":  blankChallenge,
		// Settings used by the rate-limit tab (= default zone + named zones list).
		"RateLimit": h.snapshotSettings().RateLimit,
		// Settings used by the geo tab (= Nginx.Geo config).  Pass the whole
		// Nginx struct so the geo template can reference .Nginx.Geo.* directly.
		// This is the same overlaid copy as Cur (not a fresh snapshot), so a
		// rejected geo save re-renders the operator's typed country rows.
		"Nginx": cur,
		// Country master for the geo tab.  Sorted slice powers the datalist
		// + JS validator; the map gives per-row name lookup without scanning
		// the slice each row.
		"GeoCountriesAll": ipgeo.CountriesSorted(),
		"GeoCountryMap":   ipgeo.Countries,
		// Challenge-page theme (= used by the theme tab; empty/invalid → "auto").
		// Follows the scope picker: scope=<host> reads the per-site Theme
		// (= cur.Branding.Sites[host].Theme) so the theme card preview shows
		// the per-site selection.  Lives on the branding record because it is
		// what the page looks like, not how the challenge behaves.
		"ChallengeTheme": func() string {
			t := scopeBranding.Theme
			if !challengeThemes[t] {
				return "auto" // out-of-the-box default
			}
			return t
		}(),
		// Theme list with a guaranteed display order (= map iteration is unordered).
		// "auto" first since it is the out-of-the-box default (= follow the OS),
		// then the light/dark pair, then the named skins by mood (= calm → lively).
		"ThemeOptions": []string{"auto", "light", "dark", "terminal", "paper", "cat"},
		// Per-theme color override (= recolor a theme to the site palette).  The
		// saved overrides drive the "customize" checkbox + input values; the
		// built-in palette pre-fills inputs the operator hasn't overridden so they
		// edit from the theme's own look.  Both keyed by theme name.
		"ChallengeCustomColors":    scopeBranding.CustomColors,
		"ChallengeThemeBaseColors": challengeThemeBaseColors,
		// Branding settings used by the theme tab.  The wrapper is still
		// passed (= site pulldown enumerates .Branding.Sites) but
		// .BrandingValues follows the scope picker: scope="" / "default" →
		// cur.Branding.Default; scope=<host> with an existing entry →
		// cur.Branding.Sites[host]; scope=<host> with no entry → Default
		// (= seeds the new entry on first save).  Visitor-facing copy
		// presets are resolved client-side (challenge.js).
		"Branding":       snap.Branding,
		"BrandingValues": scopeBranding,
		// The two free-text fields' limits, said on the fields (data-maxchars)
		// and refused past them in applyBrandingForm.
		"BrandingSiteNameMax": brandingSiteNameMax,
		"BrandingFooterMax":   brandingFooterMax,
		// What the site gets (Resolve), for the one line that speaks of the
		// site as it is served: whether its public test pages answer.  The
		// form's fields, checkboxes included, show ChallengeValues /
		// BrandingValues -- the record over Default whether it is in force
		// or not -- so that a record turned off and on again comes back as
		// it was.  (The checkboxes read these, and a record that was off
		// showed Default's boxes beside its own numbers.)  A checkbox goes
		// through Is*(), never the raw *bool: a template takes any non-nil
		// pointer for true.
		"ChallengeEff": snap.Challenge.Resolve(scope),
		// Whether this scope's own record has a logo on disk: the "current
		// logo" thumbnail and its "remove" button are for the file this
		// record holds.  A site that follows Default's logo has none of its
		// own to remove; the previews below show the one it gets.
		// Path is not shown to the operator (= internal detail).
		"BrandingHasLogo": func() bool {
			if strings.TrimSpace(ownBranding.LogoPath) == "" {
				return false
			}
			st, err := os.Stat(ownBranding.LogoPath)
			return err == nil && !st.IsDir()
		}(),
		// Pre-computed admin-side logo URL with a cache-bust query so the
		// preview thumbnail refreshes immediately after upload (= the
		// /branding/logo.<ext> serve carries 5-min Cache-Control).  Reads
		// the scope-resolved LogoPath so the operator sees the per-site
		// logo when scope=<host> is selected.
		"BrandingLogoURL": func() string {
			p := strings.TrimSpace(ownBranding.LogoPath)
			if p == "" {
				return ""
			}
			ext := strings.ToLower(filepath.Ext(p))
			if !brandingAllowedExt[ext] {
				return ""
			}
			base := strings.TrimRight(h.cfg().Server.BasePath, "/")
			// Point at the SITE-scoped serve route when a per-site scope is
			// being edited.  The plain /branding/logo route resolves the
			// REQUEST host -- i.e. the admin's own hostname -- so a correctly
			// saved per-site logo still rendered as a broken thumbnail (404)
			// unless the operator happened to be browsing the admin on that
			// exact site.  That made a successful save look like a failed one
			// and sent operators re-saving into the wrong scope.  The
			// site-scoped route is admin-session gated (testSiteOverride), so
			// the settings page is authorized for it.
			url := base + "/branding/logo"
			if previewSite != "" {
				url = base + "/branding/" + previewSite + "/logo"
			}
			if st, err := os.Stat(p); err == nil {
				url += "?v=" + strconv.FormatInt(st.ModTime().Unix(), 10)
			}
			return url
		}(),
		// Base URL (trailing slash included) for the theme tab's live preview
		// iframes.  The plain /challenge/ route resolves branding by REQUEST
		// host -- the admin's own hostname -- so at a per-site scope the five
		// previews showed the wrong site's identity and, visibly, no logo: a
		// logo cannot ride a _preview_* query param the way the site name
		// does, it is fetched by the challenge page from its branding route.
		// The site-scoped route (/test/site/<site>/) resolves the previewed
		// site's branding and is admin-session gated (testSiteOverride), same
		// as the thumbnail above.
		"ChallengePreviewBase": func() string {
			base := strings.TrimRight(h.cfg().Server.BasePath, "/")
			if previewSite != "" {
				return base + "/test/site/" + previewSite + "/"
			}
			return base + "/challenge/"
		}(),
		"PreviewSite": previewSite,
		// Scope picker state for the theme + challenge tabs.  Scope is the
		// host name when a per-site override is being edited, empty when the
		// Default record is being edited.  ScopeHosts is the sorted union of
		// hosts that already have an override (= used to populate the <select>
		// dropdown).  ScopeIsSite signals "this is an override edit" so the
		// template can show the [× Reset to default] button + the per-scope
		// banner.
		"Scope":       scope,
		"ScopeIsSite": scopeIsSite,
		"ScopeHosts":  scopeHosts,
		// Per-host override state surfaced to the scope <select> options so
		// each entry can show whether it carries an own record or inherits
		// the Default verbatim.  Keys are host strings from ScopeHosts; the
		// bool is true when an active (non-Disabled) entry exists for that
		// host in the matching section.
		"BrandingOverrideHosts": func() map[string]bool {
			out := make(map[string]bool, len(scopeHosts))
			for _, h := range scopeHosts {
				v, ok := snap.Branding.Sites[h]
				out[h] = ok && !v.Disabled
			}
			return out
		}(),
		"ChallengeOverrideHosts": func() map[string]bool {
			out := make(map[string]bool, len(scopeHosts))
			for _, h := range scopeHosts {
				v, ok := snap.Challenge.Sites[h]
				out[h] = ok && !v.Disabled
			}
			return out
		}(),
		// *RecordHosts: a record exists for the host on that tab (enabled or
		// not).  The picker lists a host while either tab holds a record, so
		// a tab whose own record is gone says where the remaining one lives
		// -- otherwise a host just deleted on this tab looks stuck.
		"BrandingRecordHosts": func() map[string]bool {
			out := make(map[string]bool, len(scopeHosts))
			for _, h := range scopeHosts {
				_, ok := snap.Branding.Sites[h]
				out[h] = ok
			}
			return out
		}(),
		"ChallengeRecordHosts": func() map[string]bool {
			out := make(map[string]bool, len(scopeHosts))
			for _, h := range scopeHosts {
				_, ok := snap.Challenge.Sites[h]
				out[h] = ok
			}
			return out
		}(),
		// Per-site override state.  HasEntry = "an entry exists" (= form is
		// pre-filled with the saved values); HasOverride = "an entry exists
		// AND is not Disabled" (= the toggle should ship checked + form
		// values are actually applied).  The split means the operator can
		// un-check + save without destroying the stored record, then re-
		// check later and find their previous edits intact.
		"BrandingHasOverride": func() bool {
			if !scopeIsSite {
				return false
			}
			v, ok := snap.Branding.Sites[scope]
			return ok && !v.Disabled
		}(),
		"BrandingHasEntry": func() bool {
			if !scopeIsSite {
				return false
			}
			_, ok := snap.Branding.Sites[scope]
			return ok
		}(),
		"ChallengeHasOverride": func() bool {
			if !scopeIsSite {
				return false
			}
			v, ok := snap.Challenge.Sites[scope]
			return ok && !v.Disabled
		}(),
		"ChallengeHasEntry": func() bool {
			if !scopeIsSite {
				return false
			}
			_, ok := snap.Challenge.Sites[scope]
			return ok
		}(),
		// Which fields the scoped site actually overrides, keyed by form field
		// name.  The per-site form is pre-filled with RESOLVED values, so a
		// number that the site pins and a number it is borrowing from Default
		// look identical without this -- and per-field inheritance is only
		// legible if the page says which is which.  Empty for the Default
		// scope, where there is nothing to inherit from.
		"ChallengeFieldOverrides": func() map[string]bool {
			if !scopeIsSite {
				return map[string]bool{}
			}
			return settings.ChallengeOverridesFor(snap.Challenge, scope)
		}(),
		"BrandingFieldOverrides": func() map[string]bool {
			if !scopeIsSite {
				return map[string]bool{}
			}
			return settings.BrandingOverridesFor(snap.Branding, scope)
		}(),
		"BrandingPresets": []string{settings.BrandingPresetFriendly, settings.BrandingPresetNeutral, settings.BrandingPresetMinimal},
		// Notification webhook settings (= used by the notifications tab).
		// Its two URLs are edited in place: one this host has no value for
		// shows as the mask, which a save gives back (settings.Mutate).
		"Notifications": h.snapshotSettings().WithMasksLeft().Notifications,
		// SMTP settings (= the mail card on the notifications tab). Mask the
		// password (= empty submit preserves the saved value).
		"SMTP": maskedSMTP(h.snapshotSettings().SMTP),
		// community-bans tab. Mask the token (= not shown in UI; the admin issues
		// the submit token via auto-register).
		"CommunityBans": maskedCommunityBans(h.snapshotSettings().CommunityBans),
	}
}

// maskedCommunityBans: display copy. Hide the token contents (= the template only
// needs to distinguish "configured" / "not configured").
func maskedCommunityBans(s settings.CommunityBans) settings.CommunityBans {
	if s.Token != "" {
		s.Token = "***"
	}
	return s
}

// maskedSMTP: SMTP-settings copy for display. Replace non-empty password with
// "***" (= don't surface cleartext; matches the apply-side design where an
// empty submit preserves the saved value).
// maskedAIAdvisor: the key never travels to the page.  The tab only needs
// to know whether one is set (to label the write-only field), so a
// placeholder keeps that truthiness.
func maskedAIAdvisor(c settings.AIAdvisorConfig) settings.AIAdvisorConfig {
	if c.APIKey != "" {
		c.APIKey = "set"
	}
	return c
}

func maskedSMTP(s settings.SMTP) settings.SMTP {
	if s.Password != "" {
		s.Password = ""
	}
	return s
}

// observedSites: returns DISTINCT site from unmask_event. Returns nil on error.
func (h *Handler) observedSites(r *http.Request) []string {
	if h.DB == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	xs, err := events.DistinctSites(ctx, h.DB)
	if err != nil {
		log.Printf("observedSites: %v", err)
		return nil
	}
	return xs
}

// observedSitesFilteredForPicker drops ghost sites (= observed but not in
// settings.Sites.Defined) when the acceptance mode is "defined".  Auto mode
// returns the full observed list unchanged.  Defined entries that have not
// yet been observed are appended so the operator can pick a freshly defined
// site even before traffic arrives.  Result is alphabetically sorted for
// stable rendering.
func (h *Handler) observedSitesFilteredForPicker(r *http.Request, sc settings.SiteAcceptanceConfig) []string {
	observed := h.observedSites(r)
	if sc.ResolvedMode() != settings.SiteModeDefined {
		return observed
	}
	defined := map[string]bool{}
	for _, s := range sc.ActiveDefined() {
		s = strings.TrimSpace(s)
		if s != "" {
			defined[s] = true
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(observed)+len(defined))
	for _, s := range observed {
		if defined[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	// Defined-but-unobserved sites: include so the picker can suggest them
	// before any traffic lands.  Empty Defined list -> empty result, which
	// is the right answer (no sites are "known").
	for s := range defined {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// extraRule: (pattern, title, enabled, updated_at) struct passed to the template.
type extraRule struct {
	Pattern   string
	Title     string
	Enabled   bool
	CreatedAt int64 // unix sec of the ADD (see settings: the name is historical)
	UpdatedAt int64 // unix sec of the last edit, 0 while untouched
	// Action: the chain this row alone runs, "" to inherit the list default.
	// Only the black list offers it; the allowlist leaves it empty.
	Action string
}

// bypassRule: row-UI struct for the network-tab bypass_ips.
// statsExcludeRule / pairStatsExcludeRules: zip the stats-exclude list and its
// optional titles for the row UI -- the bypass editor's shape minus
// enable/timestamp, which stats exclusion does not carry.
type statsExcludeRule struct {
	IP    string
	Title string
}

func pairStatsExcludeRules(ips, titles []string) []statsExcludeRule {
	out := make([]statsExcludeRule, len(ips))
	for i, ip := range ips {
		var t string
		if i < len(titles) {
			t = titles[i]
		}
		out[i] = statsExcludeRule{IP: ip, Title: t}
	}
	return out
}

type bypassRule struct {
	IP        string
	Title     string
	Enabled   bool
	CreatedAt int64
	UpdatedAt int64 // unix sec of the last edit, 0 while untouched
}

// pairBypassRules: zip 4 parallel slices into the row-UI struct slice.
func pairBypassRules(ips, titles []string, disabled []bool, createdAt, updatedAt []int64) []bypassRule {
	out := make([]bypassRule, len(ips))
	for i, ip := range ips {
		var t string
		if i < len(titles) {
			t = titles[i]
		}
		isDisabled := false
		if i < len(disabled) {
			isDisabled = disabled[i]
		}
		var ts int64
		if i < len(createdAt) {
			ts = createdAt[i]
		}
		var cs int64
		if i < len(updatedAt) {
			cs = updatedAt[i]
		}
		out[i] = bypassRule{IP: ip, Title: t, Enabled: !isDisabled, CreatedAt: ts, UpdatedAt: cs}
	}
	return out
}

// ja4ExtraRule: row-UI struct for the JA4 verdict tab (= extraRule + Verdict + Action columns).
type ja4ExtraRule struct {
	ID        int
	Pattern   string
	Verdict   string
	Action    string // "bot" | "suspect" | "ok"
	Title     string
	Enabled   bool
	CreatedAt int64
	UpdatedAt int64 // unix sec of the last edit, 0 while untouched
}

// pairJA4Rules: zip the 4 parallel slices of JA4Verdicts into the row-UI struct slice.
func pairJA4Rules(
	extras []settings.JA4VerdictExtraRule, titles []string, disabled []bool, createdAt, updatedAt []int64,
) []ja4ExtraRule {
	out := make([]ja4ExtraRule, len(extras))
	for i, e := range extras {
		var t string
		if i < len(titles) {
			t = titles[i]
		}
		isDisabled := false
		if i < len(disabled) {
			isDisabled = disabled[i]
		}
		var ts int64
		if i < len(createdAt) {
			ts = createdAt[i]
		}
		action := e.Action
		if !nginxconf.IsValidJA4Action(action) {
			action = nginxconf.JA4ActionOK
		}
		var cs int64
		if i < len(updatedAt) {
			cs = updatedAt[i]
		}
		out[i] = ja4ExtraRule{
			ID:      e.ID,
			Pattern: e.Pattern, Verdict: e.Verdict, Action: action,
			Title: t, Enabled: !isDisabled, CreatedAt: ts, UpdatedAt: cs,
		}
	}
	return out
}

// pairRules: zip parallel slices (= patterns + titles + disabled + createdAt)
// into the template-bound struct slice. The shorter side is padded with defaults.
// actions is optional: pass nil for lists whose rows carry no chain.
func pairRules(patterns, titles []string, disabled []bool, createdAt, updatedAt []int64, actions []string) []extraRule {
	out := make([]extraRule, len(patterns))
	for i, p := range patterns {
		var t string
		if i < len(titles) {
			t = titles[i]
		}
		isDisabled := false
		if i < len(disabled) {
			isDisabled = disabled[i]
		}
		var ts int64
		if i < len(createdAt) {
			ts = createdAt[i]
		}
		var cs int64
		if i < len(updatedAt) {
			cs = updatedAt[i]
		}
		var act string
		if i < len(actions) {
			act = actions[i]
		}
		out[i] = extraRule{Pattern: p, Title: t, Enabled: !isDisabled, CreatedAt: ts, UpdatedAt: cs, Action: act}
	}
	return out
}

// AdminSettingsSave: POST {base}/admin/settings/save?section=...
//
// Parse the form for the given section, then fresh-disk-read → modify →
// atomic save → render.
func (h *Handler) AdminSettingsSave(w http.ResponseWriter, r *http.Request) {
	if h.ConfigPath == "" {
		http.Error(w, "config path unknown — cannot persist (admin doesn't know where config.yml lives)", http.StatusBadRequest)
		return
	}
	section := r.URL.Query().Get("section")
	// Branding upload uses multipart/form-data because of the logo file.
	// "appearance" carries the same multipart form (= branding + theme in
	// one POST -- the operator sees a single save button on the theme tab).
	// Every other section is plain x-www-form-urlencoded.
	if section == "branding" || section == "appearance" {
		// Cap the upload at ~4 MiB so a runaway POST cannot eat the admin's
		// memory; reasonable for logo files (the typical SVG is <50 KiB).
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			http.Error(w, "bad form (multipart): "+err.Error(), http.StatusBadRequest)
			return
		}
	} else if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	switch section {
	case "global", "network", "ua-filter", "ja4-verdicts", "honeypot", "custom-rules", "custom-rules-add", "bypass-ips", "bypass-paths", "web-bot-auth", "privacy-pass", "protected", "captcha", "challenge", "rate_limit", "deny_design", "theme", "branding", "appearance", "notifications", "retention", "performance", "community-bans", "sites", "about", "geo", "asn", "gateway", "ai-advisor":
		// ok
	default:
		http.Error(w, "unknown section", http.StatusBadRequest)
		return
	}
	normalizePatternFields(r.Form)
	base := h.cfg().Server.BasePath
	// nginxReloadNeeded: set true after the form apply when the rendered nginx
	// conf actually changed (= RenderSignature before != after).  This is the
	// authoritative, per-save signal -- no per-section / per-field flags to
	// maintain; any setting that reaches the rendered conf is covered, and
	// admin-only settings never flip it.
	nginxReloadNeeded := false
	// unmaskRestartNeeded: set true when a listen-side setting changed (Server.*),
	// which the daemon only reads at serve start -- a reload won't pick it up, so
	// the operator must `systemctl restart unmask`.  The banner announces it.
	unmaskRestartNeeded := false
	// communityPullNeeded: set true when the community-bans subscribe just went
	// off -> on, so we kick an immediate feed pull after save (= populate the
	// browse list now instead of waiting for the next hourly tick).
	communityPullNeeded := false
	// credentialCleared names a stored credential the apply dropped because
	// its destination changed (the SMTP host, the AI provider / endpoint
	// host) and no new one was typed -- see applySMTPForm / applyAIAdvisorForm.
	// Carried to the tab so the banner tells the operator to enter it.
	credentialCleared := ""
	// custom-rules-add is the ask page's modal: one rule added after the
	// list's own, answered in JSON for the page's script (a plain post
	// lands on the tab like any other save).
	jsonAnswer := section == "custom-rules-add" && wantsJSON(r)
	// inPage: the settings page sent the form with fetch and stays open
	// behind it.  A form that cannot be saved is answered there (refuse), so
	// everything typed into it is still in its fields; any other end is an
	// address for the browser to go to, the one a plain post is redirected
	// to.
	inPage := wantsJSON(r) && !jsonAnswer
	// addedRule: the rule custom-rules-add put on the list, which the answer
	// names so the page's button can open it.
	var addedRule *settings.CustomRule
	redirBack := func(msg string) {
		if jsonAnswer {
			if msg != "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": msg})
				return
			}
			out := map[string]any{"ok": true, "reload": nginxReloadNeeded, "restart": unmaskRestartNeeded}
			if addedRule != nil {
				out["rule"] = map[string]string{"id": addedRule.ID, "label": addedRule.Label}
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
		dst := base + "/admin/settings/" + tabForSection(section) + "/"
		if msg == "" {
			// Pass the section name through to the saved banner; reload=1 tells
			// the banner the conf changed and native mode needs nginx -s reload.
			dst += "?saved=1&section=" + url.QueryEscape(section)
			if nginxReloadNeeded {
				dst += "&reload=1"
			}
			if unmaskRestartNeeded {
				dst += "&restart=1"
			}
			if credentialCleared != "" {
				dst += "&credential_cleared=" + credentialCleared
			}
		} else {
			// Carry the error text in a flash cookie rather than the URL
			// (= avoids long, URL-encoded messages cluttering the address bar).
			setFlash(w, r, base, "err", msg)
		}
		if inPage {
			writeJSON(w, http.StatusOK, map[string]any{"to": dst})
			return
		}
		http.Redirect(w, r, dst, http.StatusFound)
	}
	// refuse answers a form that cannot be saved as it is: the page that sent
	// it with what is wrong and the row at fault; a plain post by way of the
	// draft, which carries the rows of the section's lists, those to open
	// (focus: the ones that were changed) and where the error is.
	refuse := func(focus []string, err error) {
		if inPage {
			writeJSON(w, http.StatusUnprocessableEntity, refusedForm(r.Form, err))
			return
		}
		field, value := "", ""
		var lfe *listFieldError
		if errors.As(err, &lfe) {
			field, value = lfe.Field, lfe.Value
		}
		setSectionDraft(w, r, base, section, r.Form, focus, field, value, err.Error())
		redirBack(err.Error())
	}
	// sectionErr is refuse for a section of rule-lists: true when it handled
	// an error, so the caller returns.  stored maps each list's value field to
	// its pre-save values.
	sectionErr := func(stored map[string][]string, err error) bool {
		if err == nil {
			return false
		}
		refuse(changedListValues(stored, r.Form), err)
		return true
	}

	// The whole read-modify-write runs under the settings lock
	// (mutateSettings): a save that overlapped another writer's -- the hub's
	// token write-back, a second operator -- used to overwrite that write with
	// this request's copy of the file.  A rejected form is answered inside the
	// callback as before (the draft, the flash, the redirect or the JSON error),
	// which then returns errSettingsAnswered so nothing is saved.
	var beforeYAML string
	files := &heldFiles{}
	defer files.discard()
	cur, err := h.mutateSettings(func(cur *settings.Settings) error {
		// Snapshot the pre-mutation yaml for the audit log, secrets redacted
		// (auditSnapshotYAML).  Captured here, not after Save, so a partial /
		// failing apply does not leave a misleading diff in the audit.  Marshal
		// failures fall through to an empty snapshot (= the audit row is still
		// written, just without rollback data).
		beforeYAML, _ = auditSnapshotYAML(*cur)
		// The settings as they are, whole, for a save from an older page to be
		// merged with (mergeStaleSave, after the form is applied).
		theirsYAML, theirsErr := settings.SavedYAML(*cur)

		// Snapshot the rendered nginx conf before the form apply.  The renderer is
		// deterministic (= all map outputs sorted), so an unchanged conf yields a
		// byte-identical signature -- letting us reload-prompt ONLY when the save
		// actually altered the conf, automatically across every section / field.
		// A signature error falls back to a conservative "assume reload needed".
		beforeSig, beforeSigErr := nginxconf.RenderSignature(*cur, "", h.Version)

		lang := i18n.Resolve(r)
		// The settings before the apply: whether the save changes one that is read
		// only when unmask starts (settings.SameStart), and needs a restart.
		before := *cur
		// What the links in mail are built on, before the apply: only a
		// superadmin's save may leave it changed (adminLinkBase, checked below
		// once the form and the merge have both been applied).
		beforeLinkBase := adminLinkBase(cur.Nginx)
		waiting := nginxconf.HeldEnforcementPresets(*cur)
		switch section {
		case "global":
			applyGlobalForm(cur, r)
		case "network":
			// A rejected save on this tab must not throw away what the operator
			// typed: the allowlist widgets are the ones that error (a bad regex, a
			// self-lockout), and losing the row you were fixing on every mistake is
			// how a five-entry list gets rebuilt from memory.  Stash the submitted
			// values so the GET the redirect lands on can render them back with the
			// error, instead of reloading the last-saved list.
			//
			// Focus = the rows the operator actually added or changed (submitted
			// values absent from the stored list, captured here before any apply
			// mutates cur).  Only those open for editing on the error page; the
			// rows that were already saved stay confirmed, so a rejected save opens
			// the one row being worked on, not the whole list.
			netFocus := changedListValues(map[string][]string{
				"admin_allowed_hosts": cur.Nginx.AdminAllowedHosts,
				"admin_allowed_ips":   cur.Nginx.AdminAllowedIPs,
				"metrics_allow_from":  cur.Nginx.MetricsAllowFrom,
			}, r.Form)
			netFocus = append(netFocus, changedLBRows(cur.Nginx.TrustedLBExtra, r.Form)...)
			// The address and the host this request arrived under, read the way
			// the /admin/* gate reads them.  The raw Host is not that: behind a
			// proxy that rewrites it (Apache's ProxyPass) the gate takes the
			// trusted X-Forwarded-Host, and a lockout check on r.Host refused
			// the operator's own name while accepting the one that locks them out.
			gateCfg := h.snapshotSettings()
			if err := applyNetworkForm(&cur.Nginx, r, lang, adminClientIP(r, gateCfg), adminClientHost(r, gateCfg)); err != nil {
				refuse(netFocus, err)
				return errSettingsAnswered
			}
			if err := applyServerListenForm(&cur.Server, r, lang); err != nil {
				refuse(netFocus, err)
				return errSettingsAnswered
			}
			if err := applyIPGeoForm(&cur.IPGeo, r, lang); err != nil {
				refuse(netFocus, err)
				return errSettingsAnswered
			}
			if err := applyTrustedLBForm(&cur.Nginx, r, lang); err != nil {
				refuse(netFocus, err)
				return errSettingsAnswered
			}
			if err := applyCDNEgressForm(&cur.Nginx, r, lang); err != nil {
				refuse(netFocus, err)
				return errSettingsAnswered
			}
			// HTTP->HTTPS redirect toggle (emitted at the top of server.inc).
			cur.Nginx.HTTPSRedirect = r.FormValue("https_redirect") == "1"
			if err := applyRedirectExemptForm(&cur.Nginx, r, lang); err != nil {
				refuse(netFocus, err)
				return errSettingsAnswered
			}
		case "ua-filter":
			uaFocus := changedListValues(map[string][]string{
				"white_extra": cur.Nginx.SearchBots.Extra,
				"black_extra": cur.Nginx.ChallengeTargets.Extra,
			}, r.Form)
			if err := applyUAFilterForm(&cur.Nginx, r, lang); err != nil {
				refuse(uaFocus, err)
				return errSettingsAnswered
			}
			// Stale-browser tier (lives on the UA-filter tab: it is a UA-string rule
			// — old Chrome version → challenge — a sibling to the challenge-target
			// blacklist).  The fields persist in Global; the tab is only a UI home.
			// A blank/invalid current-major stores 0, which resolves to the shipped
			// DefaultCurrentChromeMajor at render/serve time (CurrentChromeMajorResolved)
			// — so the toggle alone works out of the box; the field is an optional
			// override.  Action restricted to real screens; anything else falls back
			// to the pow_then_captcha default via StaleBrowserResolvedAction.
			cur.Global.StaleBrowserChallenge = r.FormValue("stale_browser_challenge") == "1"
			// Header-integrity axis: toggle + optional action (pow_only / captcha_only
			// / pow_then_captcha -- deny is never accepted here; a blank / anything else
			// stores unset so HeaderIntegrityResolvedAction applies its
			// pow_then_captcha default).
			cur.Global.HeaderIntegrity = r.FormValue("header_integrity") == "1"
			switch strings.TrimSpace(r.FormValue("header_integrity_action")) {
			case settings.RateChallengePoWOnly, settings.RateChallengeCaptchaOnly, settings.RateChallengePoWThenCaptcha:
				cur.Global.HeaderIntegrityAction = strings.TrimSpace(r.FormValue("header_integrity_action"))
			default:
				cur.Global.HeaderIntegrityAction = ""
			}
			// UA-TLS consistency tier: on by default, so the checkbox stores its
			// inverse; the action as the header tier's, blank meaning the
			// captcha_only default (UATLSResolvedAction), deny never accepted.
			cur.Global.UATLSConsistencyDisabled = r.FormValue("ua_tls_consistency") != "1"
			cur.Global.UATLSReverseCheck = r.FormValue("ua_tls_reverse") == "1"
			switch a := strings.TrimSpace(r.FormValue("ua_tls_consistency_action")); a {
			case settings.RateChallengePoWOnly, settings.RateChallengeCaptchaOnly, settings.RateChallengePoWThenCaptcha:
				cur.Global.UATLSConsistencyAction = a
			default:
				cur.Global.UATLSConsistencyAction = ""
			}
			parseIntInRange := func(v string, lo, hi int) int {
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n < lo || n > hi {
					return 0
				}
				return n
			}
			cur.Global.CurrentChromeMajor = parseIntInRange(r.FormValue("current_chrome_major"), 1, 999)
			cur.Global.CurrentFirefoxMajor = parseIntInRange(r.FormValue("current_firefox_major"), 1, 999)
			// Lags follow the same auto/manual convention as the currents: the
			// number input is disabled (= not submitted) on "auto", so a blank
			// stores 0 -- Chrome resolves to the built-in default, Firefox follows
			// the Chrome-side lag (FirefoxStaleLagN).
			cur.Global.StaleBrowserLag = parseIntInRange(r.FormValue("stale_browser_lag"), 1, 99)
			cur.Global.StaleBrowserLagFirefox = parseIntInRange(r.FormValue("stale_browser_lag_firefox"), 1, 99)
			if a := strings.TrimSpace(r.FormValue("stale_browser_action")); settings.IsValidRateChallengeMode(a) && a != "pass" {
				cur.Global.StaleBrowserAction = a
			} else {
				cur.Global.StaleBrowserAction = ""
			}
			// Black-list default action (= independent of rate-limit chain).  A
			// blank/invalid value RESETS to unset so the picker's "(unset)" option
			// round-trips: a tab save without an explicit choice must not pin the
			// displayed fallback (that pin is how every fleet node ended up with
			// pow_then_captcha here).
			if v := strings.TrimSpace(r.FormValue("ua_black_action")); settings.IsValidRateChallengeMode(v) {
				cur.Nginx.ChallengeTargets.DefaultAction = v
			} else {
				cur.Nginx.ChallengeTargets.DefaultAction = ""
			}
		case "ja4-verdicts":
			ja4Patterns := make([]string, len(cur.Nginx.JA4Verdicts.Extra))
			for i, e := range cur.Nginx.JA4Verdicts.Extra {
				ja4Patterns[i] = e.Pattern
			}
			if sectionErr(map[string][]string{"ja4_extra_pat": ja4Patterns}, applyJA4VerdictsForm(&cur.Nginx, r, lang)) {
				return errSettingsAnswered
			}
		case "honeypot":
			if sectionErr(map[string][]string{"honeypot_url_path": pathsOfHoneypot(cur.Nginx.Honeypot.URLs)}, applyHoneypotForm(&cur.Nginx, r, lang)) {
				return errSettingsAnswered
			}
		case "bypass-ips":
			bypFocus := changedListValues(map[string][]string{
				"bypass_ip":         cur.Nginx.BypassIPs,
				"stats_exclude_ips": cur.Nginx.StatsExcludeIPs,
			}, r.Form)
			if err := applyBypassIPsForm(&cur.Nginx, r, lang); err != nil {
				refuse(bypFocus, err)
				return errSettingsAnswered
			}
		case "protected":
			if sectionErr(map[string][]string{"protected_path": pathsOfProtected(cur.Nginx.ProtectedPaths.Paths)}, applyProtectedForm(&cur.Nginx, r, lang)) {
				return errSettingsAnswered
			}
		case "bypass-paths":
			if sectionErr(map[string][]string{"bp_path": pathsOfBypass(cur.Nginx.BypassPaths.Paths)}, applyBypassPathsForm(&cur.Nginx, r, lang)) {
				return errSettingsAnswered
			}
		case "captcha":
			// CAPTCHA provider edits target the Default record; per-site CAPTCHA
			// overrides ride the per-site card endpoints (see add/edit/delete
			// routes below).
			if err := applyCaptchaForm(&cur.Challenge.Default.CaptchaProvider, r, lang); err != nil {
				refuse(nil, err)
				return errSettingsAnswered
			}
		case "challenge":
			// Challenge tab save: applyChallengeFormV2 updates Default + Sites
			// from the same form payload (= one click writes both blocks).
			if err := applyChallengeFormV2(&cur.Challenge, r); err != nil {
				refuse(nil, err)
				return errSettingsAnswered
			}
			// Roaming: how many networks one _bv pass cookie stays valid on, and the
			// new-IP rebind policy (strict / asn / any).  Both live on cur.Rebind.
			if raw := strings.TrimSpace(r.FormValue("roaming_cap")); raw == "" {
				// Blank field = unset: track MaxEntriesResolved's ceiling default.
				cur.Rebind.MaxEntries = 0
			} else if v, err := strconv.Atoi(raw); err == nil {
				if v < 1 {
					v = 1
				} else if v > 16 {
					v = 16
				}
				cur.Rebind.MaxEntries = v
			}
			if m := strings.TrimSpace(r.FormValue("rebind_mode")); m != "" {
				cur.Rebind.SetRebindMode(m)
			}
		case "rate_limit":
			if err := applyRateLimitForm(&cur.RateLimit, r); err != nil {
				refuse(nil, err)
				return errSettingsAnswered
			}
		case "gateway":
			// The container gateway's hostname + certificate source.  A pasted
			// certificate is validated here and in place once the config is
			// saved, so a refused save leaves both the files and the config as
			// they were.
			if err := applyGatewayForm(&cur.Gateway, r, nginxOutDir(*cur), files); err != nil {
				refuse(nil, err)
				return errSettingsAnswered
			}
		case "custom-rules":
			if err := applyCustomRulesForm(&cur.Nginx.CustomRules, r); err != nil {
				refuse(nil, err)
				return errSettingsAnswered
			}
		case "custom-rules-add":
			// The form is one card, read as the tab reads its list; the rule
			// joins the end of the list as the tab's draft card would.
			var add []settings.CustomRule
			if err := applyCustomRulesForm(&add, r); err != nil {
				redirBack(err.Error())
				return errSettingsAnswered
			}
			if len(add) != 1 {
				redirBack("one rule expected")
				return errSettingsAnswered
			}
			add[0].ID = freeCustomRuleID(cur.Nginx.CustomRules, add[0].ID)
			cur.Nginx.CustomRules = append(cur.Nginx.CustomRules, add[0])
			addedRule = &add[0]
		case "geo":
			geoStored := map[string][]string{
				"geo_country": countriesOfGeo(cur.Nginx.Geo.Rules),
				"gx_path":     pathsOfBypass(cur.Nginx.Geo.ExemptPaths),
			}
			if sectionErr(geoStored, applyGeoForm(&cur.Nginx.Geo, r)) {
				return errSettingsAnswered
			}
			// Country-axis exempt paths (RSS feeds etc.) live on the geo tab.
			if sectionErr(geoStored, applyExemptPathsForm(&cur.Nginx.Geo.ExemptPaths, "gx", r, lang)) {
				return errSettingsAnswered
			}
		case "asn":
			asnStored := map[string][]string{
				"asn_number": valuesOfAsn(cur.Nginx.Asn.Rules),
				"ax_path":    pathsOfBypass(cur.Nginx.Asn.ExemptPaths),
			}
			if sectionErr(asnStored, applyAsnForm(&cur.Nginx.Asn, r, lang)) {
				return errSettingsAnswered
			}
			// ASN-axis exempt paths (RSS feeds etc.) live on the ASN tab.
			if sectionErr(asnStored, applyExemptPathsForm(&cur.Nginx.Asn.ExemptPaths, "ax", r, lang)) {
				return errSettingsAnswered
			}
		case "theme":
			// Challenge-page theme.  Targets the Default record; per-site theme
			// override lives on the per-site card on the challenge tab.  Keep
			// the allowlist in sync with handlers.go challengeThemes ("light"
			// / "cat" / ...); invalid values snap to "auto".
			t := strings.TrimSpace(r.FormValue("theme"))
			if !challengeThemes[t] {
				t = "auto"
			}
			cur.Branding.Default.Theme = t
			cur.Branding.Default.CustomColors = parseChallengeCustomColors(r)
		case "branding":
			// Branding tab save: applyBrandingFormV2 updates Default + Sites
			// from the same form payload.  See settings.Branding for the data
			// shape and handlers.go ServeBrandingLogo for the logo serve path.
			if err := applyBrandingFormV2(&cur.Branding, r, files); err != nil {
				refuse(nil, err)
				return errSettingsAnswered
			}
		case "appearance":
			// Combined save for the theme tab: branding identity + copy preset
			// + theme card + "show credit" badge.  Multiple forms with multiple
			// save buttons on the same page confused operators; appearance
			// dispatches them all from one button press.  All operate on the
			// Default record.
			if err := applyBrandingFormV2(&cur.Branding, r, files); err != nil {
				refuse(nil, err)
				return errSettingsAnswered
			}
			t := strings.TrimSpace(r.FormValue("theme"))
			if !challengeThemes[t] {
				t = "auto"
			}
			cur.Branding.Default.Theme = t
			cur.Branding.Default.CustomColors = parseChallengeCustomColors(r)
			// show_credit was previously on the challenge tab; now lives next
			// to the theme cards so the operator sees the live preview toggle
			// alongside it.  Plain checkbox -> bool.
			cur.Branding.Default.ShowCredit = settings.BoolPtr(r.FormValue("show_credit") == "1")
		case "notifications":
			// One tab, one form: the channel fields and the SMTP-server card
			// submit together.  There is no separate smtp section.
			//
			// The relay carries every account's password-reset link, a
			// superadmin's among them: an admin who pointed it at a server of
			// their own could read that link and take the account.  Only a
			// superadmin changes where the mail goes (smtpRelayChange); the
			// sender fields and the channels stay open to an admin.
			if !isSuperadmin(r) && smtpRelayChange(cur.SMTP, r) {
				if sectionErr(nil, errors.New(i18n.T(lang, "err.smtp_superadmin"))) {
					return errSettingsAnswered
				}
			}
			if err := applyNotificationsForm(&cur.Notifications, r, lang); err != nil {
				refuse(nil, err)
				return errSettingsAnswered
			}
			if applySMTPForm(&cur.SMTP, r) {
				credentialCleared = "smtp_password"
			}
		case "web-bot-auth":
			was := map[string][]string{"operator": cur.Nginx.WebBotAuth.AllowedOperators}
			if sectionErr(was, applyWebBotAuthForm(&cur.Nginx.WebBotAuth, r, lang)) {
				return errSettingsAnswered
			}
		case "privacy-pass":
			if sectionErr(map[string][]string{}, applyPrivacyPassForm(&cur.Nginx.PrivacyPass, r, lang)) {
				return errSettingsAnswered
			}
		case "ai-advisor":
			if applyAIAdvisorForm(&cur.AIAdvisor, r) {
				credentialCleared = "ai_api_key"
			}
		case "community-bans":
			// Snapshot the pre-apply subscribe state.  When the operator flips
			// subscribe from off to fetch / fetch_apply they expect the "共有 BAN"
			// browse list to populate right away, so an off -> on transition kicks
			// an immediate pull below instead of waiting up to an hour for the
			// next periodic tick.
			wasSubscribing := cur.CommunityBans.SubscribeActive()
			if sectionErr(map[string][]string{}, applyCommunityBansForm(&cur.CommunityBans, r, lang)) {
				return errSettingsAnswered
			}
			communityPullNeeded = !wasSubscribing && cur.CommunityBans.SubscribeActive()
			// The shared-BAN fallback action is not edited from the UI: the
			// "auto-BAN action" select writes a concrete action onto every
			// auto-applied row, so a separate fallback rarely matters.  The
			// yaml field (Nginx.Bans.CommunityBansDefaultAction) is still
			// honored at runtime for operators who set it manually.
		case "sites":
			// The Sites / Hosts tab is one form: site acceptance + this host's id.
			// A row that is not a bare hostname is refused by name (kept in the
			// form, highlighted) rather than folded by normalizeSite.
			if sectionErr(map[string][]string{"site_defined": cur.Sites.Defined}, siteDefinedFormError(r, lang)) {
				return errSettingsAnswered
			}
			applySitesForm(&cur.Sites, r)
			// host id: "hostname" mode clears it so the OS hostname fallback
			// applies; "custom" stores the charset-guarded value.  Takes effect on
			// the next admin restart (h.HostID is resolved at startup).
			if r.FormValue("host_id_mode") == "custom" {
				hid := strings.TrimSpace(r.FormValue("host_id"))
				if hid != "" && !hostIDRE.MatchString(hid) {
					refuse(nil, errors.New(i18n.T(lang, "err.host_id_format")))
					return errSettingsAnswered
				}
				cur.Server.HostID = hid
			} else {
				cur.Server.HostID = ""
			}
		case "about":
			// version_check checkbox: present (= ticked) means enabled; an absent
			// field (unticked) disables the update check entirely.
			cur.VersionCheckDisabled = r.FormValue("version_check") == ""
			// feed_sync: same shape -- unticked stops the scheduled pulls of the
			// crawler IP ranges and the browser version baselines.  (The IP-geo
			// downloads and Community Bans have their own switches, on the
			// Network and Community Bans tabs.)
			cur.Nginx.SyncDisabled = r.FormValue("feed_sync") == ""
			// Advanced master reveal-gate, co-located with the version-check toggle
			// (both install-level opt-ins).  Off hides the Web Bot Auth + Privacy
			// Pass tabs and makes both inert (WebBotAuthActive/PrivacyPassActive AND
			// on this), without disturbing their per-feature config.  Submitted in
			// the same form as version_check, so it's always present here.
			cur.Nginx.AdvancedEnabled = r.FormValue("advanced_enabled") == "1"
		case "performance":
			applyPerformanceForm(cur, r)

		case "retention":
			applyRetentionForm(cur, r)
		}

		// A save from a page opened before another save landed (a second tab,
		// a second operator, the CLI): the form, applied over the settings as
		// they are now, put back every field it carries to what that page
		// showed.  Merged three ways instead -- what the page showed, this
		// save, the settings now -- so the other change stays; a setting both
		// changed differently refuses the save.  A form without a version (a
		// page from before this, a script) is applied as it always was.
		if pageVer := strings.TrimSpace(r.FormValue("_base")); pageVer != "" && theirsErr == nil && pageVer != h.baseVersion(theirsYAML) {
			if err := h.mergeStaleSave(cur, pageVer, theirsYAML, files); err != nil {
				// Not refuse: the page has to be drawn anew, over the
				// settings as they are now.
				msg := staleSaveMessage(lang, err)
				setSectionDraft(w, r, base, section, r.Form, nil, "", "", msg)
				redirBack(msg)
				return errSettingsAnswered
			}
		}

		// The password-reset and invitation links are built on
		// admin_public_url, or failing that on a host admin_allowed_hosts
		// names (buildResetURL, resetLinkHost).  An admin who wrote a host of
		// their own there had every account's link point at it, a
		// superadmin's among them: asking for that account's reset was then
		// enough, the token arriving with the reader's first click.  Only a
		// superadmin changes either setting, as with the mail relay; the rest
		// of the tab stays an admin's.  Judged on the outcome, after the form
		// and the merge, so no section and no page opened earlier gets around
		// it.
		if !isSuperadmin(r) && adminLinkBase(cur.Nginx) != beforeLinkBase {
			refuse(nil, errors.New(i18n.T(lang, "err.admin_link_superadmin")))
			return errSettingsAnswered
		}

		nginxconf.ConsentBySave(waiting, cur, h.Version)

		// Record the admin version at the moment the user saves the settings page.
		// On the next render, presets with AddedIn newer than this are treated as
		// new (= forced OFF + NEW badge).  A dev / RC build carries a
		// "MAJOR.MINOR.PATCH-<git-hash>" Version; parseVer strips the suffix, so it
		// stamps and orders by its release number (reviewing that release's presets
		// while still badging a later release's).  A bare-git-hash build stays
		// unparseable and keeps the previous SeenVersion.
		if v := "v" + h.Version; nginxconf.VersionParseable(v) {
			cur.Nginx.SeenVersion = v
		}

		// Conf diff: reload-prompt only when the rendered conf actually changed.
		// Errors on either side conservatively assume a reload is needed.
		if beforeSigErr != nil {
			nginxReloadNeeded = true
		} else if afterSig, sigErr := nginxconf.RenderSignature(*cur, "", h.Version); sigErr != nil {
			nginxReloadNeeded = true
		} else {
			nginxReloadNeeded = afterSig != beforeSig
		}
		// What is read only at serve start needs `systemctl restart unmask`,
		// independent of the nginx-conf reload signal.
		unmaskRestartNeeded = !settings.SameStart(*cur, before)

		return nil
	})
	if err != nil {
		if !errors.Is(err, errSettingsAnswered) {
			refuse(nil, err) // config.yml could not be written
		}
		return
	}
	// The save is made: config.yml is written and the settings are live.
	filesErr := files.place()
	// What follows from that comes before the render, which can fail on its
	// own (the output directory, a full disk) and used to return from here
	// first -- a change that was saved and published, with no row in the
	// audit log and the notifier, the mailer and the GeoIP reader still on
	// the settings from before.
	//
	// audit log: who / what / before-after diff.  detail is a JSON blob with
	// both yaml snapshots (secrets redacted) so the audit UI can show a
	// unified diff and offer 1-click rollback to the captured `before`.
	// Marshal failure (= huge yaml etc.) downgrades silently to an empty
	// detail; the audit row is still written.
	if pay := SessionFromContext(r); pay != nil && h.UserRepo != nil {
		username := ""
		if u, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil {
			username = u.Username
		}
		afterYAML, _ := auditSnapshotYAML(cur)
		auditWriteSettingsSave(r.Context(), h, pay.UserID, username, section, beforeYAML, afterYAML)
	}

	// The components that keep a copy of some settings -- the GeoIP reader,
	// the crawler filter, the notifier, the outbound policy, the mailer --
	// take the saved ones (config_watch.go: the same function the watch
	// calls when config.yml changed on disk).
	h.applyLiveSettings(cur)

	if err := nginxconf.RenderFor(cur, "", h.Version, nginxconf.RenderCause{Kind: nginxconf.RenderBySettings, Detail: section}); err != nil {
		// A render failure is critical (= the file is saved but nginx keeps the
		// old conf). Surface the error in the banner while noting that the
		// save itself did complete.
		redirBack("save ok / render failed: " + err.Error())
		return
	}
	if filesErr != nil {
		redirBack("save ok / its files could not be stored: " + filesErr.Error())
		return
	}

	// Avoid "no token" right after enabling community-bans and immediately BANning:
	// when terms accepted + submit_enabled / subscribe active and no
	// token exists yet, trigger an asynchronous register right after save.
	// This is redundant with the synchronous register at submit time, but
	// ensures the "save → BAN" flow from the settings page does not drop a row.
	if section == "community-bans" && h.CommunityBans != nil &&
		cur.CommunityBans.SpeaksToHub() &&
		strings.TrimSpace(cur.CommunityBans.Token) == "" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := h.CommunityBans.Register(ctx); err != nil {
				log.Printf("communitybans: post-save register: %v", err)
			}
		}()
	}

	// Subscribe just went off -> on: pull the feed now so the "共有 BAN" browse
	// list shows entries immediately rather than after the next hourly tick.
	// Runs async (= a slow / unreachable hub must not stall the save redirect);
	// Pull takes the client mutex, so it serialises with the periodic pull.  The
	// browse doc this populates needs no nginx reload; fetch_apply map
	// enforcement still does (maps are include-loaded), which is the operator's
	// step as usual.
	if communityPullNeeded && h.CommunityBans != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, err := h.CommunityBans.Pull(ctx); err != nil {
				log.Printf("communitybans: pull after subscribe enable: %v", err)
			}
		}()
	}

	// A rule added from an answer of the ask page: the history shows that
	// answer's button as made.
	if addedRule != nil {
		h.askNoteRuleAdded(r, addedRule.ID)
	}

	redirBack("")
}

// settingsTabs: the tabs /admin/settings/<tab>/ renders.  Any other name
// lands on the overview ("top").
var settingsTabs = map[string]bool{
	"top": true, "network": true, "global": true, "ua-filter": true, "ja4-verdicts": true,
	"honeypot": true, "bypass-ips": true, "bypass-paths": true, "web-bot-auth": true,
	"privacy-pass": true, "protected": true, "captcha": true, "challenge": true,
	"rate-limit": true, "deny-design": true, "geo": true, "asn": true, "custom-rules": true, "theme": true,
	"notifications": true, "retention": true, "performance": true, "community-bans": true,
	"sites": true, "gateway": true, "ai-advisor": true, "about": true,
}

// tabForSection maps a save form's ?section= value to the destination tab
// for the post-save redirect.  Most sections share the name; the branding /
// appearance forms live inside the theme tab, so they redirect there.  A
// section named with an underscore (rate_limit, deny_design) is the tab with
// a hyphen: redirected to as written, rate_limit landed on the overview.
func tabForSection(s string) string {
	if s == "branding" || s == "appearance" {
		return "theme"
	}
	if s == "custom-rules-add" {
		return "custom-rules"
	}
	return strings.ReplaceAll(s, "_", "-")
}

func (h *Handler) snapshotSettings() settings.Settings {
	// Load is atomic and the deref copies the struct, so no settingsMu needed
	// here — the lock now serializes writers only.
	return *h.cfg()
}

// SnapshotSettings: exported version of snapshotSettings. Entry point for safe
// access from non-handler packages (= communitybans's SettingsGetter callback etc.).
func (h *Handler) SnapshotSettings() settings.Settings { return h.snapshotSettings() }

// RelayListOff reads the relay list's switch from the live settings without
// copying them: relay.SetOff asks it on every address lookup, one per
// access-log line, where SnapshotSettings' copy of the whole struct would be
// the cost.
func (h *Handler) RelayListOff() bool { return h.cfg().IPGeo.RelayListOff }

// UpdateSettings: atomically modify + persist + in-memory swap a settings.Settings.
//  1. Re-load the latest from disk (= consistent with other processes / concurrent saves)
//  2. Apply the mutator
//  3. Atomic save to file
//  4. Publish the new snapshot (atomic Store under settingsMu)
//
// Returns ErrNoConfigPath and does nothing if ConfigPath is empty.
//
// Use: communitybans package's SettingsUpdate callback (= server-driven write-back
// of token / last_pulled_at / entries). Distinct from the web UI write path,
// but shares the same disk file + same in-memory state.
func (h *Handler) UpdateSettings(mutate func(*settings.Settings)) error {
	if h.ConfigPath == "" {
		return ErrNoConfigPath
	}
	if mutate == nil {
		return nil
	}
	_, err := h.mutateSettings(func(s *settings.Settings) error {
		mutate(s)
		return nil
	})
	return err
}

// ErrNoConfigPath: sentinel returned by UpdateSettings when Handler.ConfigPath is empty.
var ErrNoConfigPath = errors.New("handler: ConfigPath is empty (= cannot persist settings)")

// ---------------------------------------------------------------------------
// per-form apply
// ---------------------------------------------------------------------------

// isIPOrCIDR: is v an address or a CIDR?  The lists that take one -- the
// admin's and the metrics' allow lists, the bypass addresses, the addresses
// left out of the statistics -- checked the characters only, so "192.168.1",
// "10.0.0.0/33" or "::::" were saved under a success banner and then matched
// nothing: the renderer leaves out what nginx would refuse, and the admin's
// own check parses each entry the way this does.
func isIPOrCIDR(v string) bool {
	if strings.Contains(v, "/") {
		_, _, err := net.ParseCIDR(v)
		return err == nil
	}
	return net.ParseIP(v) != nil
}

// listenModeOf: returns the listen mode ("tcp" | "socket") from settings.Server.Bind.
func listenModeOf(s settings.Server) string {
	if strings.HasPrefix(s.Bind, "unix:") {
		return "socket"
	}
	return "tcp"
}

// socketPathOf: returns the path portion if bind is in unix: form; empty for TCP.
func socketPathOf(s settings.Server) string {
	if strings.HasPrefix(s.Bind, "unix:") {
		return strings.TrimPrefix(s.Bind, "unix:")
	}
	return ""
}

// defStr: returns fallback for an empty string. Used to format template defaults.
func defStr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// applyServerListenForm: receives the listen-mode form (= TCP / unix socket).
//
//	listen_mode  : "tcp" | "socket" radio.
//	tcp_bind     : bind IP for TCP (= "127.0.0.1" / "0.0.0.0" / a specific IP).
//	tcp_port     : port for TCP (= 1..65535).
//	socket_path  : absolute path for unix socket (= "/run/unmask/http.sock" etc.).
//	socket_mode  : octal file-mode string (= "0660" etc.). Empty = keep current.
//	socket_group : group owner name. Empty = keep current.
//
// The change is saved to config.yml but does not take effect on reload
// (= listen-side change requires systemctl restart unmask). The banner
// announces this.
func applyServerListenForm(s *settings.Server, r *http.Request, lang i18n.Lang) error {
	mode := strings.TrimSpace(r.FormValue("listen_mode"))
	switch mode {
	case "tcp":
		bind := strings.TrimSpace(r.FormValue("tcp_bind"))
		if bind == "" {
			bind = "127.0.0.1"
		}
		// An IP address and nothing else: IPv4, or IPv6 with or without its
		// brackets (the daemon listens on either).  The pattern this replaced
		// passed anything made of hex digits, dots, colons and slashes --
		// "10.0.0.0/8", "0.0.0.0:9477" -- and a daemon restarted on one of
		// those does not come back.  net.ParseIP, not netip: it takes no zone
		// ("fe80::1%eth0"), and a zone is free text that would reach nginx's
		// `server ...;` unquoted, like the socket path below.
		if net.ParseIP((settings.Server{Bind: bind}).TCPHost()) == nil {
			return fmt.Errorf("%s", i18n.Tf(lang, "err.listen_bind_invalid", bind))
		}
		port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("tcp_port")))
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%s", i18n.Tf(lang, "err.listen_port_invalid", r.FormValue("tcp_port")))
		}
		s.Bind = bind
		s.Port = port
	case "socket":
		path := strings.TrimSpace(r.FormValue("socket_path"))
		if path == "" || !strings.HasPrefix(path, "/") {
			return fmt.Errorf("%s", i18n.Tf(lang, "err.listen_socket_path", path))
		}
		// path injection guard: the bind value lands unquoted in
		// nginx upstream's `server {{ .UpstreamServer }};` (= http.conf.tmpl
		// :714).  A stray `;` / ` ` / `}` / `#` would close the directive or
		// the block and let an admin form save inject arbitrary http-scope
		// directives.  Reject anything outside a clean POSIX path.
		if strings.ContainsAny(path, "\"\\\x00\r\n\t ;{}#") {
			return fmt.Errorf("%s", i18n.Tf(lang, "err.listen_socket_path", path))
		}
		s.Bind = "unix:" + path
		// Port is meaningless here but we keep the existing value (= hint kept for switching back to TCP).
		mode := strings.TrimSpace(r.FormValue("socket_mode"))
		if mode != "" {
			// Octal-format check.
			if _, err := strconv.ParseUint(mode, 8, 32); err != nil {
				return fmt.Errorf("%s", i18n.Tf(lang, "err.listen_socket_mode", mode))
			}
			s.SocketMode = mode
		}
		grp := strings.TrimSpace(r.FormValue("socket_group"))
		// Empty group is OK (= save empty to keep default "nginx"). For non-empty,
		// only reject control chars (= existence check is deferred to LookupGroup
		// at startup; rejecting unknown groups at save time would block the
		// "groupadd later" workflow).
		if strings.ContainsAny(grp, "\"\\\x00\r\n /") {
			return fmt.Errorf("%s", i18n.Tf(lang, "err.listen_socket_group", grp))
		}
		s.SocketGroup = grp
	default:
		// Don't touch this for sections that have no listen form (= mode is empty).
		return nil
	}
	return nil
}

// adminIPsAllowAll reports whether the admin IP allowlist contains a /0
// entry (0.0.0.0/0, ::/0, ...), which admits every address and makes the
// list equivalent to empty.  Used by the settings network tab to surface a
// "looks restricted, is actually wide open" state.
func adminIPsAllowAll(list []string) bool {
	for _, e := range list {
		if strings.HasSuffix(strings.TrimSpace(e), "/0") {
			return true
		}
	}
	return false
}

func applyNetworkForm(n *settings.Nginx, r *http.Request, lang i18n.Lang, curIP, curHost string) error {
	// admin_allowed_ips / admin_allowed_hosts / metrics_allow_from all accept
	// empty (= empty means allow all), so a forgotten list never locks you out.
	// A NON-empty list that excludes the operator's own IP / Host is rejected
	// here to prevent a save-time self-lockout (curIP/curHost are this request's,
	// resolved the same way the /admin/* gate resolves them).
	allow, allowNotes, allowDis, allowCr, allowUp := formListWithNotesEnabled(r.Form["admin_allowed_ips"], r.Form["admin_allowed_ips_title"], r.Form["admin_allowed_ips_enabled"], r.Form["admin_allowed_ips_created_at"], r.Form["admin_allowed_ips_updated_at"])
	for _, a := range allow {
		if !isIPOrCIDR(a) {
			return &listFieldError{Field: "admin_allowed_ips", Value: a, Msg: i18n.Tf(lang, "err.admin_allow_invalid", a)}
		}
	}
	// The gate only enforces enabled rows, so the lockout check must judge the
	// same subset: disabling the one row that admits the operator is exactly
	// as much a lockout as deleting it -- unless the list goes effectively
	// empty, which (like an empty list) means "no restriction".
	if act := settings.EnabledValues(allow, allowDis); len(act) > 0 && !ipAllowed(curIP, act) {
		return &listFieldError{Field: "admin_allowed_ips", Msg: i18n.Tf(lang, "err.admin_lockout_ip", curIP)}
	}
	n.AdminAllowedIPs = allow
	n.AdminAllowedIPsTitle = allowNotes
	n.AdminAllowedIPsCreatedAt = allowCr
	n.AdminAllowedIPsUpdatedAt = allowUp
	n.AdminAllowedIPsDisabled = allowDis

	// Host allowlist (= which domains may reach /admin/* when one nginx serves
	// many vhosts).  Matched in-app, never written to nginx config -- so unlike
	// the IP lists it keeps backslashes (regex mode) and rejects a broken
	// pattern by name instead of dropping it into an empty, wide-open list.
	hosts, hostNotes, hostDis, hostsCr, hostsUp, hostErr := formHostListValidated(r.Form["admin_allowed_hosts"], r.Form["admin_allowed_hosts_title"], r.Form["admin_allowed_hosts_enabled"], r.Form["admin_allowed_hosts_created_at"], r.Form["admin_allowed_hosts_updated_at"], lang)
	if hostErr != nil {
		return hostErr
	}
	if act := settings.EnabledValues(hosts, hostDis); len(act) > 0 && !hostAllowed(curHost, act) {
		return &listFieldError{Field: "admin_allowed_hosts", Msg: i18n.Tf(lang, "err.admin_lockout_host", curHost)}
	}
	n.AdminAllowedHosts = hosts
	n.AdminAllowedHostsTitle = hostNotes
	n.AdminAllowedHostsCreatedAt = hostsCr
	n.AdminAllowedHostsUpdatedAt = hostsUp
	n.AdminAllowedHostsDisabled = hostDis

	// The admin's public address, which the links in mail are built on
	// (settings.ParseAdminPublicURL says what it may be).
	pub, err := settings.ParseAdminPublicURL(r.FormValue("admin_public_url"))
	if err != nil {
		return fmt.Errorf("%s", i18n.Tf(lang, "err.admin_public_url_invalid", strings.TrimSpace(r.FormValue("admin_public_url"))))
	}
	n.AdminPublicURL = pub

	mallow, mallowNotes, mallowDis, mallowCr, mallowUp := formListWithNotesEnabled(r.Form["metrics_allow_from"], r.Form["metrics_allow_from_title"], r.Form["metrics_allow_from_enabled"], r.Form["metrics_allow_from_created_at"], r.Form["metrics_allow_from_updated_at"])
	for _, a := range mallow {
		if !isIPOrCIDR(a) {
			return &listFieldError{Field: "metrics_allow_from", Value: a, Msg: i18n.Tf(lang, "err.metrics_allow_invalid", a)}
		}
	}
	n.MetricsAllowFrom = mallow
	n.MetricsAllowFromTitle = mallowNotes
	n.MetricsAllowFromCreatedAt = mallowCr
	n.MetricsAllowFromUpdatedAt = mallowUp
	n.MetricsAllowFromDisabled = mallowDis
	return nil
}

// formListWithNotesEnabled sanitizes the per-row values of a structured list
// field (= the value-rule-list UI) together with each row's note and enabled
// flag ("<name>_enabled" hidden inputs, "0" = off): trim, drop empty, dedup,
// order preserved.  The values are the caller's to check, every one: a value
// with a quote or a backslash was left out here, before that check could
// refuse it, and a list of that one row was saved as an empty one, which
// admits everybody.  The three slices ride the same index, so a dropped value must
// drop its note and flag too -- filtering them independently would slide
// every toggle onto the wrong row, and a toggle (or note) on the wrong
// address is worse than none.  Notes are stripped of the characters that
// would break the YAML the config is written as.  disabled comes back nil
// when every surviving row is enabled, keeping untouched configs in their
// old yml shape.
// listFieldError is a validation failure the UI can point at: which allowlist
// field failed, the offending row value (empty for a whole-field failure like a
// self-lockout, which no single row owns), and the message.  The save handler
// carries these into the draft so the error page can highlight the exact row
// and print the message beside it, not only in the page-top banner.
type listFieldError struct {
	Field string // form field name (admin_allowed_hosts / admin_allowed_ips / metrics_allow_from)
	Value string // offending row value; "" when the whole field is at fault
	Row   int    // the row's number (from 1), for a form whose rows no value tells apart
	Msg   string
}

func (e *listFieldError) Error() string { return e.Msg }

// netListDraft carries the three network-tab allowlist fields' submitted rows
// across the error redirect, so a rejected save re-renders what the operator
// typed instead of the last-saved list.  Only the fields the widget edits are
// carried (value / title / enabled per row); everything else on the tab is
// re-read from stored config, which a failed save never changed.
// listRows is one rule-list's submitted rows as the form sends them (parallel
// arrays).  The generic draft carries these so the error page can re-render a
// rejected save's input regardless of which tab or widget it came from.
// Actions / Sites are carried for the widgets that have those columns
// (challenge chains, per-site path rules); simple lists leave them empty.
type listRows struct {
	Values, Titles, Enabled, Actions, Sites []string
	// Verdicts / Rates: extra value columns some lists carry -- JA4's verdict,
	// the geo/asn rate-rule tables' per-row rate.  Empty for lists without them.
	Verdicts, Rates []string
	// CreatedAt / UpdatedAt: the rows' hidden unix-second stamps, so a re-save
	// from the error page keeps when each row was added and last edited.
	// Chains / IDs: JA4's per-row chain override and rename-safe row id.
	CreatedAt, UpdatedAt, Chains, IDs []string
}

// pathRow is one structured path/URL row rebuilt from a draft, in the shape the
// path-list overlays share (honeypot / protected / bypass-paths).
type pathRow struct {
	Path, Title, Action, Site string
	Disabled                  bool
	CreatedAt, UpdatedAt      int64
}

// draftPathRows zips a listRows into aligned path rows, dropping blank paths --
// the shared shape the structured path-list overlays map onto their own struct.
func draftPathRows(rows listRows) []pathRow {
	out := []pathRow{}
	for i, v := range rows.Values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		get := func(a []string) string {
			if i < len(a) {
				return strings.TrimSpace(a[i])
			}
			return ""
		}
		out = append(out, pathRow{
			Path:      v,
			Title:     get(rows.Titles),
			Action:    get(rows.Actions),
			Site:      get(rows.Sites),
			Disabled:  i < len(rows.Enabled) && rows.Enabled[i] == "0",
			CreatedAt: draftStamp(get(rows.CreatedAt)),
			UpdatedAt: draftStamp(get(rows.UpdatedAt)),
		})
	}
	return out
}

// sectionListDraft is the section-agnostic draft carried across a rejected
// save's redirect: the submitted rows of every rule-list on that section, which
// rows to open (Focus), and where the validation error is.
type sectionListDraft struct {
	Section string
	Lists   map[string]listRows // keyed by the rule-list's form field name
	Focus   []string
	// ErrField / ErrValue / ErrMsg locate the validation failure so the error
	// page can highlight the exact row (ErrValue "" = the whole field) and
	// print the message beside it.
	ErrField, ErrValue, ErrMsg string
}

const netListDraftFlash = "netdraft"

// ruleListSpec describes one rule-list widget for the error-preserve mechanism:
// the form field names it submits (the value field doubles as the list's
// data-rule-name and the ErrField the template matches on) and the closure that
// writes a restored draft back into cur.  Title/Enabled/Action/Site are left
// empty for lists that lack that column.  A per-list spec rather than a
// name+"_suffix" convention because the field names are NOT uniform -- honeypot
// submits its value as honeypot_url_path but its title as honeypot_url_title.
type ruleListSpec struct {
	Name                         string // value field == data-rule-name == ErrField
	Title, Enabled, Action, Site string // parallel form field names ("" if absent)
	Verdict                      string // JA4's second value column ("" for the rest)
	Rate                         string // geo/asn per-row rate column ("" for the rest)
	CreatedAt, UpdatedAt         string // the rows' hidden stamp fields ("" if absent)
	Chain, ID                    string // JA4's chain override and row id ("" for the rest)
	Overlay                      func(c *settings.Settings, rows listRows)
}

// simpleFields fills a spec's parallel field names from the value/data-rule
// name via the common "<name>_title / _enabled" convention (network, bypass,
// ua-filter).  Structured lists set their fields explicitly instead.
func simpleFields(name string, overlay func(*settings.Settings, listRows)) ruleListSpec {
	return ruleListSpec{Name: name, Title: name + "_title", Enabled: name + "_enabled",
		CreatedAt: name + "_created_at", UpdatedAt: name + "_updated_at", Overlay: overlay}
}

// ruleListRegistry maps a save section to the rule-list widgets on it.  Adding a
// tab to the "keep my input + highlight the error" behaviour is one entry here.
var ruleListRegistry = map[string][]ruleListSpec{
	"network": {
		simpleFields("admin_allowed_ips", func(c *settings.Settings, rows listRows) {
			overlayStrList(rows, &c.Nginx.AdminAllowedIPs, &c.Nginx.AdminAllowedIPsTitle, &c.Nginx.AdminAllowedIPsDisabled, &c.Nginx.AdminAllowedIPsCreatedAt, &c.Nginx.AdminAllowedIPsUpdatedAt)
		}),
		simpleFields("admin_allowed_hosts", func(c *settings.Settings, rows listRows) {
			overlayStrList(rows, &c.Nginx.AdminAllowedHosts, &c.Nginx.AdminAllowedHostsTitle, &c.Nginx.AdminAllowedHostsDisabled, &c.Nginx.AdminAllowedHostsCreatedAt, &c.Nginx.AdminAllowedHostsUpdatedAt)
		}),
		simpleFields("metrics_allow_from", func(c *settings.Settings, rows listRows) {
			overlayStrList(rows, &c.Nginx.MetricsAllowFrom, &c.Nginx.MetricsAllowFromTitle, &c.Nginx.MetricsAllowFromDisabled, &c.Nginx.MetricsAllowFromCreatedAt, &c.Nginx.MetricsAllowFromUpdatedAt)
		}),
		// A row is four fields: the ranges ride the draft's "Verdict" slot
		// and the header its "Action", the columns the page has them in.
		{Name: "lb_extra_id", Title: "lb_extra_label", Enabled: "lb_extra_enabled", Verdict: "lb_extra_cidrs", Action: "lb_extra_header",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.TrustedLBExtra = overlayLBExtra(rows)
			}},
	},
	"sites": {
		simpleFields("site_defined", func(c *settings.Settings, rows listRows) {
			overlayStrList(rows, &c.Sites.Defined, &c.Sites.DefinedTitle, &c.Sites.DefinedDisabled, &c.Sites.DefinedCreatedAt, &c.Sites.DefinedUpdatedAt)
		}),
	},
	"bypass-ips": {
		// Not the name+"_suffix" convention: the page posts this list's
		// columns as bypass_title / bypass_enabled / bypass_*_at.  Read under
		// the conventional names they were absent, so a rejected save's page
		// showed every row enabled and untitled, and a re-save switched the
		// disabled rows on.
		{Name: "bypass_ip", Title: "bypass_title", Enabled: "bypass_enabled",
			CreatedAt: "bypass_created_at", UpdatedAt: "bypass_updated_at",
			Overlay: func(c *settings.Settings, rows listRows) {
				overlayStrList(rows, &c.Nginx.BypassIPs, &c.Nginx.BypassIPsTitle, &c.Nginx.BypassIPsDisabled, &c.Nginx.BypassIPsCreatedAt, &c.Nginx.BypassIPsUpdatedAt)
			}},
		// A value and a title per row, nothing else (no switch, no stamps).
		{Name: "stats_exclude_ips", Title: "stats_exclude_ips_title",
			Overlay: func(c *settings.Settings, rows listRows) {
				overlayStrList(rows, &c.Nginx.StatsExcludeIPs, &c.Nginx.StatsExcludeIPsTitle, nil, nil, nil)
			}},
	},
	"ua-filter": {
		simpleFields("white_extra", func(c *settings.Settings, rows listRows) {
			overlayStrList(rows, &c.Nginx.SearchBots.Extra, &c.Nginx.SearchBots.ExtraTitle, &c.Nginx.SearchBots.ExtraDisabled, &c.Nginx.SearchBots.ExtraCreatedAt, &c.Nginx.SearchBots.ExtraUpdatedAt)
		}),
		func() ruleListSpec {
			sp := simpleFields("black_extra", func(c *settings.Settings, rows listRows) {
				overlayStrList(rows, &c.Nginx.ChallengeTargets.Extra, &c.Nginx.ChallengeTargets.ExtraTitle, &c.Nginx.ChallengeTargets.ExtraDisabled, &c.Nginx.ChallengeTargets.ExtraCreatedAt, &c.Nginx.ChallengeTargets.ExtraUpdatedAt)
				// The per-row chain, aligned with the rows kept: without it the
				// error page showed each action one row off where a row had
				// been removed, and a re-save stored them that way.
				c.Nginx.ChallengeTargets.ExtraAction = draftColumn(rows, rows.Actions)
			})
			sp.Action = "black_extra_action"
			return sp
		}(),
	},
	"honeypot": {
		{Name: "honeypot_url_path", CreatedAt: "honeypot_url_created_at", UpdatedAt: "honeypot_url_updated_at", Title: "honeypot_url_title", Enabled: "honeypot_url_enabled", Action: "honeypot_url_action", Site: "honeypot_url_site",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.Honeypot.URLs = overlayHoneypot(rows)
			}},
	},
	"protected": {
		// Mode == action for protected paths, so the shared "Action" slot of the
		// draft carries the row's mode (the protected_mode field).
		{Name: "protected_path", CreatedAt: "protected_created_at", UpdatedAt: "protected_updated_at", Title: "protected_title", Enabled: "protected_enabled", Action: "protected_mode", Site: "protected_site",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.ProtectedPaths.Paths = overlayProtected(rows)
			}},
	},
	"bypass-paths": {
		// The row's methods picker rides the draft's shared "Action" slot, as
		// the protected paths' mode does.
		{Name: "bp_path", CreatedAt: "bp_created_at", UpdatedAt: "bp_updated_at", Title: "bp_title", Enabled: "bp_enabled", Action: "bp_methods", Site: "bp_site",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.BypassPaths.Paths = overlayBypassPaths(rows)
			}},
	},
	// geo / asn carry a country/ASN list (own validation, banner-only) plus an
	// exempt-path list that shares the BypassPath shape -- the exempt list gets
	// the full treatment here.
	"geo": {
		{Name: "geo_country", CreatedAt: "geo_created_at", UpdatedAt: "geo_updated_at", Title: "geo_label", Enabled: "geo_enabled", Action: "geo_action", Rate: "geo_rate",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.Geo.Rules = overlayGeoRules(rows)
			}},
		{Name: "gx_path", CreatedAt: "gx_created_at", UpdatedAt: "gx_updated_at", Title: "gx_title", Enabled: "gx_enabled", Site: "gx_site",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.Geo.ExemptPaths = overlayBypassPaths(rows)
			}},
	},
	"asn": {
		{Name: "asn_number", CreatedAt: "asn_created_at", UpdatedAt: "asn_updated_at", Title: "asn_label", Enabled: "asn_enabled", Action: "asn_action", Rate: "asn_rate",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.Asn.Rules = overlayAsnRules(rows)
			}},
		{Name: "ax_path", CreatedAt: "ax_created_at", UpdatedAt: "ax_updated_at", Title: "ax_title", Enabled: "ax_enabled", Site: "ax_site",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.Asn.ExemptPaths = overlayBypassPaths(rows)
			}},
	},
	"ja4-verdicts": {
		{Name: "ja4_extra_pat", Title: "ja4_extra_title", Enabled: "ja4_extra_enabled", Action: "ja4_extra_action", Verdict: "ja4_extra_verd",
			CreatedAt: "ja4_extra_created_at", UpdatedAt: "ja4_extra_updated_at", Chain: "ja4_extra_action_chain", ID: "ja4_extra_id",
			Overlay: func(c *settings.Settings, rows listRows) {
				c.Nginx.JA4Verdicts.Extra = overlayJA4(rows)
				// The parallel columns the render reads alongside Extra, each
				// aligned with the rows kept.
				c.Nginx.JA4Verdicts.ExtraTitle = draftColumn(rows, rows.Titles)
				c.Nginx.JA4Verdicts.ExtraDisabled = draftDisabled(rows)
				c.Nginx.JA4Verdicts.ExtraCreatedAt = draftStamps(rows, rows.CreatedAt)
				c.Nginx.JA4Verdicts.ExtraUpdatedAt = draftStamps(rows, rows.UpdatedAt)
				c.Nginx.JA4Verdicts.ExtraAction = draftColumn(rows, rows.Chains)
			}},
	},
}

// overlayJA4 rebuilds the JA4 verdict list from a restored draft: pattern +
// verdict + action per row, blanks dropped.
func overlayJA4(rows listRows) []settings.JA4VerdictExtraRule {
	out := []settings.JA4VerdictExtraRule{}
	for i, p := range rows.Values {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		col := func(a []string) string {
			if i < len(a) {
				return strings.TrimSpace(a[i])
			}
			return ""
		}
		id, _ := strconv.Atoi(col(rows.IDs))
		out = append(out, settings.JA4VerdictExtraRule{ID: id, Pattern: p, Verdict: col(rows.Verdicts), Action: col(rows.Actions)})
	}
	return out
}

// overlayLBExtra rebuilds the custom LB rows from a restored draft, as typed.
// Also the one without an id, which the other lists would take for blank: it
// may be the row the error is about.
func overlayLBExtra(rows listRows) []settings.TrustedLBExtra {
	out := []settings.TrustedLBExtra{}
	for i, id := range rows.Values {
		col := func(a []string) string {
			if i < len(a) {
				return strings.TrimSpace(a[i])
			}
			return ""
		}
		e := settings.TrustedLBExtra{ID: strings.TrimSpace(id), Label: col(rows.Titles), Header: col(rows.Actions),
			Disabled: i < len(rows.Enabled) && rows.Enabled[i] == "0"}
		if c := col(rows.Verdicts); c != "" {
			e.CIDRs = []string{c}
		}
		if e.ID+e.Label+e.Header == "" && e.CIDRs == nil {
			continue
		}
		out = append(out, e)
	}
	return out
}

// draftRatePtr is the inverse of rateStr: "" -> nil (inherit the default), a
// number -> that cap.  Junk parses as nil rather than erroring; this only feeds
// the redisplay of a rejected save, and the real validation already ran.
func draftRatePtr(s string) *int {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if v, err := strconv.Atoi(s); err == nil {
		return &v
	}
	return nil
}

// overlayGeoRules rebuilds the country rule table from a restored draft so the
// error page shows the typed country / label / action / rate back.
func overlayGeoRules(rows listRows) []settings.GeoRule {
	out := []settings.GeoRule{}
	for i, v := range rows.Values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		col := func(a []string) string {
			if i < len(a) {
				return strings.TrimSpace(a[i])
			}
			return ""
		}
		out = append(out, settings.GeoRule{
			Country:    v,
			Label:      col(rows.Titles),
			Action:     col(rows.Actions),
			RatePerMin: draftRatePtr(col(rows.Rates)),
			Enabled:    !(i < len(rows.Enabled) && rows.Enabled[i] == "0"),
			CreatedAt:  draftStamp(col(rows.CreatedAt)),
			UpdatedAt:  draftStamp(col(rows.UpdatedAt)),
		})
	}
	return out
}

// overlayAsnRules rebuilds the ASN rule table from a restored draft.  The value
// column round-trips through asnCustomRuleView: "AS<n>" / a bare number becomes
// an ASN rule, anything else an org rule -- the same shape the view reads back.
func overlayAsnRules(rows listRows) []settings.AsnRule {
	out := []settings.AsnRule{}
	for i, v := range rows.Values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		col := func(a []string) string {
			if i < len(a) {
				return strings.TrimSpace(a[i])
			}
			return ""
		}
		rule := settings.AsnRule{
			Label:      col(rows.Titles),
			Action:     col(rows.Actions),
			RatePerMin: draftRatePtr(col(rows.Rates)),
			Enabled:    !(i < len(rows.Enabled) && rows.Enabled[i] == "0"),
			CreatedAt:  draftStamp(col(rows.CreatedAt)),
			UpdatedAt:  draftStamp(col(rows.UpdatedAt)),
		}
		num := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "AS"), "as"))
		if n, err := strconv.ParseUint(num, 10, 32); err == nil && n != 0 {
			rule.ASN = uint(n)
		} else {
			rule.Org = v
		}
		out = append(out, rule)
	}
	return out
}

// draftDisabled builds the parallel disabled slice for a restored list, aligned
// to its non-empty values (nil when nothing is disabled).
func draftDisabled(rows listRows) []bool {
	out := []bool{}
	any := false
	for i, v := range rows.Values {
		if strings.TrimSpace(v) == "" {
			continue
		}
		off := i < len(rows.Enabled) && rows.Enabled[i] == "0"
		out = append(out, off)
		any = any || off
	}
	if !any {
		return nil
	}
	return out
}

// overlayHoneypot / overlayProtected / overlayBypassPaths rebuild a structured
// path list from a restored draft, mapping the shared pathRow shape onto each
// list's own struct (the render then rebuilds the rows natively).
func overlayHoneypot(rows listRows) []settings.HoneypotURL {
	out := []settings.HoneypotURL{}
	for _, p := range draftPathRows(rows) {
		out = append(out, settings.HoneypotURL{Path: p.Path, Title: p.Title, Action: p.Action, Site: p.Site, Disabled: p.Disabled, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt})
	}
	return out
}

func overlayProtected(rows listRows) []settings.ProtectedPath {
	out := []settings.ProtectedPath{}
	for _, p := range draftPathRows(rows) {
		// p.Action carries the protected_mode field (mode == action); an
		// invalid / empty value resolves to the default in the render layer.
		mode := p.Action
		if !nginxconf.IsValidProtectedMode(mode) {
			mode = "" // blank = follow the tab default
		}
		out = append(out, settings.ProtectedPath{Path: p.Path, Title: p.Title, Mode: mode, Site: p.Site, Disabled: p.Disabled, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt})
	}
	return out
}

func overlayBypassPaths(rows listRows) []settings.BypassPath {
	out := []settings.BypassPath{}
	for _, p := range draftPathRows(rows) {
		// p.Action carries the bypass-paths rows' methods picker; the
		// exempt-path lists that share this overlay submit none.
		out = append(out, settings.BypassPath{Path: p.Path, Title: p.Title, Site: p.Site, Disabled: p.Disabled, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
			SafeMethodsOnly: p.Action == bypassMethodsSafe})
	}
	return out
}

// pathsOfHoneypot / pathsOfProtected / pathsOfBypass extract the stored value
// column of a structured path list, for the changed-row diff.
func pathsOfHoneypot(u []settings.HoneypotURL) []string {
	out := make([]string, len(u))
	for i, x := range u {
		out[i] = x.Path
	}
	return out
}

func pathsOfProtected(u []settings.ProtectedPath) []string {
	out := make([]string, len(u))
	for i, x := range u {
		out[i] = x.Path
	}
	return out
}

func pathsOfBypass(u []settings.BypassPath) []string {
	out := make([]string, len(u))
	for i, x := range u {
		out[i] = x.Path
	}
	return out
}

func countriesOfGeo(u []settings.GeoRule) []string {
	out := make([]string, len(u))
	for i, x := range u {
		out[i] = x.Country
	}
	return out
}

// valuesOfAsn mirrors asnCustomRuleView's value column ("AS<n>" or the org
// string), so the changed-row diff compares like against like.
func valuesOfAsn(u []settings.AsnRule) []string {
	out := make([]string, len(u))
	for i, x := range u {
		if x.ASN != 0 {
			out[i] = "AS" + strconv.FormatUint(uint64(x.ASN), 10)
		} else {
			out[i] = x.Org
		}
	}
	return out
}

// ruleListSpecFor finds a section's spec for a value/data-rule name.
func ruleListSpecFor(section, name string) (ruleListSpec, bool) {
	for _, sp := range ruleListRegistry[section] {
		if sp.Name == name {
			return sp, true
		}
	}
	return ruleListSpec{}, false
}

// overlayStrList writes submitted rows into a value slice and its parallel
// title / disabled / timestamp slices (nil pointers are skipped for lists that
// lack that column).  Values render verbatim, including the invalid one the
// error names; timestamps are cleared because a draft row has no save time yet.
func overlayStrList(rows listRows, val, title *[]string, dis *[]bool, cr, up *[]int64) {
	clean := rows.Values[:0:0]
	for _, v := range rows.Values {
		if strings.TrimSpace(v) != "" {
			clean = append(clean, v)
		}
	}
	if len(clean) == 0 && rows.Values == nil {
		return
	}
	*val = clean
	if title != nil {
		*title = rows.Titles
	}
	if dis != nil {
		if len(rows.Enabled) == 0 {
			*dis = nil
		} else {
			out := make([]bool, len(clean))
			any := false
			for i := range out {
				off := i < len(rows.Enabled) && rows.Enabled[i] == "0"
				out[i] = off
				any = any || off
			}
			if any {
				*dis = out
			} else {
				*dis = nil
			}
		}
	}
	if cr != nil {
		*cr = draftStamps(rows, rows.CreatedAt)
	}
	if up != nil {
		*up = draftStamps(rows, rows.UpdatedAt)
	}
}

// draftColumn: a parallel string column of a restored draft, aligned with the
// rows overlays keep (blank values dropped), nil when the column was not sent.
func draftColumn(rows listRows, col []string) []string {
	if len(col) == 0 {
		return nil
	}
	out := []string{}
	for i, v := range rows.Values {
		if strings.TrimSpace(v) == "" {
			continue
		}
		c := ""
		if i < len(col) {
			c = strings.TrimSpace(col[i])
		}
		out = append(out, c)
	}
	return out
}

// draftStamps: a parallel unix-second column, aligned like draftColumn.
func draftStamps(rows listRows, col []string) []int64 {
	if len(col) == 0 {
		return nil
	}
	out := []int64{}
	for i, v := range rows.Values {
		if strings.TrimSpace(v) == "" {
			continue
		}
		var c string
		if i < len(col) {
			c = col[i]
		}
		out = append(out, draftStamp(c))
	}
	return out
}

// draftStamp parses one stamp of a draft; 0 (unknown) when it does not parse.
func draftStamp(v string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// changedListValues returns the submitted values, across the given fields, that
// are not already in the stored list -- i.e. the rows the operator added or
// edited.  stored maps a form field name to its pre-save values; form is the
// POST.  Comparison is on the raw stored form (markers and all), which is what
// both sides carry.
func changedListValues(stored map[string][]string, form url.Values) []string {
	var out []string
	seen := map[string]bool{}
	for field, prev := range stored {
		was := map[string]bool{}
		for _, v := range prev {
			was[strings.TrimSpace(v)] = true
		}
		for _, v := range form[field] {
			v = strings.TrimSpace(v)
			if v == "" || was[v] || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// setSectionDraft stashes the submitted rows of every rule-list on a section in
// a flash cookie.  It silently does nothing if the payload would be too large
// for a cookie -- the draft is a convenience, and its absence just falls back
// to reload-from-stored rather than breaking the redirect.
func setSectionDraft(w http.ResponseWriter, r *http.Request, base, section string, form url.Values, focus []string, errField, errValue, errMsg string) {
	if len(ruleListRegistry[section]) == 0 {
		return
	}
	d := sectionListDraft{
		Section:  section,
		Lists:    map[string]listRows{},
		Focus:    focus,
		ErrField: errField, ErrValue: errValue, ErrMsg: errMsg,
	}
	pick := func(field string) []string {
		if field == "" {
			return nil
		}
		return form[field]
	}
	for _, sp := range ruleListRegistry[section] {
		d.Lists[sp.Name] = listRows{
			Values:   form[sp.Name],
			Titles:   pick(sp.Title),
			Enabled:  pick(sp.Enabled),
			Actions:  pick(sp.Action),
			Sites:    pick(sp.Site),
			Verdicts: pick(sp.Verdict),
			Rates:    pick(sp.Rate),
			// The stamps and JA4's chain / id, so a re-save from the error
			// page stores what the operator's rows held.
			CreatedAt: pick(sp.CreatedAt),
			UpdatedAt: pick(sp.UpdatedAt),
			Chains:    pick(sp.Chain),
			IDs:       pick(sp.ID),
		}
	}
	b, err := json.Marshal(d)
	if err != nil {
		return
	}
	// The cookie carries the draft when it fits, else the id of a copy kept
	// by the daemon (settings_draft_store.go): a long list no longer loses the
	// operator's rows to the cookie's size.
	if v := draftFlashValue(string(b)); v != "" {
		setFlash(w, r, base, netListDraftFlash, v)
	}
}

// refusedForm is what the page that sent a form is told when it cannot be
// saved: what is wrong and, for a list, the row at fault by its place among
// the rows that were sent.  An error of a whole list names no row.
func refusedForm(form url.Values, err error) map[string]any {
	out := map[string]any{"error": err.Error()}
	var lfe *listFieldError
	if !errors.As(err, &lfe) {
		return out
	}
	if lfe.Row > 0 {
		out["field"], out["row"] = lfe.Field, lfe.Row-1
		return out
	}
	if lfe.Value == "" {
		return out
	}
	cidrs := form["lb_extra_cidrs"]
	for i, v := range form[lfe.Field] {
		key := strings.TrimSpace(v)
		if lfe.Field == "lb_extra_id" { // the one list whose rows are not named by one field
			c := ""
			if i < len(cidrs) {
				c = strings.TrimSpace(cidrs[i])
			}
			key = lbRowKey(key, c)
		}
		if key == lfe.Value {
			out["field"], out["row"] = lfe.Field, i
			break
		}
	}
	return out
}

// netDraftView is what the render needs from a restored draft: which rows to
// open (focus), and where the validation error is (field / value / message).
type netDraftView struct {
	Focus                      map[string]bool
	ErrField, ErrValue, ErrMsg string
}

// overlaySectionDraft applies a stored draft onto the settings view being
// rendered, but only when its section matches the tab in view (a stale draft
// from another tab is ignored).  Returns the focus set and located error for
// the template to highlight.
func overlaySectionDraft(c *settings.Settings, section, raw string) netDraftView {
	var d sectionListDraft
	if json.Unmarshal([]byte(raw), &d) != nil || d.Section != section {
		return netDraftView{}
	}
	for name, rows := range d.Lists {
		if sp, ok := ruleListSpecFor(section, name); ok {
			sp.Overlay(c, rows)
		}
	}
	focus := map[string]bool{}
	for _, v := range d.Focus {
		focus[v] = true
	}
	return netDraftView{Focus: focus, ErrField: d.ErrField, ErrValue: d.ErrValue, ErrMsg: d.ErrMsg}
}

// formHostListValidated parses the admin_allowed_hosts list.  It differs from
// formListWithNotesEnabled in two ways that matter for this field specifically:
//
//   - Backslashes are kept.  The shared parser drops any value containing one,
//     which is right for lists that end up in the nginx config but wrong here:
//     this list is matched in-app (see hostMatchesPattern), so a regex like
//     "web\d+-[a-z]+" is both safe and the whole point of the mode toggle.
//     The old behaviour dropped such a value silently, leaving an empty list
//     that then saved as "no restriction" under a green "saved" banner.
//
//   - A value that cannot work is REJECTED, not dropped.  A regex that does
//     not compile is named in an error so the operator can fix it, rather than
//     vanishing.  Only NUL/CR/LF are refused outright (they cannot occur in a
//     real Host header and would corrupt the stored list).
//
// Returns a non-nil error on the first unusable entry; the caller surfaces it
// and does not save, so a bad pattern never empties the list.
func formHostListValidated(vals, notes, enabled, created, updated []string, lang i18n.Lang) (
	outVals, outNotes []string, outDisabled []bool, outCreated, outUpdated []int64, err error,
) {
	noteClean := strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/")
	seen := map[string]bool{}
	anyOff := false
	anyDate := false
	now := time.Now().Unix()
	for i, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		if strings.ContainsAny(v, "\x00\r\n") {
			return nil, nil, nil, nil, nil, &listFieldError{Field: "admin_allowed_hosts", Value: v, Msg: i18n.Tf(lang, "err.admin_host_invalid", v)}
		}
		// Validate the entry the same way it will be read at match time: a
		// regex-mode value must compile in its anchored form, or it would
		// silently match nothing.
		if settings.PatternModeOf(v) == settings.ModeRegex {
			if _, e := regexp.Compile("(?i)^(?:" + v + ")$"); e != nil {
				// Two %s: the offending value, and the exact: suggestion that
				// echoes it back.
				return nil, nil, nil, nil, nil, &listFieldError{Field: "admin_allowed_hosts", Value: v, Msg: i18n.Tf(lang, "err.admin_host_bad_regex", v, v)}
			}
		}
		seen[v] = true
		note := ""
		if i < len(notes) {
			note = noteClean.Replace(strings.TrimSpace(notes[i]))
		}
		off := i < len(enabled) && enabled[i] == "0"
		var cr, up int64
		if i < len(created) {
			cr, _ = strconv.ParseInt(strings.TrimSpace(created[i]), 10, 64)
		}
		if i < len(updated) {
			up, _ = strconv.ParseInt(strings.TrimSpace(updated[i]), 10, 64)
		}
		if cr <= 0 {
			cr = now
		}
		up = clampUpdatedAt(up, cr, now)
		outVals = append(outVals, v)
		outNotes = append(outNotes, note)
		outDisabled = append(outDisabled, off)
		outCreated = append(outCreated, cr)
		outUpdated = append(outUpdated, up)
		anyOff = anyOff || off
		anyDate = anyDate || up > 0
	}
	if !anyDate {
		outUpdated = nil
	}
	if !anyOff {
		outDisabled = nil
	}
	return outVals, outNotes, outDisabled, outCreated, outUpdated, nil
}

func formListWithNotesEnabled(vals, notes, enabled, created, updated []string) (
	outVals, outNotes []string, outDisabled []bool, outCreated, outUpdated []int64,
) {
	noteClean := strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/")
	seen := map[string]bool{}
	anyOff := false
	anyDate := false
	now := time.Now().Unix()
	for i, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		note := ""
		if i < len(notes) {
			note = noteClean.Replace(strings.TrimSpace(notes[i]))
		}
		off := i < len(enabled) && enabled[i] == "0"
		var cr, up int64
		if i < len(created) {
			cr, _ = strconv.ParseInt(strings.TrimSpace(created[i]), 10, 64)
		}
		if i < len(updated) {
			up, _ = strconv.ParseInt(strings.TrimSpace(updated[i]), 10, 64)
		}
		if cr <= 0 {
			cr = now
		}
		up = clampUpdatedAt(up, cr, now)
		outVals = append(outVals, v)
		outNotes = append(outNotes, note)
		outDisabled = append(outDisabled, off)
		outCreated = append(outCreated, cr)
		outUpdated = append(outUpdated, up)
		anyOff = anyOff || off
		anyDate = anyDate || up > 0
	}
	if !anyDate {
		outUpdated = nil
	}
	if !anyOff {
		outDisabled = nil
	}
	return outVals, outNotes, outDisabled, outCreated, outUpdated
}

// Common mmdb locations. Searched in priority order by the UI.
var ipgeoCommonGeoPaths = []string{
	"/usr/share/GeoIP/GeoLite2-City.mmdb",
	"/usr/share/GeoIP/GeoLite2-Country.mmdb",
	"/var/lib/GeoIP/GeoLite2-City.mmdb",
	"/var/lib/GeoIP/GeoLite2-Country.mmdb",
	"/etc/unmask/ipgeo/GeoLite2-City.mmdb",
	"/etc/unmask/ipgeo/GeoLite2-Country.mmdb",
}
var ipgeoCommonASNPaths = []string{
	"/usr/share/GeoIP/GeoLite2-ASN.mmdb",
	"/var/lib/GeoIP/GeoLite2-ASN.mmdb",
	"/etc/unmask/ipgeo/GeoLite2-ASN.mmdb",
}

// IPGeoPathInfo: existence status + vendor detection for one known mmdb path.
// Vendor / DatabaseType come from ipgeo.InspectMMDB so the UI can show
// "MaxMind GeoLite2-Country" vs "DB-IP Country Lite" badges on each row.
type IPGeoPathInfo struct {
	Path         string
	Exists       bool
	MTime        string // RFC-like ("2006-01-02 15:04 UTC") -- noscript fallback
	MTimeTS      int64  // unix sec UTC; template emits <time class="js-datetime" data-ts="..."> and JS formats it in browser TZ
	Size         string // human-readable ("4.0 MB")
	Vendor       string // "MaxMind" / "DB-IP" / "IP2Location" / "Unknown" / "" (= unreadable)
	DatabaseType string // raw mmdb DatabaseType (e.g. "DBIP-Country-Lite")
	BuildTime    string // YYYY-MM-DD UTC from mmdb metadata (= snapshot date, not file mtime)
}

// ipgeoMode: which network-tab radio applies given the configured path.
//
// allowNone=false (= country DB; never optional):
//   - empty / DefaultMMDBPath -> "dbip"
//   - anything else           -> "custom"
//
// allowNone=true (= ASN DB; the operator may turn it off entirely):
//   - empty                   -> "none"
//   - DefaultASNPath          -> "dbip"
//   - anything else           -> "custom"
func ipgeoMode(path, defaultPath string, allowNone bool) string {
	if path == "" {
		if allowNone {
			return "none"
		}
		return "dbip"
	}
	if path == defaultPath {
		return "dbip"
	}
	return "custom"
}

// scanIPGeoPaths: stats the candidate list and returns **only existing files**.
// Drop non-existent paths since the UI has nothing useful to show.
//
// excludePrefix: file paths starting with this string are skipped, even if
// they exist.  Used to keep the dbip-managed directory
// (= /var/lib/unmask/ipgeo/) out of the "custom path" candidates — that
// directory belongs to the radio's DB-IP mode, surfacing it under custom
// would confuse the operator.
//
// If currentPath is non-empty, not in the common candidates, not under the
// excluded prefix, and the file exists, append it at the tail (= ensures a
// file placed in an unexpected directory still shows up).  If currentPath
// does not exist, do not append.
func scanIPGeoPaths(paths []string, currentPath, excludePrefix string, loc *time.Location) []IPGeoPathInfo {
	out := make([]IPGeoPathInfo, 0, len(paths)+1)
	seen := map[string]bool{}
	excluded := func(p string) bool {
		return excludePrefix != "" && strings.HasPrefix(p, excludePrefix)
	}
	for _, p := range paths {
		if excluded(p) {
			continue
		}
		if info, ok := buildIPGeoPathInfo(p, loc); ok {
			out = append(out, info)
			seen[p] = true
		}
	}
	if currentPath != "" && !seen[currentPath] && !excluded(currentPath) {
		if info, ok := buildIPGeoPathInfo(currentPath, loc); ok {
			out = append(out, info)
		}
	}
	return out
}

// buildIPGeoPathInfo: stat + mmdb metadata into a single IPGeoPathInfo.
// Returns (zero, false) when the file is missing.  Metadata-parse failures
// (= a non-mmdb file at the path) still return the row with empty Vendor
// / DatabaseType so the UI can flag "unreadable".
func buildIPGeoPathInfo(p string, loc *time.Location) (IPGeoPathInfo, bool) {
	if loc == nil {
		loc = time.UTC
	}
	st, err := osStat(p)
	if err != nil {
		return IPGeoPathInfo{}, false
	}
	row := IPGeoPathInfo{
		Path:    p,
		Exists:  true,
		MTime:   st.ModTime().In(loc).Format("2006-01-02 15:04 MST"),
		MTimeTS: st.ModTime().Unix(),
		Size:    humanSize(st.Size()),
	}
	if info, err := ipgeo.InspectMMDB(p); err == nil {
		row.Vendor = info.Vendor
		row.DatabaseType = info.DatabaseType
		if !info.BuildTime.IsZero() {
			row.BuildTime = info.BuildTime.Format("2006-01-02")
		}
	}
	return row, true
}

// LBPresetView: display struct for a built-in LB preset passed to the settings template.
type LBPresetView struct {
	ID        string
	Label     string
	CIDRCount int
	CIDRs     []string // actual IP / CIDR list (= shown when details is expanded)
	// Hops: the load balancer's own addresses, read past in X-Forwarded-For
	// (nginxconf.LBIPRange.XFFHops); listed under the proxies' ranges.
	Hops      []string
	Source    string // distribution URL
	Header    string
	Enabled   bool
	AddedIn   string // "since vX.Y.Z" label
	UpdatedIn string // "updated vX.Y.Z" label: the last release that changed the entry
	IsNew     bool   // added after the operator's last save
	NoteKey   string // i18n key of the line under the name ("" = none), see lbPresetNotes
}

// lbPresetNotes: what the network tab says under a preset whose name does not
// tell an operator whether it is theirs.  CloudFront is there twice.
var lbPresetNotes = map[string]string{
	"cloudfront":     "settings.network.lb_note_cloudfront",
	"aws_cloudfront": "settings.network.lb_note_aws_cloudfront",
}

// LBExtraView: display struct for custom (= user-added) LBs. CIDRs are joined
// as CSV and shown in a single input.
type LBExtraView struct {
	Key      string // what a refused save points at the row by (lbRowKey)
	ID       string
	Label    string
	CIDRs    string
	Header   string
	Disabled bool
}

// buildLBPresetView: merge built-in presets (= nginxconf.LBPresets) with
// TrustedLBPresets from settings into the checkbox-display view.
func buildLBPresetView(n settings.Nginx) []LBPresetView {
	enabled := map[string]bool{}
	for _, id := range n.TrustedLBPresets {
		enabled[id] = true
	}
	presets := nginxconf.LBPresets()
	out := make([]LBPresetView, 0, len(presets))
	for _, p := range presets {
		if p.Header == nginxconf.NoJA4HeaderVar {
			p.Header = "" // the page says that none is read
		}
		out = append(out, LBPresetView{
			ID:        p.ID,
			Label:     p.Label,
			CIDRCount: len(p.CIDRs),
			CIDRs:     p.CIDRs,
			Hops:      p.XFFHops,
			Source:    p.Source,
			Header:    nginxconf.HeaderFromNginxVar(p.Header),
			Enabled:   enabled[p.ID],
			AddedIn:   p.AddedIn,
			UpdatedIn: p.UpdatedIn,
			IsNew:     nginxconf.PresetIsNew(n.SeenVersion, p.AddedIn),
			NoteKey:   lbPresetNotes[p.ID],
		})
	}
	return out
}

// presetMode is how a preset's patterns are read, for the chip that custom
// rows carry too: the one mode they all share, or "" when they differ, and
// each pattern then says its own.  The shipped presets are regexes.
func presetMode(pats []string) string {
	mode := ""
	for i, p := range pats {
		m := string(settings.PatternModeOf(p))
		if i > 0 && m != mode {
			return ""
		}
		mode = m
	}
	return mode
}

// buildLBExtraView: display for the custom row UI.
func buildLBExtraView(n settings.Nginx) []LBExtraView {
	out := make([]LBExtraView, 0, len(n.TrustedLBExtra))
	for _, e := range n.TrustedLBExtra {
		cidrs := strings.Join(e.CIDRs, ", ")
		out = append(out, LBExtraView{
			Key:      lbRowKey(e.ID, cidrs),
			ID:       e.ID,
			Label:    e.Label,
			CIDRs:    cidrs,
			Header:   nginxconf.HeaderFromNginxVar(e.Header),
			Disabled: e.Disabled,
		})
	}
	return out
}

// lbRowKey names a custom LB row to the page a refused save comes back to, by
// the id and the ranges as typed: the id alone may be what is missing.
func lbRowKey(id, cidrs string) string { return id + " " + cidrs }

// changedLBRows: the keys of the submitted custom LB rows that are not stored
// as they stand, i.e. the ones being worked on.
func changedLBRows(stored []settings.TrustedLBExtra, form url.Values) []string {
	was := map[string]bool{}
	for _, e := range buildLBExtraView(settings.Nginx{TrustedLBExtra: stored}) {
		was[e.Key] = true
	}
	typed := overlayLBExtra(listRows{Values: form["lb_extra_id"], Titles: form["lb_extra_label"],
		Verdicts: form["lb_extra_cidrs"], Actions: form["lb_extra_header"]})
	var out []string
	for _, e := range buildLBExtraView(settings.Nginx{TrustedLBExtra: typed}) {
		if !was[e.Key] {
			out = append(out, e.Key)
		}
	}
	return out
}

// CDNEgressView: the CDN egress card of the network tab (cdn package).
type CDNEgressView struct {
	Vendors   []CDNVendorView
	Prefixes  int
	Snapshot  bool   // the list built into the binary, no hub document yet
	Generated int64  // unix seconds the list in use was generated, 0 unknown
	Extra     string // the operator's own ranges, one per line
	Ban       bool   // ban such addresses after all
}

// CDNVendorView: one CDN of the list, for the card.
type CDNVendorView struct {
	Name     string
	Prefixes int
}

func buildCDNEgressView(n settings.Nginx) CDNEgressView {
	t := cdn.Active()
	v := CDNEgressView{Prefixes: t.Prefixes, Snapshot: t.Snapshot, Extra: strings.Join(n.CDNEgressExtra, "\n"), Ban: n.CDNEgressBan}
	if !t.GeneratedAt.IsZero() {
		v.Generated = t.GeneratedAt.Unix()
	}
	for _, id := range t.VendorIDs() {
		v.Vendors = append(v.Vendors, CDNVendorView{Name: cdn.Name(id), Prefixes: len(t.Ranges(id))})
	}
	return v
}

// applyCDNEgressForm: the CDN egress card -- the operator's own ranges (one
// CIDR or address per line) and the switch that bans such addresses after
// all.  A line that is neither a CIDR nor an address is refused by name.
func applyCDNEgressForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	n.CDNEgressBan = r.FormValue("cdn_egress_ban") == "1"
	var extra []string
	for _, line := range strings.Split(r.FormValue("cdn_egress_extra"), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		if len(cdn.ParsePrefixes([]string{line})) == 0 {
			return fmt.Errorf("%s", i18n.Tf(lang, "settings.network.cdn_extra_invalid", line))
		}
		extra = append(extra, line)
	}
	n.CDNEgressExtra = extra
	return nil
}

// lbExtraIDRE constrains a custom trusted-LB id to an nginx-safe identifier.
// The id is emitted into the rendered config (geo var name + quoted map key),
// so a '"' or whitespace would break out; only [A-Za-z0-9_-] is allowed.
var lbExtraIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// applyTrustedLBForm: receives the trusted-LB section of the network tab.
//   - trusted_lb_preset[]   : preset IDs enabled via checkbox
//   - lb_extra_id[] / lb_extra_cidrs[] / lb_extra_header[] : 3 parallel arrays from the row UI
//
// A custom row that could not be used as it is typed is refused by name: a
// load balancer left out in silence is one the operator believes trusted,
// while its visitors all come from its own address.  Only a blank row is
// passed over.
func applyTrustedLBForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	// The trusted-LB list below is the single source of truth for the render
	// (http.inc geo), so there is no separate "trust forwarded JA4" toggle to
	// apply here.
	// The visitor's address from X-Forwarded-For behind the set (native
	// real_ip block): a checkbox beside the presets.
	n.TrustedLBRealIP = r.FormValue("trusted_lb_realip") == "1"
	// The boxes on the page, and the stored ids that have none there -- of a
	// newer release, or a preset without a range: the form says nothing about
	// those, so they stay.
	shown := map[string]bool{}
	for _, p := range nginxconf.LBPresets() {
		shown[p.ID] = true
	}
	ticked := r.Form["trusted_lb_preset"]
	presets := slices.DeleteFunc(slices.Clone(n.TrustedLBPresets), func(id string) bool {
		return shown[id] && !slices.Contains(ticked, id)
	})
	for _, id := range ticked {
		id = strings.TrimSpace(id)
		if id != "" && !slices.Contains(presets, id) {
			presets = append(presets, id)
		}
	}
	n.TrustedLBPresets = presets
	ids := r.Form["lb_extra_id"]
	cidrs := r.Form["lb_extra_cidrs"]
	hdrs := r.Form["lb_extra_header"]
	labels := r.Form["lb_extra_label"]
	ens := r.Form["lb_extra_enabled"]
	maxLen := len(ids)
	for _, l := range []int{len(cidrs), len(hdrs)} {
		if l > maxLen {
			maxLen = l
		}
	}
	extras := make([]settings.TrustedLBExtra, 0, maxLen)
	taken := map[string]bool{} // ids of the rows that are on
	for i := 0; i < maxLen; i++ {
		var id, c, h, label string
		off := false
		if i < len(ids) {
			id = strings.TrimSpace(ids[i])
		}
		if i < len(cidrs) {
			c = strings.TrimSpace(cidrs[i])
		}
		if i < len(hdrs) {
			h = strings.TrimSpace(hdrs[i])
		}
		if i < len(labels) {
			// The label is written on a comment line of the rendered config;
			// a newline in it would end the comment and start a directive.
			label = strings.TrimSpace(nginxconf.OneLine(labels[i]))
		}
		if i < len(ens) {
			off = ens[i] == "0"
		}
		if id+c+h+label == "" {
			continue
		}
		refuse := func(key string, args ...any) error {
			return &listFieldError{Field: "lb_extra_id", Value: lbRowKey(id, c), Msg: i18n.Tf(lang, key, args...)}
		}
		name := defStr(label, defStr(id, defStr(c, h))) // what the message calls the row
		header := nginxconf.NginxVarFromHeader(h)
		if h == settings.LBSendsNoJA4 {
			header = h
		}
		switch {
		case id == "":
			return refuse("err.lb_extra_no_id", name)
		// Reject ids that aren't nginx-safe identifiers (= injection guard:
		// the id lands in a geo var name and a quoted map key).
		case !lbExtraIDRE.MatchString(id):
			return refuse("err.lb_extra_id_invalid", id)
		// Of two rows with one id the renderer takes the later alone.
		case taken[id] && !off:
			return refuse("err.lb_extra_id_twice", id)
		// The renderer would read the default header in its place.
		case h != "" && header == "":
			return refuse("err.lb_extra_header_invalid", name, h)
		}
		taken[id] = taken[id] || !off
		// Split CIDRs by CSV or whitespace separators.
		var cidrList []string
		for _, s := range strings.FieldsFunc(c, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == ';'
		}) {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			// Validate before it reaches the unquoted geo{} block: a stray
			// '}' / '"' would otherwise close the block or inject directives.
			if !isIPOrCIDR(s) {
				return refuse("err.lb_extra_cidr_invalid", name, s)
			}
			cidrList = append(cidrList, s)
		}
		if len(cidrList) == 0 {
			return refuse("err.lb_extra_no_cidr", name)
		}
		extras = append(extras, settings.TrustedLBExtra{
			ID:       id,
			Label:    label,
			CIDRs:    cidrList,
			Header:   header,
			Disabled: off,
		})
	}
	n.TrustedLBExtra = extras
	return nil
}

// applyIPGeoForm: persist mmdb paths.
//
// The UI exposes the country-DB path as a radio:
//   - mode=dbip   -> path is forced to ipgeo.DefaultMMDBPath; the custom
//     input is ignored.  The file might not exist yet (= user
//     clicks the dl button afterwards), so we skip the
//     Open-test in this mode.
//   - mode=custom -> path is whatever the user typed.  Open-test it so
//     invalid paths fail loudly at save time rather than
//     silently producing an empty country chart later.
//
// ASN DB stays a free input (= no radio); typical operator either has no
// ASN file or already knows where it lives.
func applyIPGeoForm(g *settings.IPGeo, r *http.Request, lang i18n.Lang) error {
	// Auto-update: a plain checkbox, so absence means off.  Only meaningful in
	// the managed (dbip) mode -- the custom-path mode's file belongs to the
	// operator and AutoUpdateStale skips it regardless of this flag.
	// The first fetch of a file that is missing goes with them when they are
	// switched on or off: the setup wizard has one switch for the three, and
	// says that it can be changed here.
	was := g.AutoUpdate || g.AutoUpdateASN
	g.AutoUpdate = r.FormValue("ipgeo_auto_update") != ""
	g.AutoUpdateASN = r.FormValue("ipgeo_auto_update_asn") != ""
	if now := g.AutoUpdate || g.AutoUpdateASN; now != was {
		g.AutoFetch = now
	}
	// The relay list is on unless the box is cleared (a plain checkbox).
	g.RelayListOff = r.FormValue("ipgeo_relay_list") == ""
	mode := strings.TrimSpace(r.FormValue("ipgeo_mode"))
	if mode == "" {
		mode = "dbip"
	}
	var geoPath string
	switch mode {
	case "dbip":
		geoPath = ipgeo.DefaultMMDBPath
		// Skip Open-test: the user may save before clicking dl.
	case "custom":
		geoPath = strings.TrimSpace(r.FormValue("ipgeo_mmdb_path"))
		if geoPath != "" {
			db, err := maxminddb.Open(geoPath)
			if err != nil {
				return fmt.Errorf("%s", i18n.Tf(lang, "err.geoip_invalid", geoPath, err.Error()))
			}
			_ = db.Close()
		}
	default:
		return fmt.Errorf("ipgeo_mode must be 'dbip' or 'custom' (got %q)", mode)
	}

	asnMode := strings.TrimSpace(r.FormValue("ipgeo_asn_mode"))
	if asnMode == "" {
		asnMode = "dbip"
	}
	var asnPath string
	switch asnMode {
	case "dbip":
		asnPath = ipgeo.DefaultASNPath
	case "custom":
		asnPath = strings.TrimSpace(r.FormValue("ipgeo_mmdb_asn_path"))
		if asnPath != "" {
			db, err := maxminddb.Open(asnPath)
			if err != nil {
				return fmt.Errorf("%s", i18n.Tf(lang, "err.geoip_invalid", asnPath, err.Error()))
			}
			_ = db.Close()
		}
	case "none":
		asnPath = ""
	default:
		return fmt.Errorf("ipgeo_asn_mode must be 'dbip', 'custom', or 'none' (got %q)", asnMode)
	}

	g.MMDBPath = geoPath
	g.MMDBASNPath = asnPath
	return nil
}

// applyUAFilterForm: save allowlist (= search bot UA) and blocklist
// (= challenge target UA) together from one form. Field names:
// white_presets / white_extra / black_presets / black_extra / black_all.
// Internally writes into the legacy SearchBots / ChallengeTargets structs
// (= preserves the YAML schema so no migration is needed).
func applyUAFilterForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	// ── allowlist (= operator-added extra UA patterns) ───
	// The built-in whitelist presets were removed; only the operator's own
	// extra rules persist here.  Upstream auto-rescue (below) is the managed
	// search/AI bypass path.
	whiteP, whiteT, whiteD, whiteC, whiteU, _, err := pairExtras("white_extra", lang,
		r.Form["white_extra"], r.Form["white_extra_title"], r.Form["white_extra_enabled"], r.Form["white_extra_created_at"], r.Form["white_extra_updated_at"], nil)
	if err != nil {
		return err
	}
	n.SearchBots.Extra, n.SearchBots.ExtraTitle, n.SearchBots.ExtraDisabled, n.SearchBots.ExtraCreatedAt, n.SearchBots.ExtraUpdatedAt = whiteP, whiteT, whiteD, whiteC, whiteU

	// Crawlers set one by one (= the groups' Detail dialogs).  The page
	// posts only the crawlers that do not follow their group, so this map is
	// the whole state, not a patch on the saved one.
	n.SearchBots.UpstreamPatternMode = parseUpstreamPatternModes(r.Form["upstream_pattern_mode"], r.Form["upstream_pattern_drop"])

	// Standing policy: refuse the UA-string rescue for every vendor that
	// publishes an egress range (RangeVerifiedUA).  Store only the departure
	// from the default.  Unset already means on, so writing an explicit
	// `true` would add a line to every config the moment this tab is saved --
	// and a save that changes the file without changing anything is exactly
	// what the no-op-save guard exists to catch.
	if r.FormValue("require_range_verification") == "1" {
		n.SearchBots.RequireRangeVerification = nil
	} else {
		n.SearchBots.RequireRangeVerification = settings.BoolPtr(false)
	}

	// The name-only crawler budget.  Stored only as a departure from the
	// default, for the same reason as the policy above; 0 is a real value (the
	// budget off), so it is stored too.
	if raw := strings.TrimSpace(r.FormValue("name_only_rate_per_min")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 || v > 100000 {
			return fmt.Errorf("%s", i18n.T(lang, "err.name_only_rate_range"))
		}
		if v == settings.DefaultNameOnlyRatePerMin {
			n.SearchBots.NameOnlyRatePerMin = nil
		} else {
			n.SearchBots.NameOnlyRatePerMin = &v
		}
	}

	// upstream group mode: each category is white / black / none.
	// Only store entries that differ from the built-in default (= keeps
	// the YAML tidy and lets future default changes propagate to silent
	// installs).
	overrides := map[string]string{}
	for cat, vals := range r.Form {
		if !strings.HasPrefix(cat, "upstream_group_mode__") {
			continue
		}
		key := strings.TrimPrefix(cat, "upstream_group_mode__")
		if key == "" || len(vals) == 0 {
			continue
		}
		v := strings.TrimSpace(vals[0])
		switch v {
		case classify.GroupModeWhite, classify.GroupModeBlack, classify.GroupModeNone:
		default:
			continue
		}
		if v == classify.DefaultGroupMode(key) {
			continue
		}
		overrides[key] = v
	}
	if len(overrides) == 0 {
		n.SearchBots.UpstreamGroupMode = nil
	} else {
		n.SearchBots.UpstreamGroupMode = overrides
	}

	// per-group challenge action override: the chain for the group's stopped
	// crawlers, group-wide or set one by one.  The picker is posted whether
	// or not anything in the group is stopped right now, so a group that is
	// not keeps its choice for when one is.
	actOverrides := map[string]string{}
	for cat, vals := range r.Form {
		if !strings.HasPrefix(cat, "upstream_group_action__") {
			continue
		}
		key := strings.TrimPrefix(cat, "upstream_group_action__")
		if key == "" || len(vals) == 0 {
			continue
		}
		v := strings.TrimSpace(vals[0])
		if v == "" || v == "inherit" {
			continue
		}
		if !settings.IsValidRateChallengeMode(v) {
			continue
		}
		actOverrides[key] = v
	}
	if len(actOverrides) == 0 {
		n.SearchBots.UpstreamGroupAction = nil
	} else {
		n.SearchBots.UpstreamGroupAction = actOverrides
	}

	// ── blocklist (= challenge-targets) ──────────
	blackEnabled := map[string]bool{}
	for _, id := range r.Form["black_presets"] {
		blackEnabled[id] = true
	}
	blackDisabled := []string{}
	for _, g := range nginxconf.ChallengeTargetGroups {
		if !blackEnabled[g.ID] {
			blackDisabled = append(blackDisabled, g.ID)
		}
	}
	n.ChallengeTargets.DisabledPresets = blackDisabled
	// per-preset action override (= keys preset ID, value action string).
	presetActOverrides := map[string]string{}
	for k, vals := range r.Form {
		if !strings.HasPrefix(k, "black_preset_action__") {
			continue
		}
		id := strings.TrimPrefix(k, "black_preset_action__")
		if id == "" || len(vals) == 0 {
			continue
		}
		v := strings.TrimSpace(vals[0])
		if v == "" || v == "inherit" {
			continue
		}
		if !settings.IsValidRateChallengeMode(v) {
			continue
		}
		presetActOverrides[id] = v
	}
	if len(presetActOverrides) == 0 {
		n.ChallengeTargets.PresetAction = nil
	} else {
		n.ChallengeTargets.PresetAction = presetActOverrides
	}
	blackP, blackT, blackD, blackC, blackU, blackA, err := pairExtras("black_extra", lang,
		r.Form["black_extra"], r.Form["black_extra_title"], r.Form["black_extra_enabled"], r.Form["black_extra_created_at"], r.Form["black_extra_updated_at"], r.Form["black_extra_action"])
	if err != nil {
		return err
	}
	n.ChallengeTargets.Extra, n.ChallengeTargets.ExtraTitle, n.ChallengeTargets.ExtraDisabled, n.ChallengeTargets.ExtraCreatedAt, n.ChallengeTargets.ExtraUpdatedAt, n.ChallengeTargets.ExtraAction = blackP, blackT, blackD, blackC, blackU, blackA
	return nil
}

// crawlerVerifyRow is one rDNS-verifiable crawler for the settings card: its
// name, whether a range preset usually covers it (informational), and the
// operator's per-crawler enable state.
type crawlerVerifyRow struct {
	Name        string
	RangeBacked bool
	Active      bool
}

func crawlerVerifyCrawlerRows(cv settings.CrawlerVerifyConfig) []crawlerVerifyRow {
	cs := crawlerverify.Crawlers()
	rows := make([]crawlerVerifyRow, len(cs))
	for i, c := range cs {
		rows[i] = crawlerVerifyRow{Name: c.Name, RangeBacked: c.RangeBacked, Active: cv.CrawlerActive(c.Name)}
	}
	return rows
}

// applyBypassIPsForm: receive the bypass-ips tab form. Zip the row-UI 4
// parallel arrays (ip + title + enabled + updated_at) into the BypassIPs*
// 4 slices for save.
func applyBypassIPsForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	ips := r.Form["bypass_ip"]
	titles := r.Form["bypass_title"]
	enabled := r.Form["bypass_enabled"]
	createdAtArr := r.Form["bypass_created_at"]
	updatedAtArr := r.Form["bypass_updated_at"]
	maxLen := len(ips)
	for _, l := range []int{len(titles), len(enabled), len(createdAtArr)} {
		if l > maxLen {
			maxLen = l
		}
	}
	outIP := make([]string, 0, maxLen)
	outTitle := make([]string, 0, maxLen)
	outDisabled := make([]bool, 0, maxLen)
	outUpdated := make([]int64, 0, maxLen)
	outChanged := make([]int64, 0, len(outUpdated))
	now := time.Now().Unix()
	for i := 0; i < maxLen; i++ {
		var ip, t string
		isEnabled := true
		var ts, cs int64
		if i < len(ips) {
			ip = strings.TrimSpace(ips[i])
		}
		if i < len(titles) {
			t = strings.TrimSpace(titles[i])
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(t)
		}
		if i < len(enabled) {
			isEnabled = enabled[i] == "1"
		}
		if i < len(createdAtArr) {
			ts, _ = strconv.ParseInt(strings.TrimSpace(createdAtArr[i]), 10, 64)
		}
		if i < len(updatedAtArr) {
			cs, _ = strconv.ParseInt(strings.TrimSpace(updatedAtArr[i]), 10, 64)
		}
		if ip == "" {
			continue
		}
		if !isIPOrCIDR(ip) {
			return &listFieldError{Field: "bypass_ip", Value: ip, Msg: i18n.Tf(lang, "err.bypass_invalid", ip)}
		}
		if ts <= 0 {
			ts = now
		}
		outIP = append(outIP, ip)
		outTitle = append(outTitle, t)
		outDisabled = append(outDisabled, !isEnabled)
		outUpdated = append(outUpdated, ts)
		outChanged = append(outChanged, clampUpdatedAt(cs, ts, now))
	}
	n.BypassIPs = outIP
	n.BypassIPsTitle = outTitle
	n.BypassIPsDisabled = outDisabled
	n.BypassIPsCreatedAt = outUpdated
	n.BypassIPsUpdatedAt = outChanged

	// Collect enabled preset groups.  The template sends checkbox values for
	// enabled groups as `bypass_preset_enabled[]=ID` (= same pattern as
	// bypass_paths / protected_paths).  Iterate over the canonical group order
	// rather than the raw form values so the saved list is stable + dedup'd
	// and unknown IDs from a forged form are silently dropped.
	enabledForm := map[string]bool{}
	for _, id := range r.Form["bypass_preset_enabled"] {
		enabledForm[strings.TrimSpace(id)] = true
	}
	// Rows the page showed as auto-derived (autobypass.go) carry a marker so
	// this save can tell "checked because the derivation checked it" from
	// "checked by the operator": an auto row that comes back checked stays
	// derived (nothing written -- the config keeps only what the operator
	// decided), and one that comes back unchecked is a recorded opt-out.
	// Unchecking any previously-ON row of a derivable preset is likewise an
	// opt-out, or the derivation would re-enable on the next page load and
	// the checkbox would refuse to stay off.
	autoForm := map[string]bool{}
	for _, id := range r.Form["bypass_preset_auto"] {
		autoForm[strings.TrimSpace(id)] = true
	}
	prevExplicit := map[string]bool{}
	for _, id := range n.BypassIPEnabledPresets {
		prevExplicit[id] = true
	}
	prevExcluded := map[string]bool{}
	for _, id := range n.BypassIPAutoExcluded {
		prevExcluded[id] = true
	}
	derivable := nginxconf.AutoBypassCandidateIDs()
	enabledOut := []string{}
	excludedOut := []string{}
	for _, g := range nginxconf.BypassIPGroups {
		switch {
		case enabledForm[g.ID] && !autoForm[g.ID]:
			enabledOut = append(enabledOut, g.ID)
		case !enabledForm[g.ID] && derivable[g.ID] &&
			(autoForm[g.ID] || prevExcluded[g.ID] || prevExplicit[g.ID]):
			excludedOut = append(excludedOut, g.ID)
		}
	}
	n.BypassIPEnabledPresets = enabledOut
	n.BypassIPAutoExcluded = excludedOut

	// stats_exclude_ips (+ _title): row UI, parallel arrays zipped by index --
	// IPs dropped entirely from statistics.  Rows are paired BEFORE blanks and
	// duplicates are skipped so a dropped row can never shift the titles
	// against the IPs; duplicates keep the first row's title (= formList's
	// first-wins dedup, which this replaces).
	stxIPs := r.Form["stats_exclude_ips"]
	stxTitles := r.Form["stats_exclude_ips_title"]
	stxSeen := map[string]bool{}
	outStx := make([]string, 0, len(stxIPs))
	outStxTitle := make([]string, 0, len(stxIPs))
	for i, raw := range stxIPs {
		ip := strings.TrimSpace(raw)
		if ip == "" || stxSeen[ip] {
			continue
		}
		if !isIPOrCIDR(ip) {
			return &listFieldError{Field: "stats_exclude_ips", Value: ip, Msg: i18n.Tf(lang, "err.bypass_invalid", ip)}
		}
		var t string
		if i < len(stxTitles) {
			t = strings.TrimSpace(stxTitles[i])
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(t)
		}
		stxSeen[ip] = true
		outStx = append(outStx, ip)
		outStxTitle = append(outStxTitle, t)
	}
	n.StatsExcludeIPs = outStx
	n.StatsExcludeIPsTitle = outStxTitle
	n.StatsExcludePrivateNetworks = r.FormValue("stats_exclude_private_networks") == "1"
	n.StatsExcludeGCPLBHC = r.FormValue("stats_exclude_gcp_lb_hc") == "1"

	// Reverse-DNS crawler verification (rDNS): the DNS-based sibling of the
	// IP-range presets above -- verify a crawler-claiming UA against its vendor's
	// published rDNS instead of a static range.
	n.CrawlerVerify.Enabled = r.FormValue("crawler_verify_enabled") == "1"
	fa := strings.TrimSpace(r.FormValue("crawler_verify_forged_action"))
	if fa != "" && !settings.IsValidGeoAction(fa) {
		fa = ""
	}
	// pow_then_captcha IS ResolvedForgedAction's default -- store the
	// non-deviation as unset so re-saving the rendered form is a no-op.
	if fa == settings.GeoActionPoWThenCaptcha {
		fa = ""
	}
	n.CrawlerVerify.ForgedAction = fa

	// Per-crawler enable state.  The card renders a checkbox per catalog crawler
	// (value = its name, checked = verified); a name absent from the submitted set
	// is disabled.  Gated on a presence marker so a form that doesn't render the
	// card can't wipe the setting.
	if r.FormValue("crawler_verify_present") == "1" {
		enabled := map[string]bool{}
		for _, name := range r.Form["crawler_verify_crawler"] {
			enabled[strings.TrimSpace(name)] = true
		}
		var disabled []string
		for _, ci := range crawlerverify.Crawlers() {
			if !enabled[ci.Name] {
				disabled = append(disabled, ci.Name)
			}
		}
		n.CrawlerVerify.DisabledCrawlers = disabled
	}

	return nil
}

// applyHoneypotForm: receive the honeypot tab form (v2 = flat URLs slice).
//
//	honeypot_default_ban_duration_sec: TTL (seconds) for BANs from honeypot hits.
//	    Lives on Default; per-site overrides go through AdminHoneypotSiteSave.
//	honeypot_preset_enabled[]: list of preset-group IDs to enable (= checkbox).
//	honeypot_url_path / _title / _enabled / _updated_at / _site / _action:
//	    parallel arrays for the row UI -- zipped here into HoneypotURL slice.
func applyHoneypotForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	// Default ban duration: numeric + range check.
	if raw := strings.TrimSpace(r.FormValue("honeypot_default_ban_duration_sec")); raw != "" {
		// From a minute to thirty days, as the field says.  A 0 is refused
		// with the rest: it was never "forever" (ResolvedBanDurationSec reads
		// it as the 24h default), and the file cannot hold it, so the page
		// showed a 0 that the next load turned into 86400.
		v, err := strconv.Atoi(raw)
		if err != nil || v < 60 || v > 2592000 {
			return fmt.Errorf("ban_duration_sec: invalid value %q (= 60..2592000)", raw)
		}
		n.Honeypot.BanDurationSec = v
	}

	// Collect disabled preset groups.
	enabledIDs := map[string]bool{}
	for _, id := range r.Form["honeypot_preset_enabled"] {
		enabledIDs[strings.TrimSpace(id)] = true
	}
	disabledOut := []string{}
	for _, g := range nginxconf.HoneypotPresetGroups {
		if !enabledIDs[g.ID] {
			disabledOut = append(disabledOut, g.ID)
		}
	}
	n.Honeypot.DisabledPresets = disabledOut

	// Row UI parallel arrays → zip into HoneypotURL slice.
	pats := r.Form["honeypot_url_path"]
	titles := r.Form["honeypot_url_title"]
	enabled := r.Form["honeypot_url_enabled"]
	createdAtArr := r.Form["honeypot_url_created_at"]
	updatedAtArr := r.Form["honeypot_url_updated_at"]
	sites := r.Form["honeypot_url_site"]
	actions := r.Form["honeypot_url_action"]
	maxLen := len(pats)
	for _, l := range []int{len(titles), len(enabled), len(createdAtArr), len(sites), len(actions)} {
		if l > maxLen {
			maxLen = l
		}
	}
	urls := make([]settings.HoneypotURL, 0, maxLen)
	now := time.Now().Unix()
	for i := 0; i < maxLen; i++ {
		var p, t, site, action string
		isEnabled := true
		var ts, cs int64
		if i < len(pats) {
			p = strings.TrimSpace(pats[i])
		}
		if i < len(titles) {
			t = strings.TrimSpace(titles[i])
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(t)
		}
		if i < len(enabled) {
			isEnabled = enabled[i] == "1"
		}
		if i < len(createdAtArr) {
			ts, _ = strconv.ParseInt(strings.TrimSpace(createdAtArr[i]), 10, 64)
		}
		if i < len(updatedAtArr) {
			cs, _ = strconv.ParseInt(strings.TrimSpace(updatedAtArr[i]), 10, 64)
		}
		if i < len(sites) {
			site = strings.TrimSpace(sites[i])
		}
		if p != "" {
			var err error
			if site, err = rowSite(site, "honeypot_url_site", lang); err != nil {
				return err
			}
		}
		if i < len(actions) {
			v := strings.TrimSpace(actions[i])
			if v != "" && v != "inherit" && settings.IsValidRateChallengeMode(v) {
				action = v
			}
		}
		if p == "" {
			continue
		}
		if patternHasControl(p) {
			return &listFieldError{Field: "honeypot_url_path", Value: p, Msg: i18n.Tf(lang, "err.pattern_line_break", p)}
		}
		if err := settings.CheckRegex(settings.PatternRegex(p)); err != nil {
			return &listFieldError{Field: "honeypot_url_path", Value: p, Msg: i18n.Tf(lang, "err.honeypot_regex", p, err)}
		}
		// The title leads the reason of every ban this rule creates, which
		// keeps reasonRuleMax characters of it.  Said here, where the operator
		// can shorten it, rather than cut on the way into the ban (the page
		// says the same the moment the field runs past the limit).
		if utf8.RuneCountInString(t) > reasonRuleMax {
			return &listFieldError{Field: "honeypot_url_path", Value: p, Msg: i18n.Tf(lang, "err.honeypot_title_long", reasonRuleMax)}
		}
		if ts <= 0 {
			ts = now
		}
		urls = append(urls, settings.HoneypotURL{
			Path:      p,
			Title:     t,
			Action:    action,
			Disabled:  !isEnabled,
			CreatedAt: ts,
			UpdatedAt: clampUpdatedAt(cs, ts, now),
			Site:      site,
		})
	}
	n.Honeypot.URLs = urls

	// honeypot default action (= chain for trips).
	// Blank/invalid resets to unset (= the picker's "(unset)" option) so a
	// no-op tab save cannot pin the displayed fallback.
	if v := strings.TrimSpace(r.FormValue("honeypot_default_action")); settings.IsValidRateChallengeMode(v) {
		n.Honeypot.DefaultAction = v
	} else {
		n.Honeypot.DefaultAction = ""
	}
	// Bans.ManualDefaultAction / CommunityBansDefaultAction are edited on the
	// bans page itself (= /admin/bans/, op=save-defaults).  Keeping them off
	// the honeypot save path means a honeypot save doesn't reset bans-page
	// inputs the operator may have just touched.
	// per-preset action override.
	presetActions := map[string]string{}
	for k, vals := range r.Form {
		if !strings.HasPrefix(k, "honeypot_preset_action__") {
			continue
		}
		id := strings.TrimPrefix(k, "honeypot_preset_action__")
		if id == "" || len(vals) == 0 {
			continue
		}
		v := strings.TrimSpace(vals[0])
		if v == "" || v == "inherit" || !settings.IsValidRateChallengeMode(v) {
			continue
		}
		presetActions[id] = v
	}
	if len(presetActions) == 0 {
		n.Honeypot.PresetAction = nil
	} else {
		n.Honeypot.PresetAction = presetActions
	}
	return nil
}

// patternListFields: the settings-form fields that carry the pattern-mode
// chip, one per pattern list.  The page's submit hook puts the chip's marker
// back on each value; normalizePatternFields then keeps one, so a marker the
// operator also typed into the box -- or a value a page from before the hook
// stripped typed markers posts doubled -- is stored once, on every list alike.
// TestPatternListFieldsAreTheChipLists holds this list to the rendered
// settings page, so a list given the chip later cannot be left out.
var patternListFields = []string{
	"white_extra", "black_extra", "ja4_extra_pat", "honeypot_url_path",
	"protected_path", "bp_path", "gx_path", "ax_path", "re_pattern",
	"admin_allowed_hosts",
}

// normalizePatternFields: settings.NormalizePattern over every value of the
// pattern lists, in place, before any section reads the form.  A value left
// holding nothing but markers comes out empty, which each list reads as a
// blank row.
func normalizePatternFields(form url.Values) {
	for _, name := range patternListFields {
		for i, v := range form[name] {
			form[name][i] = settings.NormalizePattern(strings.TrimSpace(v))
		}
	}
}

// pairExtras: zip the 4 parallel arrays from the row UI into
// (cleaned_patterns, titles, disabled, createdAt).
//   - drop rows where pattern is empty
//   - drop rows where pattern contains control chars / quotes
//   - drop rows where pattern fails to compile as regex
//   - title is trimmed; control chars are replaced with spaces
//   - enabled = "1" → enabled; otherwise disabled
//   - createdAt is unix sec. "0" / empty / invalid is filled with now
//     (= new row or when JS overwrites with 0 on "dirty" detection)
//
// actions is nil for the lists whose rows carry no chain of their own (the
// allowlist: a rescued UA is not challenged, so there is nothing to pick).
func pairExtras(field string, lang i18n.Lang, patterns, titles, enabled, createdAt, updatedAt, actions []string) ([]string, []string, []bool, []int64, []int64, []string, error) {
	maxLen := len(patterns)
	if len(titles) > maxLen {
		maxLen = len(titles)
	}
	if len(enabled) > maxLen {
		maxLen = len(enabled)
	}
	if len(createdAt) > maxLen {
		maxLen = len(createdAt)
	}
	outP := make([]string, 0, maxLen)
	outT := make([]string, 0, maxLen)
	outD := make([]bool, 0, maxLen)
	outU := make([]int64, 0, maxLen)
	outC := make([]int64, 0, maxLen)
	outA := make([]string, 0, maxLen)
	now := time.Now().Unix()
	for i := 0; i < maxLen; i++ {
		var p, t string
		isEnabled := true
		var ts, cs int64
		if i < len(patterns) {
			p = strings.TrimSpace(patterns[i])
		}
		if i < len(titles) {
			t = strings.TrimSpace(titles[i])
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(t)
		}
		if i < len(enabled) {
			isEnabled = enabled[i] == "1"
		}
		if i < len(createdAt) {
			ts, _ = strconv.ParseInt(strings.TrimSpace(createdAt[i]), 10, 64)
		}
		if i < len(updatedAt) {
			cs, _ = strconv.ParseInt(strings.TrimSpace(updatedAt[i]), 10, 64)
		}
		if p == "" {
			continue
		}
		// The characters no pattern may carry, literal or regex: the ones
		// that break the config file, and the quote and backslash.  A literal
		// pattern is escaped at render time, so the regex rules below do not
		// apply to it -- but the pattern is also named on the challenge page
		// as the entry behind the challenge (force_rule), inside a script,
		// and a literal one used to be let through with a quote in it.  The
		// page encodes the entry now; a value that cannot be written
		// anywhere without escaping is still refused at the door, by name,
		// not dropped: silently swallowing it is exactly the bug that let a
		// bad pattern vanish under a green "saved" banner.
		if strings.ContainsAny(p, "\"\\\x00\r\n") {
			return nil, nil, nil, nil, nil, nil, &listFieldError{Field: field, Value: p, Msg: rulePatternCharMsg(lang, p)}
		}
		if !settings.IsLiteralPattern(p) {
			if err := settings.CheckRegex(settings.PatternRegex(p)); err != nil {
				return nil, nil, nil, nil, nil, nil, &listFieldError{Field: field, Value: p, Msg: i18n.Tf(lang, "err.rule_pattern_regex", p, err)}
			}
		}
		if ts <= 0 {
			ts = now
		}
		// An unknown chain reads as "inherit" rather than being kept: the row
		// would otherwise claim an action nothing implements.
		act := ""
		if i < len(actions) {
			act = strings.TrimSpace(actions[i])
			if !settings.IsValidRateChallengeMode(act) {
				act = ""
			}
		}
		outP = append(outP, p)
		outT = append(outT, t)
		outD = append(outD, !isEnabled)
		outU = append(outU, ts)
		outC = append(outC, clampUpdatedAt(cs, ts, now))
		outA = append(outA, act)
	}
	// All-empty is the common case (nobody pinned a chain); drop it so the
	// YAML does not carry a column of "".
	allEmpty := true
	for _, a := range outA {
		if a != "" {
			allEmpty = false
			break
		}
	}
	if allEmpty {
		outA = nil
	}
	return outP, outT, outD, outU, outC, outA, nil
}

// rulePatternCharMsg says why pattern p is refused for a character in it.  A
// regular expression whose backslash is all that is wrong with it gets the way
// to write the same thing without one.
func rulePatternCharMsg(lang i18n.Lang, p string) string {
	if !settings.IsLiteralPattern(p) && !strings.ContainsAny(p, "\"\x00\r\n") {
		return i18n.Tf(lang, "err.rule_pattern_bs", p)
	}
	return i18n.Tf(lang, "err.rule_pattern_char", p)
}

// clampUpdatedAt keeps an edit timestamp inside [added, now].  The value is
// stamped by the row UI when the operator confirms an edit, so it arrives from
// the form: a bad one should read as "not edited" rather than as a date before
// the row existed or one in the future.
func clampUpdatedAt(changed, added, now int64) int64 {
	if changed <= 0 || changed < added || changed > now {
		return 0
	}
	return changed
}

func applyJA4VerdictsForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	enabled := map[string]bool{}
	for _, id := range r.Form["enabled_presets"] {
		enabled[id] = true
	}
	disabled := []string{}
	for _, g := range nginxconf.JA4VerdictGroups {
		if !enabled[g.ID] {
			disabled = append(disabled, g.ID)
		}
	}
	n.JA4Verdicts.DisabledPresets = disabled

	// 6 parallel arrays from the row UI (pattern + verdict + action + title + enabled + updated_at).
	// Zip rows at the same index into one entry.
	pats := r.Form["ja4_extra_pat"]
	verds := r.Form["ja4_extra_verd"]
	acts := r.Form["ja4_extra_action"]
	titles := r.Form["ja4_extra_title"]
	enabledArr := r.Form["ja4_extra_enabled"]
	createdAtArr := r.Form["ja4_extra_created_at"]
	updsUpdated := r.Form["ja4_extra_updated_at"]
	ids := r.Form["ja4_extra_id"] // hidden input for ID-based linking; existing entries keep their ID.
	// The per-row chain override, read with the other columns by the form
	// row's index.  It was read after the loop by the index of the rows
	// kept, so a blank row ("+" adds one under the current row) moved every
	// chain below it one row up: a deny dropped, or landed on another rule.
	chains := r.Form["ja4_extra_action_chain"]
	maxLen := len(pats)
	for _, l := range []int{len(verds), len(acts), len(titles), len(enabledArr), len(createdAtArr), len(ids), len(chains)} {
		if l > maxLen {
			maxLen = l
		}
	}
	extras := make([]settings.JA4VerdictExtraRule, 0, maxLen)
	outTitles := make([]string, 0, maxLen)
	outDisabled := make([]bool, 0, maxLen)
	outUpdated := make([]int64, 0, maxLen)
	outChanged := make([]int64, 0, maxLen)
	outChains := make([]string, 0, maxLen)
	now := time.Now().Unix()
	for i := 0; i < maxLen; i++ {
		var p, v, a, t string
		isEnabled := true
		var ts, cs int64
		if i < len(pats) {
			p = strings.TrimSpace(pats[i])
		}
		if i < len(verds) {
			v = strings.TrimSpace(verds[i])
		}
		if i < len(acts) {
			a = strings.TrimSpace(acts[i])
		}
		if i < len(titles) {
			t = strings.TrimSpace(titles[i])
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(t)
		}
		if i < len(enabledArr) {
			isEnabled = enabledArr[i] == "1"
		}
		if i < len(createdAtArr) {
			ts, _ = strconv.ParseInt(strings.TrimSpace(createdAtArr[i]), 10, 64)
		}
		if i < len(updsUpdated) {
			cs, _ = strconv.ParseInt(strings.TrimSpace(updsUpdated[i]), 10, 64)
		}
		// Drop empty rows (pattern or verdict alone is invalid input)
		if p == "" && v == "" {
			continue
		}
		if p == "" {
			return &listFieldError{Field: "ja4_extra_pat", Value: p, Msg: i18n.Tf(lang, "err.verdict_2tokens", v)}
		}
		if v == "" {
			return &listFieldError{Field: "ja4_extra_pat", Value: p, Msg: i18n.Tf(lang, "err.verdict_2tokens", p)}
		}
		if strings.ContainsAny(p, "\"\\\x00\r\n") {
			return &listFieldError{Field: "ja4_extra_pat", Value: p, Msg: rulePatternCharMsg(lang, p)}
		}
		// The verdict is the value of nginx's $ja4_verdict map: a '"' would
		// break the quote, and nginx reads a '$' as a variable
		// (settings.ValidVerdictLabel).
		if !settings.ValidVerdictLabel(v) {
			return &listFieldError{Field: "ja4_extra_pat", Value: p, Msg: i18n.Tf(lang, "err.verdict_label", v)}
		}
		if err := settings.CheckRegex(settings.PatternRegex(p)); err != nil {
			return &listFieldError{Field: "ja4_extra_pat", Value: p, Msg: i18n.Tf(lang, "err.verdict_regex", p, err)}
		}
		if !nginxconf.IsValidJA4Action(a) {
			return &listFieldError{Field: "ja4_extra_pat", Value: p, Msg: i18n.Tf(lang, "err.verdict_action", v, a)}
		}
		if ts <= 0 {
			ts = now
		}
		var id int
		if i < len(ids) {
			id, _ = strconv.Atoi(strings.TrimSpace(ids[i]))
		}
		chain := ""
		if i < len(chains) {
			if c := strings.TrimSpace(chains[i]); c != "inherit" && settings.IsValidRateChallengeMode(c) {
				chain = c
			}
		}
		extras = append(extras, settings.JA4VerdictExtraRule{ID: id, Pattern: p, Verdict: v, Action: a})
		outChains = append(outChains, chain)
		outTitles = append(outTitles, t)
		outDisabled = append(outDisabled, !isEnabled)
		outUpdated = append(outUpdated, ts)
		outChanged = append(outChanged, clampUpdatedAt(cs, ts, now))
	}
	n.JA4Verdicts.Extra = extras
	n.JA4Verdicts.ExtraTitle = outTitles
	n.JA4Verdicts.ExtraDisabled = outDisabled
	n.JA4Verdicts.ExtraCreatedAt = outUpdated
	n.JA4Verdicts.ExtraUpdatedAt = outChanged

	// JA4 default action (= challenge chain when ja4 hits action=bot).
	// Blank/invalid resets to unset (= the picker's "(unset)" option) so a
	// no-op tab save cannot pin the displayed fallback.
	if v := strings.TrimSpace(r.FormValue("ja4_default_action")); settings.IsValidRateChallengeMode(v) {
		n.JA4Verdicts.DefaultAction = v
	} else {
		n.JA4Verdicts.DefaultAction = ""
	}
	// JA4 per-preset action override.
	presetActions := map[string]string{}
	for k, vals := range r.Form {
		if !strings.HasPrefix(k, "ja4_preset_action__") {
			continue
		}
		id := strings.TrimPrefix(k, "ja4_preset_action__")
		if id == "" || len(vals) == 0 {
			continue
		}
		v := strings.TrimSpace(vals[0])
		if v == "" || v == "inherit" {
			continue
		}
		if !settings.IsValidRateChallengeMode(v) {
			continue
		}
		presetActions[id] = v
	}
	if len(presetActions) == 0 {
		n.JA4Verdicts.PresetAction = nil
	} else {
		n.JA4Verdicts.PresetAction = presetActions
	}
	// JA4 per-extra action override (parallel slice aligned with Extra; read
	// in the row loop above).
	// Compact: drop a trailing run of empties so the YAML stays small.
	for len(outChains) > 0 && outChains[len(outChains)-1] == "" {
		outChains = outChains[:len(outChains)-1]
	}
	if len(outChains) == 0 {
		n.JA4Verdicts.ExtraAction = nil
	} else {
		n.JA4Verdicts.ExtraAction = outChains
	}

	// Assign IDs to new entries (= ID=0). Preserve IDs of existing entries.
	tmp := settings.Settings{Nginx: *n}
	settings.BackfillExtraVerdictIDs(&tmp)
	n.JA4Verdicts.Extra = tmp.Nginx.JA4Verdicts.Extra
	return nil
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func toSet(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// applyProtectedForm receives the protected-paths tab form.  Mode == action:
// each row / preset carries a single mode (pow / captcha / pow_then_captcha)
// that maps 1:1 to the served chain -- no separate chain-action, default-action
// or rate-limit-linkage layer (all removed in the redesign).  Custom rows zip
// the parallel arrays protected_path / _title / _enabled / _created_at /
// _updated_at / _mode / _site into a flat ProtectedPath slice; presets carry
// protected_preset_enabled + a per-preset protected_preset_mode__<id> override.
func applyProtectedForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	pats := r.Form["protected_path"]
	titles := r.Form["protected_title"]
	enabledArr := r.Form["protected_enabled"]
	createdAtArr := r.Form["protected_created_at"]
	updatedAtArr := r.Form["protected_updated_at"]
	modes := r.Form["protected_mode"]
	sites := r.Form["protected_site"]
	maxLen := len(pats)
	for _, l := range []int{len(titles), len(enabledArr), len(createdAtArr), len(modes), len(sites)} {
		if l > maxLen {
			maxLen = l
		}
	}
	rows := make([]settings.ProtectedPath, 0, maxLen)
	now := time.Now().Unix()
	for i := 0; i < maxLen; i++ {
		var p, t, mode, site string
		isEnabled := true
		var ts, cs int64
		if i < len(pats) {
			p = strings.TrimSpace(pats[i])
		}
		if i < len(titles) {
			t = strings.TrimSpace(titles[i])
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(t)
		}
		if i < len(enabledArr) {
			isEnabled = enabledArr[i] == "1"
		}
		if i < len(createdAtArr) {
			ts, _ = strconv.ParseInt(strings.TrimSpace(createdAtArr[i]), 10, 64)
		}
		if i < len(updatedAtArr) {
			cs, _ = strconv.ParseInt(strings.TrimSpace(updatedAtArr[i]), 10, 64)
		}
		if i < len(modes) {
			mode = strings.TrimSpace(modes[i])
		}
		if !nginxconf.IsValidProtectedMode(mode) {
			mode = "" // blank = follow the tab default (resolved at read time)
		}
		if i < len(sites) {
			site = strings.TrimSpace(sites[i])
		}
		if p != "" {
			var err error
			if site, err = rowSite(site, "protected_site", lang); err != nil {
				return err
			}
		}
		if p == "" {
			continue
		}
		if patternHasControl(p) {
			return &listFieldError{Field: "protected_path", Value: p, Msg: i18n.Tf(lang, "err.pattern_line_break", p)}
		}
		if err := settings.CheckRegex(settings.PatternRegex(p)); err != nil {
			return &listFieldError{Field: "protected_path", Value: p, Msg: i18n.Tf(lang, "err.protected_regex", p, err)}
		}
		if ts <= 0 {
			ts = now
		}
		rows = append(rows, settings.ProtectedPath{
			Path:      p,
			Title:     t,
			Mode:      mode,
			Disabled:  !isEnabled,
			CreatedAt: ts,
			UpdatedAt: clampUpdatedAt(cs, ts, now),
			Site:      site,
		})
	}
	n.ProtectedPaths.Paths = rows

	// Receive presets: "protected_preset_enabled" carries the list of checked
	// IDs and is written directly to EnabledPresets.  Unknown IDs (= form
	// tampering) are dropped silently.
	known := map[string]bool{}
	for _, g := range nginxconf.ProtectedPathPresetGroups {
		known[g.ID] = true
	}
	enabled := []string{}
	for _, id := range r.Form["protected_preset_enabled"] {
		id = strings.TrimSpace(id)
		if known[id] {
			enabled = append(enabled, id)
		}
	}
	n.ProtectedPaths.EnabledPresets = enabled

	// Per-preset mode override (mode == action).  Store ONLY a value that
	// deviates from the preset's own default mode: a picker left on the default
	// carries no meaning, and storing it would make a no-op save rewrite the
	// config (and pin the default against a future change to it).  Empty map ->
	// nil so the yaml stays clean.
	presetModes := map[string]string{}
	for _, g := range nginxconf.ProtectedPathPresetGroups {
		// A blank pick means "follow the tab default" -- store nothing, so the
		// preset keeps tracking the default rather than freezing today's value.
		if v := strings.TrimSpace(r.FormValue("protected_preset_mode__" + g.ID)); nginxconf.IsValidProtectedMode(v) {
			presetModes[g.ID] = v
		}
	}
	if len(presetModes) == 0 {
		n.ProtectedPaths.PresetMode = nil
	} else {
		n.ProtectedPaths.PresetMode = presetModes
	}
	// Tab-level default a blank row / preset inherits.  Blank or invalid stores
	// nothing, which resolves to the shipped floor.
	if v := strings.TrimSpace(r.FormValue("protected_default_mode")); nginxconf.IsValidProtectedMode(v) {
		n.ProtectedPaths.DefaultMode = v
	} else {
		n.ProtectedPaths.DefaultMode = ""
	}
	return nil
}

// protectedExtraRule: row-UI struct for the protected-paths tab.  Mode is both
// the match mode and the action (pow / captcha / pow_then_captcha).
type protectedExtraRule struct {
	Pattern   string
	Title     string
	Mode      string
	Site      string
	Enabled   bool
	CreatedAt int64
	UpdatedAt int64 // unix sec of the last edit, 0 while untouched
}

// padToLen pads (or truncates) `s` to exactly `n` entries, filling missing
// slots with the empty string.  Used to keep per-row override slices aligned
// with the canonical row count for template rendering — the save handlers
// trim trailing-empty overrides to keep yaml compact, which would otherwise
// cause `index <slice> $i` to panic when the override is shorter than the
// canonical list.
func padToLen(s []string, n int) []string {
	if len(s) == n {
		return s
	}
	out := make([]string, n)
	for i := 0; i < n && i < len(s); i++ {
		out[i] = s[i]
	}
	return out
}

// protectedPathRows: surface ProtectedPath rows in the template's row-UI
// shape.  Mode defaults to "captcha" so a freshly-added row renders with a
// pre-selected dropdown.
func protectedPathRows(rows []settings.ProtectedPath) []protectedExtraRule {
	out := make([]protectedExtraRule, len(rows))
	for i, r := range rows {
		mode := r.Mode
		if !nginxconf.IsValidProtectedMode(mode) {
			mode = "" // blank = follow the tab default
		}
		out[i] = protectedExtraRule{
			Pattern:   r.Path,
			Title:     r.Title,
			Mode:      mode,
			Site:      r.Site,
			Enabled:   !r.Disabled,
			CreatedAt: r.CreatedAt,
			UpdatedAt: r.UpdatedAt,
		}
	}
	return out
}

// bypassPathRows: surface BypassPath rows in the row-UI shape used by the
// settings template (= booleans the template can branch on directly).
func bypassPathRows(rows []settings.BypassPath) []bypassPathRule {
	out := make([]bypassPathRule, len(rows))
	for i, r := range rows {
		out[i] = bypassPathRule{
			Pattern:   r.Path,
			Title:     r.Title,
			Site:      r.Site,
			Enabled:   !r.Disabled,
			CreatedAt: r.CreatedAt,
			UpdatedAt: r.UpdatedAt,
			SafeOnly:  r.SafeMethodsOnly,
		}
	}
	return out
}

// honeypotURLRow: row-UI struct surfaced to the settings template.  Mirrors
// settings.HoneypotURL but flips Disabled into Enabled so the templates can
// keep using `if .Enabled`.
type honeypotURLRow struct {
	Pattern   string
	Title     string
	Action    string
	Site      string
	Enabled   bool
	CreatedAt int64
	UpdatedAt int64 // unix sec of the last edit, 0 while untouched
}

// honeypotURLRows: turn the persisted HoneypotURL slice into the row-UI
// shape for rendering.
func honeypotURLRows(rows []settings.HoneypotURL) []honeypotURLRow {
	out := make([]honeypotURLRow, len(rows))
	for i, r := range rows {
		out[i] = honeypotURLRow{
			Pattern:   r.Path,
			Title:     r.Title,
			Action:    r.Action,
			Site:      r.Site,
			Enabled:   !r.Disabled,
			CreatedAt: r.CreatedAt,
			UpdatedAt: r.UpdatedAt,
		}
	}
	return out
}

// applyBypassPathsForm: receive the bypass-paths tab form (v2 = flat
// BypassPath slice).  Form fields: bp_path / _title / _enabled /
// _updated_at / _site / _methods -- zipped into BypassPath.
func applyBypassPathsForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	// Preset checkboxes: store only DEVIATIONS from each preset's DefaultOn —
	// checked-but-default-OFF lands in EnabledPresets, unchecked-but-default-ON
	// in DisabledPresets, a match with the default stores nothing.  That way a
	// preset added in a later version follows its own code-declared default on
	// this install too.  Unknown IDs (= form tampering) drop silently since only
	// known groups are consulted.
	checked := map[string]bool{}
	for _, id := range r.Form["bypass_path_preset_enabled"] {
		checked[strings.TrimSpace(id)] = true
	}
	enabled, disabled := []string{}, []string{}
	for _, g := range nginxconf.BypassPathPresetGroups {
		switch on := checked[g.ID]; {
		case on && !g.DefaultOn:
			enabled = append(enabled, g.ID)
		case !on && g.DefaultOn:
			disabled = append(disabled, g.ID)
		}
	}
	n.BypassPaths.EnabledPresets = enabled
	n.BypassPaths.DisabledPresets = disabled

	pats := r.Form["bp_path"]
	titles := r.Form["bp_title"]
	rowEnabled := r.Form["bp_enabled"]
	createdAtArr := r.Form["bp_created_at"]
	updatedAtArr := r.Form["bp_updated_at"]
	sites := r.Form["bp_site"]
	methodsArr := r.Form["bp_methods"]
	maxLen := len(pats)
	for _, l := range []int{len(titles), len(rowEnabled), len(createdAtArr), len(sites)} {
		if l > maxLen {
			maxLen = l
		}
	}
	rows := make([]settings.BypassPath, 0, maxLen)
	now := time.Now().Unix()
	for i := 0; i < maxLen; i++ {
		var p, t, site, methods string
		isEnabled := true
		var ts, cs int64
		if i < len(pats) {
			p = strings.TrimSpace(pats[i])
		}
		if i < len(titles) {
			t = strings.TrimSpace(titles[i])
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(t)
		}
		if i < len(rowEnabled) {
			isEnabled = rowEnabled[i] == "1"
		}
		if i < len(createdAtArr) {
			ts, _ = strconv.ParseInt(strings.TrimSpace(createdAtArr[i]), 10, 64)
		}
		if i < len(updatedAtArr) {
			cs, _ = strconv.ParseInt(strings.TrimSpace(updatedAtArr[i]), 10, 64)
		}
		if i < len(sites) {
			site = strings.TrimSpace(sites[i])
		}
		if i < len(methodsArr) {
			methods = strings.TrimSpace(methodsArr[i])
		}
		if p != "" {
			var err error
			if site, err = rowSite(site, "bp_site", lang); err != nil {
				return err
			}
		}
		if p == "" {
			continue
		}
		if patternHasControl(p) {
			return &listFieldError{Field: "bp_path", Value: p, Msg: i18n.Tf(lang, "err.pattern_line_break", p)}
		}
		if err := settings.CheckRegex(settings.PatternRegex(p)); err != nil {
			return &listFieldError{Field: "bp_path", Value: p, Msg: i18n.Tf(lang, "err.bypass_path_regex", p, err)}
		}
		// The methods picker offers two values.  Anything else is refused
		// rather than read as "every method": a restriction the operator
		// asked for must not be dropped in silence.
		if methods != "" && methods != bypassMethodsSafe {
			return &listFieldError{Field: "bp_path", Value: p, Msg: i18n.Tf(lang, "err.bypass_path_methods", methods)}
		}
		if ts <= 0 {
			ts = now
		}
		rows = append(rows, settings.BypassPath{
			Path:            p,
			Title:           t,
			Disabled:        !isEnabled,
			CreatedAt:       ts,
			UpdatedAt:       clampUpdatedAt(cs, ts, now),
			Site:            site,
			SafeMethodsOnly: methods == bypassMethodsSafe,
		})
	}
	n.BypassPaths.Paths = rows
	return nil
}

// applyExemptPathsForm: receive one per-axis exempt-path list (geo tab uses
// prefix "gx", asn tab "ax").  Same row shape as the bypass-paths rows --
// <prefix>_path / _title / _enabled / _updated_at / _site zipped into
// BypassPath -- but no presets, and written to the axis's ExemptPaths (drops
// only that axis) instead of BypassPaths (which vetoes every judgment).
func applyExemptPathsForm(dst *[]settings.BypassPath, prefix string, r *http.Request, lang i18n.Lang) error {
	pats := r.Form[prefix+"_path"]
	titles := r.Form[prefix+"_title"]
	rowEnabled := r.Form[prefix+"_enabled"]
	createdAtArr := r.Form[prefix+"_created_at"]
	updatedAtArr := r.Form[prefix+"_updated_at"]
	sites := r.Form[prefix+"_site"]
	maxLen := len(pats)
	for _, l := range []int{len(titles), len(rowEnabled), len(createdAtArr), len(sites)} {
		if l > maxLen {
			maxLen = l
		}
	}
	rows := make([]settings.BypassPath, 0, maxLen)
	now := time.Now().Unix()
	for i := 0; i < maxLen; i++ {
		var p, t, site string
		isEnabled := true
		var ts, cs int64
		if i < len(pats) {
			p = strings.TrimSpace(pats[i])
		}
		if i < len(titles) {
			t = strings.TrimSpace(titles[i])
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(t)
		}
		if i < len(rowEnabled) {
			isEnabled = rowEnabled[i] == "1"
		}
		if i < len(createdAtArr) {
			ts, _ = strconv.ParseInt(strings.TrimSpace(createdAtArr[i]), 10, 64)
		}
		if i < len(updatedAtArr) {
			cs, _ = strconv.ParseInt(strings.TrimSpace(updatedAtArr[i]), 10, 64)
		}
		if i < len(sites) {
			site = strings.TrimSpace(sites[i])
		}
		if p != "" {
			var err error
			if site, err = rowSite(site, prefix+"_site", lang); err != nil {
				return err
			}
		}
		if p == "" {
			continue
		}
		if patternHasControl(p) {
			return &listFieldError{Field: prefix + "_path", Value: p, Msg: i18n.Tf(lang, "err.pattern_line_break", p)}
		}
		if err := settings.CheckRegex(settings.PatternRegex(p)); err != nil {
			return &listFieldError{Field: prefix + "_path", Value: p, Msg: i18n.Tf(lang, "err.bypass_path_regex", p, err)}
		}
		if ts <= 0 {
			ts = now
		}
		rows = append(rows, settings.BypassPath{
			Path:      p,
			Title:     t,
			Disabled:  !isEnabled,
			CreatedAt: ts,
			UpdatedAt: clampUpdatedAt(cs, ts, now),
			Site:      site,
		})
	}
	*dst = rows
	return nil
}

// applyRedirectExemptForm parses the HTTPS-redirect exemption UI: preset
// checkboxes (redirect_exempt_preset_enabled) + custom rows (re_type / re_pattern
// / re_title / re_enabled).  Same deviation model as bypass paths (a missing
// exemption is the unsafe state, so a default-on preset always applies).
func applyRedirectExemptForm(n *settings.Nginx, r *http.Request, lang i18n.Lang) error {
	checked := map[string]bool{}
	for _, id := range r.Form["redirect_exempt_preset_enabled"] {
		checked[strings.TrimSpace(id)] = true
	}
	enabled, disabled := []string{}, []string{}
	for _, g := range nginxconf.RedirectExemptPresetGroups {
		switch on := checked[g.ID]; {
		case on && !g.DefaultOn:
			enabled = append(enabled, g.ID)
		case !on && g.DefaultOn:
			disabled = append(disabled, g.ID)
		}
	}
	n.HTTPSRedirectExempt.EnabledPresets = enabled
	n.HTTPSRedirectExempt.DisabledPresets = disabled

	types := r.Form["re_type"]
	pats := r.Form["re_pattern"]
	titles := r.Form["re_title"]
	rowEnabled := r.Form["re_enabled"]
	createdAtArr := r.Form["re_created_at"]
	updatedAtArr := r.Form["re_updated_at"]
	maxLen := len(pats)
	for _, l := range []int{len(types), len(titles), len(rowEnabled), len(createdAtArr)} {
		if l > maxLen {
			maxLen = l
		}
	}
	rows := make([]settings.HTTPSRedirectExemptRule, 0, maxLen)
	now := time.Now().Unix()
	for i := 0; i < maxLen; i++ {
		var typ, p, t string
		isEnabled := true
		var ts, cs int64
		if i < len(types) {
			typ = strings.TrimSpace(types[i])
		}
		if typ != nginxconf.RedirectExemptMatchUA {
			typ = nginxconf.RedirectExemptMatchPath
		}
		if i < len(pats) {
			p = strings.TrimSpace(pats[i])
		}
		if i < len(titles) {
			t = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(strings.TrimSpace(titles[i]))
		}
		if i < len(rowEnabled) {
			isEnabled = rowEnabled[i] == "1"
		}
		if i < len(createdAtArr) {
			ts, _ = strconv.ParseInt(strings.TrimSpace(createdAtArr[i]), 10, 64)
		}
		if i < len(updatedAtArr) {
			cs, _ = strconv.ParseInt(strings.TrimSpace(updatedAtArr[i]), 10, 64)
		}
		if p == "" {
			continue
		}
		if patternHasControl(p) {
			return fmt.Errorf("%s", i18n.Tf(lang, "err.pattern_line_break", p))
		}
		if err := settings.CheckRegex(settings.PatternRegex(p)); err != nil {
			return fmt.Errorf("%s", i18n.Tf(lang, "err.redirect_exempt_regex", p, err))
		}
		if ts <= 0 {
			ts = now
		}
		rows = append(rows, settings.HTTPSRedirectExemptRule{
			Type:      typ,
			Pattern:   p,
			Title:     t,
			Disabled:  !isEnabled,
			CreatedAt: ts,
			UpdatedAt: clampUpdatedAt(cs, ts, now),
		})
	}
	n.HTTPSRedirectExempt.Rules = rows
	return nil
}

// bypassPathRule: row-UI struct surfaced to the template renderer.  Mirrors
// the underlying settings.BypassPath but uses booleans the template can
// branch on directly.
type bypassPathRule struct {
	Pattern   string
	Title     string
	Site      string
	Enabled   bool
	CreatedAt int64
	UpdatedAt int64 // unix sec of the last edit, 0 while untouched
	// SafeOnly: the row passes GET / HEAD / OPTIONS only (bypass paths; the
	// exempt-path lists have no such column).
	SafeOnly bool
}

// bypassMethodsSafe: the value the bypass-paths rows' methods picker
// (bp_methods) submits for "GET, HEAD, OPTIONS only"; "" is every method.
const bypassMethodsSafe = "safe"

// applyCaptchaForm: receive the captcha tab form. Reads the provider radio +
// per-provider site_key / secret_key + recaptcha min_score. An empty secret_key
// submit preserves the current value (= matches the "***" placeholder UX
// where the value is not edited).
// parseChallengeCustomColors reads the per-theme color override inputs from the
// theme-tab form.  Each recolorable theme contributes a "customize" checkbox
// (custom_on_<theme>) plus a bg + text color (custom_bg_<theme> /
// custom_text_<theme>); an entry is kept only when the box is ticked AND both
// colors validate as hex, so a half-set or unchecked theme leaves no override
// (= the built-in palette).  "auto" has no inputs (it composes default + dark).
// Returns nil when nothing is overridden so the config stays clean.
func parseChallengeCustomColors(r *http.Request) map[string]settings.ChallengeThemeColors {
	out := map[string]settings.ChallengeThemeColors{}
	for _, name := range []string{"light", "dark", "terminal", "paper", "cat"} {
		if r.FormValue("custom_on_"+name) != "1" {
			continue
		}
		bg := strings.TrimSpace(r.FormValue("custom_bg_" + name))
		text := strings.TrimSpace(r.FormValue("custom_text_" + name))
		if settings.IsValidHexColor(bg) && settings.IsValidHexColor(text) {
			out[name] = settings.ChallengeThemeColors{Bg: bg, Text: text}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// captchaProviderName: the outside providers as the CAPTCHA tab calls them.
var captchaProviderName = map[string]string{
	"turnstile": "Cloudflare Turnstile",
	"hcaptcha":  "hCaptcha",
	"recaptcha": "Google reCAPTCHA v3",
}

func applyCaptchaForm(c *settings.Captcha, r *http.Request, lang i18n.Lang) error {
	provider := strings.TrimSpace(r.FormValue("provider"))
	switch provider {
	case "", "builtin", "turnstile", "hcaptcha", "recaptcha":
		// ok
	default:
		return fmt.Errorf("invalid provider: %s", provider)
	}
	if provider == "" {
		provider = "builtin"
	}
	c.Provider = provider

	// site_key is a public value exposed in HTML. Empty submit overwrites (= allow "delete").
	c.TurnstileSiteKey = strings.TrimSpace(r.FormValue("turnstile_site_key"))
	c.HCaptchaSiteKey = strings.TrimSpace(r.FormValue("hcaptcha_site_key"))
	c.RecaptchaSiteKey = strings.TrimSpace(r.FormValue("recaptcha_site_key"))

	// secret_key: empty submit preserves the value (= express "do not change"
	// via the form). Explicit clear would need a dedicated button
	// (= omitted now; add if/when needed).
	if v := postedSecret(r, "turnstile_secret_key", ""); v != "" {
		c.TurnstileSecretKey = v
	}
	if v := postedSecret(r, "hcaptcha_secret_key", ""); v != "" {
		c.HCaptchaSecretKey = v
	}
	if v := postedSecret(r, "recaptcha_secret_key", ""); v != "" {
		c.RecaptchaSecretKey = v
	}
	// A provider cannot be asked without both of its keys.  The secret key's
	// field is empty for one that is stored too, so a forgotten one looks no
	// different: say it, and save nothing.
	if missing := c.MissingKeys(); missing != nil {
		return errors.New(i18n.Tf(lang, "err.captcha_keys", captchaProviderName[provider], strings.Join(missing, ", ")))
	}

	// reCAPTCHA v3 min_score (0.0..1.0). Empty / invalid falls back to 0.5.
	if v := strings.TrimSpace(r.FormValue("recaptcha_min_score")); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 || f > 1 {
			return fmt.Errorf("recaptcha_min_score must be above 0 and at most 1 (got %q)", v)
		}
		c.RecaptchaMinScore = f
	}
	if c.RecaptchaMinScore <= 0 {
		c.RecaptchaMinScore = 0.5
	}

	// Builtin behavioral CAPTCHA threshold, above 0 and at most 1: 0 would let
	// everything pass, and in the file it stands for unset.  Only consulted
	// when Provider == "builtin"; harmless to store otherwise.  Empty submit
	// preserves the current value.
	if v := strings.TrimSpace(r.FormValue("builtin_score_threshold")); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 || f > 1 {
			return fmt.Errorf("builtin_score_threshold must be above 0 and at most 1 (got %q)", v)
		}
		c.BuiltinScoreThreshold = f
	}
	c.BuiltinScoreThreshold = c.BuiltinScoreThresholdResolved()
	return nil
}

// applyChallengeForm: receive the challenge tab form. Configures the _bv
// cookie TTL issued after PoW/CAPTCHA passes + behavioral CAPTCHA score
// threshold + DB events insertion rate-limit.
//
//	pow_cookie_valid_seconds      : 60..31_536_000 (= 1 minute .. 1 year). server-side check window for
//	                                _bv issued via the PoW path.  HMAC payload now carries an
//	                                exact unix-second issuance timestamp, so any value in this
//	                                range is honored at second precision.
//	captcha_cookie_valid_seconds  : same range for the CAPTCHA path.
//	debug_rate_limit_per_5min     : 1-10000 (= rate limit for inserting challenge debug
//	                                           payloads from the same IP into unmask_event.
//	                                           default 20).
//
// The behavioral CAPTCHA pass threshold has moved to the captcha tab
// (= applyCaptchaForm / builtin_score_threshold) since it only applies to
// the builtin provider -- third-party providers use their own siteverify.
//
// Operates on a *settings.ChallengeValues record (= one Default or one site
// entry).  applyChallengeFormV2 wraps this so a single form submit updates
// the Default record and adds / edits the per-site cards in one pass.
func applyChallengeForm(c *settings.ChallengeValues, r *http.Request) error {
	if v := strings.TrimSpace(r.FormValue("pow_cookie_valid_seconds")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 60 || n > 31_536_000 {
			return fmt.Errorf("pow_cookie_valid_seconds must be an integer in 60-31536000 (= 1 minute .. 1 year, got %q)", v)
		}
		c.PowCookieValidSeconds = n
	}
	if v := strings.TrimSpace(r.FormValue("captcha_cookie_valid_seconds")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 60 || n > 31_536_000 {
			return fmt.Errorf("captcha_cookie_valid_seconds must be an integer in 60-31536000 (= 1 minute .. 1 year, got %q)", v)
		}
		c.CaptchaCookieValidSeconds = n
	}
	if v := strings.TrimSpace(r.FormValue("pow_difficulty")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 8 || n > 24 {
			return fmt.Errorf("pow_difficulty must be an integer in 8-24 (got %q)", v)
		}
		c.PowDifficulty = n
	} else {
		// Blank field = unset: track ResolvedPowDifficulty's built-in default
		// instead of pinning today's number.
		c.PowDifficulty = 0
	}
	// Display style.  The radio always posts; "visible" is what unset already
	// resolves to, so it is stored as the non-deviation "".
	switch v := strings.TrimSpace(r.FormValue("challenge_display_style")); v {
	case settings.ChallengeDisplayInvisible:
		c.DisplayStyle = settings.ChallengeDisplayInvisible
	case settings.ChallengeDisplayVisible, "":
		c.DisplayStyle = ""
	default:
		return fmt.Errorf("challenge_display_style must be visible or invisible (got %q)", v)
	}
	// min_display_ms: blank = follow the built-in default (800); an explicit 0
	// = no floor.  The pointer keeps those two states apart in config.yml.
	if v := strings.TrimSpace(r.FormValue("min_display_ms")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 30000 {
			return fmt.Errorf("min_display_ms must be an integer in 0-30000 (got %q)", v)
		}
		c.MinDisplayMS = &n
	} else {
		c.MinDisplayMS = nil
	}
	if v := strings.TrimSpace(r.FormValue("invisible_reveal_ms")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 100 || n > 30000 {
			return fmt.Errorf("invisible_reveal_ms must be an integer in 100-30000 (got %q)", v)
		}
		c.InvisibleRevealMS = n
	} else {
		// Blank = follow the built-in default (1200).
		c.InvisibleRevealMS = 0
	}
	// reveal_fade_ms: blank = default (200); explicit 0 = no fade.
	if v := strings.TrimSpace(r.FormValue("reveal_fade_ms")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 5000 {
			return fmt.Errorf("reveal_fade_ms must be an integer in 0-5000 (got %q)", v)
		}
		c.RevealFadeMS = &n
	} else {
		c.RevealFadeMS = nil
	}
	if v := strings.TrimSpace(r.FormValue("debug_rate_limit_per_5min")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10000 {
			return fmt.Errorf("debug_rate_limit_per_5min must be an integer in 1-10000 (got %q)", v)
		}
		c.DebugRateLimitPer5Min = n
	}
	// public_test_pages: HTML checkboxes don't send anything when unchecked,
	// so we use the adjacent hidden marker `public_test_pages_present` to
	// detect "came from form" and persist true/false accordingly.
	// If the marker is missing, we do not touch the value.
	if r.FormValue("public_test_pages_present") != "" {
		c.PublicTestPages = settings.BoolPtr(r.FormValue("public_test_pages") == "1")
		// Optional Basic Auth password.  Only honored when PublicTestPages
		// is on, but persist the value regardless so toggling the checkbox
		// back on doesn't silently lose what the operator typed.
		c.PublicTestPagesPassword = postedSecret(r, "public_test_pages_password", c.PublicTestPagesPassword)
	}
	// public_test_pages_site_picker: same hidden-marker pattern as above.
	if r.FormValue("public_test_pages_site_picker_present") != "" {
		c.PublicTestPagesSitePicker = settings.BoolPtr(r.FormValue("public_test_pages_site_picker") == "1")
	}
	// challenge_js_inline: the same pattern.  What the box says is written
	// as the record's answer here; the callers take out an answer that says
	// nothing (off on Default, which is what unset means; on a site, what
	// Default says).
	if r.FormValue("challenge_js_inline_present") != "" {
		c.ChallengeJSInline = settings.BoolPtr(r.FormValue("challenge_js_inline") == "1")
	}
	// challenge_page_gzip: the same pattern, for a box that is ticked where
	// nothing is said.
	if r.FormValue("challenge_page_gzip_present") != "" {
		c.ChallengePageGzip = settings.BoolPtr(r.FormValue("challenge_page_gzip") == "1")
	}
	return nil
}

// applyRateLimitForm: receive the rate-limit tab form. Only the default zone
// is editable here (= named zones are edited directly in yaml; UI for them
// is planned for v0.2).
func applyRateLimitForm(c *settings.RateLimitConfig, r *http.Request) error {
	// The default card is an axis TABLE now: three always-visible rows (IP /
	// JA4 / IP+JA4), each an independent parallel limit with its own enable
	// toggle.  Storage stays in the pre-row shape: the PRIMARY row (first
	// enabled in ip > ip+ja4 > ja4 order) writes Key + Default exactly as the
	// old single-key form did -- an untouched install round-trips
	// byte-identically and an older binary still reads the primary correctly
	// -- while non-primary rows (and switched-off rows with tuned values)
	// live in the per-axis structs.
	type axisPost struct {
		kind string
		on   bool
		rpm  int // -1 = field left empty
		bur  int
		mode string
	}
	readInt := func(field string, minV, maxV int) (int, error) {
		v := strings.TrimSpace(r.FormValue(field))
		if v == "" {
			return -1, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < minV || n > maxV {
			return 0, fmt.Errorf("%s must be an integer in %d-%d (got %q)", field, minV, maxV, v)
		}
		return n, nil
	}
	posts := make([]axisPost, 0, 3)
	for _, ax := range []struct{ kind, field string }{
		{settings.RateLimitKeyIP, "ip"},
		{settings.RateLimitKeyJA4, "ja4"},
		{settings.RateLimitKeyIPAndJA4, "ipja4"},
	} {
		p := axisPost{kind: ax.kind, on: r.FormValue("axis_"+ax.field+"_on") != ""}
		var err error
		if p.rpm, err = readInt("axis_"+ax.field+"_rpm", 1, 100000); err != nil {
			return err
		}
		// No burst of 0: nginx takes none, and what ran in its place was the
		// row's default (AxisRow.BurstInForce).
		if p.bur, err = readInt("axis_"+ax.field+"_burst", 1, 100000); err != nil {
			return err
		}
		p.mode = strings.TrimSpace(r.FormValue("axis_" + ax.field + "_chmode"))
		if p.mode != "" && !settings.IsValidRateChallengeMode(p.mode) {
			return fmt.Errorf("axis %s: challenge_mode invalid (got %q)", ax.field, p.mode)
		}
		posts = append(posts, p)
	}
	primaryIdx := -1
	for _, i := range []int{0, 2, 1} { // ip > ip+ja4 > ja4
		if posts[i].on {
			primaryIdx = i
			break
		}
	}
	if primaryIdx < 0 {
		return fmt.Errorf("%s", "rate-limit: at least one of the IP / JA4 / IP+JA4 rows must stay enabled (the default zone cannot be switched off entirely)")
	}
	pr := posts[primaryIdx]
	primaryChanged := c.ResolvedKey() != pr.kind
	if pr.kind == settings.RateLimitKeyIP {
		// "ip" IS the resolve default -- store the non-deviation as unset so
		// a no-op save leaves the config untouched.
		c.Key = ""
	} else {
		c.Key = pr.kind
	}
	// A field left empty shows the seed as its placeholder, and is that.  It
	// kept the figure from before the save where the axis was the same one.
	setDef := func(dst *int, posted, seed int) {
		if posted < 0 {
			posted = seed
		}
		*dst = posted
	}
	setDef(&c.Default.RequestsPerMin, pr.rpm, settings.AxisSeedRPM(pr.kind))
	setDef(&c.Default.Burst, pr.bur, settings.AxisSeedBurst(pr.kind))
	if pr.mode != "" {
		c.Default.ChallengeMode = pr.mode
	} else if primaryChanged {
		c.Default.ChallengeMode = "" // resolves to the recommended chain
	}
	// Default.Name is fixed (= "unmask_rate"). Not editable in the UI.
	if c.Default.Name == "" {
		c.Default.Name = "unmask_rate"
	}
	for i, p := range posts {
		st := &c.IPLimit
		switch p.kind {
		case settings.RateLimitKeyJA4:
			st = &c.JA4Limit
		case settings.RateLimitKeyIPAndJA4:
			st = &c.IPJA4Limit
		}
		if i == primaryIdx {
			*st = settings.AxisLimitConfig{} // the primary lives in Key+Default only
			continue
		}
		// The mode select always posts a concrete value (no inherit option on
		// axis rows), so it carries no touched/untouched signal -- an
		// untouched row is one with no numeric input and the toggle off.
		if !p.on && p.rpm < 0 && p.bur < 0 {
			*st = settings.AxisLimitConfig{} // untouched row leaves no trace
			continue
		}
		row := settings.AxisLimitConfig{Enabled: p.on, ChallengeMode: p.mode}
		pick := func(posted, seed int) int {
			if posted >= 0 {
				return posted
			}
			if p.on {
				return seed // enabling on the placeholder adopts the documented seed
			}
			return 0
		}
		row.RequestsPerMin = pick(p.rpm, settings.AxisSeedRPM(p.kind))
		row.Burst = pick(p.bur, settings.AxisSeedBurst(p.kind))
		*st = row
	}

	// zones[]: zone_<i>_name / zone_<i>_paths (newline-sep) / zone_<i>_rpm /
	// Read zone_<i>_burst / zone_<i>_chmode in order.
	// After delete, JS keeps indices contiguous, so the first number the form
	// has no name field for is the end.
	const maxZones = 100
	zones := []settings.RateZone{}
	zoneNamesSeen := map[string]bool{}
	for i := 0; ; i++ {
		prefix := fmt.Sprintf("zone_%d_", i)
		if _, sent := r.Form[prefix+"name"]; !sent {
			break
		}
		refuse := func(format string, args ...any) error {
			return &listFieldError{Field: prefix + "name", Row: 1, Msg: fmt.Sprintf(format, args...)}
		}
		name := strings.TrimSpace(r.FormValue(prefix + "name"))
		if name == "" {
			// A row added and left alone is none: the blank row's figures
			// (rl-zone-row-tpl) and nothing else.  Any other lacks its name --
			// one that was cleared, above all: the zone was left out of a save
			// that said it was made.
			for field, blank := range map[string]string{"was": "", "paths": "", "site": "", "key": "", "chmode": "", "rpm": "30", "burst": "10"} {
				if v := strings.TrimSpace(r.FormValue(prefix + field)); v != "" && v != blank {
					return refuse("rate-limit: zone %d has no name (letters, digits and '_')", i+1)
				}
			}
			continue
		}
		if len(zones) == maxZones {
			return refuse("zone %s: %d zones at most", name, maxZones)
		}
		if zoneNamesSeen[name] {
			return refuse("zone name %q is duplicated", name)
		}
		zoneNamesSeen[name] = true
		if name == c.Default.Name || settings.RateZoneNameTaken(name) {
			return refuse("zone name %q is reserved", name)
		}
		// validation: alnum + "_" only.
		if !rateZoneNameRE.MatchString(name) {
			return refuse("zone name %q: alnum and '_' only (= nginx limit_req_zone name syntax)", name)
		}
		rpm, err := strconv.Atoi(strings.TrimSpace(r.FormValue(prefix + "rpm")))
		if err != nil || rpm < 1 || rpm > 100000 {
			return refuse("zone %s: requests_per_min must be in 1-100000 (got %q)", name, r.FormValue(prefix+"rpm"))
		}
		burst, err := strconv.Atoi(strings.TrimSpace(r.FormValue(prefix + "burst")))
		if err != nil || burst < 1 || burst > 100000 {
			return refuse("zone %s: burst must be in 1-100000 (got %q)", name, r.FormValue(prefix+"burst"))
		}
		chmode := strings.TrimSpace(r.FormValue(prefix + "chmode"))
		if chmode != "" && !settings.IsValidRateChallengeMode(chmode) {
			return refuse("zone %s: challenge_mode invalid (got %q)", name, chmode)
		}
		// paths: textarea newline-separated → list. Skip empty / duplicate lines.
		paths := []string{}
		seen := map[string]bool{}
		for _, line := range strings.Split(r.FormValue(prefix+"paths"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || seen[line] {
				continue
			}
			// As on the other path lists: the renderer quotes what is special
			// to nginx, and a backslash is part of the patterns the help shows.
			if patternHasControl(line) {
				return refuse("zone %s: path %q holds a line break or another control character", name, line)
			}
			// Two on one line would be saved as one, which matches neither.
			if strings.Contains(line, " ") {
				return refuse(`zone %s: path %q has a space in it: write one path per line, and \x20 for a space in the address`, name, line)
			}
			// Same contract as the other path lists: a pattern that does not
			// compile is refused HERE, so nothing unparsable can reach the
			// render (where it would fail `nginx -t` and disable the module)
			// or MatchPath (where it would silently never match).
			if err := settings.CheckRegex(settings.PatternRegex(line)); err != nil {
				return refuse("zone %s: path %q is not a valid regular expression: %v", name, line, err)
			}
			seen[line] = true
			paths = append(paths, line)
		}
		// site: optional per-row Host filter (= multi-site v2 step b).
		// Empty value -> zone applies to every vhost.
		site, err := rowSite(r.FormValue(prefix+"site"), prefix+"site", i18n.LangEN)
		if err != nil {
			return refuse("zone %s: %v", name, err)
		}
		// key: per-zone counter-key kind.  Empty = inherit the install-wide
		// key ("ip" is NOT normalised away here: at zone level it means "pin
		// to IP even if the global key changes", which is a real choice).
		zkey := strings.TrimSpace(r.FormValue(prefix + "key"))
		if zkey != "" && !settings.IsValidRateLimitKey(zkey) {
			return refuse("zone %s: key must be empty (inherit) or one of ip / ja4 / ip+ja4 (got %q)", name, zkey)
		}
		// The checkbox submits when ON, so its absence is what marks a
		// disabled row -- carried by an explicit "_on" field rather than
		// inverting the visible control, so the stored flag and the UI agree
		// on which way is which.
		zones = append(zones, settings.RateZone{
			Name:           name,
			RequestsPerMin: rpm,
			Burst:          burst,
			PathPatterns:   paths,
			ChallengeMode:  chmode,
			Site:           site,
			Key:            zkey,
			Disabled:       strings.TrimSpace(r.FormValue(prefix+"on")) == "",
		})
	}
	c.Zones = zones
	if err := applyReuseForm(&c.Reuse, r); err != nil {
		return err
	}
	return applyPassBudgetForm(&c.PassBudget, r)
}

// applyPassBudgetForm reads the proof-of-work pass budget's fields the way
// applyReuseForm reads the reuse cap's: a blank number keeps the seed (stored
// as 0), captcha_only is stored as "", on is the default, and a form without
// the fields leaves it as stored.
func applyPassBudgetForm(pb *settings.PassBudgetConfig, r *http.Request) error {
	if _, ok := r.Form["pass_budget_action"]; !ok {
		return nil
	}
	next := settings.PassBudgetConfig{Disabled: r.FormValue("pass_budget_enabled") == ""}
	readInt := func(field string, minV, maxV int) (int, error) {
		v := strings.TrimSpace(r.FormValue(field))
		if v == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < minV || n > maxV {
			return 0, fmt.Errorf("%s must be an integer in %d-%d (got %q)", field, minV, maxV, v)
		}
		return n, nil
	}
	var err error
	if next.PerDay, err = readInt("pass_budget_per_day", settings.PassBudgetMinPerDay, settings.PassBudgetMaxPerDay); err != nil {
		return err
	}
	if next.BanHours, err = readInt("pass_budget_ban_hours", 1, settings.PassBudgetMaxBanHours); err != nil {
		return err
	}
	switch a := strings.TrimSpace(r.FormValue("pass_budget_action")); a {
	case "", settings.RateChallengeCaptchaOnly:
	case settings.RateChallengeDeny:
		next.Action = a
	default:
		return fmt.Errorf("pass_budget_action must be captcha_only or deny (got %q)", a)
	}
	*pb = next
	return nil
}

// applyReuseForm reads the pass-cookie reuse cap's fields.  A blank number
// keeps the seed (stored as 0), captcha_only (the default action) is stored
// as "", the cap being on is the default (stored as no Disabled), and a
// switched-off cap keeps its tuning -- so an untouched card writes no reuse key
// at all.  A form without the fields (a caller from before the cap) leaves it
// as stored.  The per-pass figure is refused below its window's minutes
// (settings.ReuseLimitConfig.PassWindowErr): nginx would refill it faster
// than the card says.
func applyReuseForm(ru *settings.ReuseLimitConfig, r *http.Request) error {
	if _, ok := r.Form["reuse_action"]; !ok {
		return nil
	}
	next := settings.ReuseLimitConfig{Disabled: r.FormValue("reuse_enabled") == ""}
	readInt := func(field string, minV, maxV int) (int, error) {
		v := strings.TrimSpace(r.FormValue(field))
		if v == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < minV || n > maxV {
			return 0, fmt.Errorf("%s must be an integer in %d-%d (got %q)", field, minV, maxV, v)
		}
		return n, nil
	}
	var err error
	if next.PerDay, err = readInt("reuse_per_day", settings.ReuseMinPerDay, settings.ReuseMaxPerDay); err != nil {
		return err
	}
	if next.Burst, err = readInt("reuse_burst", 1, settings.ReuseMaxBurst); err != nil {
		return err
	}
	if next.PassRequests, err = readInt("reuse_pass_requests", 1, settings.ReusePassMaxRequests); err != nil {
		return err
	}
	if next.PassMinutes, err = readInt("reuse_pass_minutes", 1, settings.ReusePassMaxMinutes); err != nil {
		return err
	}
	// The figure and its window stand together or not at all, blank fields
	// at their seeds: 30 with the window left blank is 30 every 60 minutes.
	if err = next.PassWindowErr(); err != nil {
		return fmt.Errorf("reuse_pass_requests / reuse_pass_minutes: %w", err)
	}
	switch a := strings.TrimSpace(r.FormValue("reuse_action")); a {
	case "", settings.RateChallengeCaptchaOnly:
	case settings.RateChallengeDeny:
		next.Action = a
	default:
		return fmt.Errorf("reuse_action must be captcha_only or deny (got %q)", a)
	}
	*ru = next
	return nil
}

// Deny-page design parsers (theme / wording tone / per-theme colors), used by
// applyBrandingForm since the deny design now rides on the per-site appearance
// record (BrandingValues).  rate (deny_*) and ban (ban_*) are parsed separately.

// parseDenyThemeField: "" / "auto" -> empty (follows the visitor OS); light/dark.
func parseDenyThemeField(r *http.Request, field string, dst *string) error {
	if v := strings.TrimSpace(r.FormValue(field)); v == "" || v == settings.DenyThemeAuto {
		*dst = ""
	} else if settings.IsValidDenyTheme(v) {
		*dst = v
	} else {
		return fmt.Errorf("%s must be one of auto / light / dark (got %q)", field, v)
	}
	return nil
}

// parseDenyPresetField: "" / "inherit" -> empty (follow the branding preset).
func parseDenyPresetField(r *http.Request, field string, dst *string) error {
	if v := strings.TrimSpace(r.FormValue(field)); v == "" || v == "inherit" {
		*dst = ""
	} else if settings.IsValidBrandingPreset(v) {
		*dst = v
	} else {
		return fmt.Errorf("%s must be inherit / friendly / neutral / minimal (got %q)", field, v)
	}
	return nil
}

// parseDenyColorsField: per-theme bg/text overrides under <prefix>_custom_*.  An
// entry is kept only when its toggle is on AND both colors validate as hex;
// otherwise the built-in deny palette stands.  nil when nothing is set.
func parseDenyColorsField(r *http.Request, prefix string) map[string]settings.ChallengeThemeColors {
	dcols := map[string]settings.ChallengeThemeColors{}
	for _, name := range []string{"light", "dark"} {
		if r.FormValue(prefix+"_custom_on_"+name) != "1" {
			continue
		}
		bg := strings.TrimSpace(r.FormValue(prefix + "_custom_bg_" + name))
		text := strings.TrimSpace(r.FormValue(prefix + "_custom_text_" + name))
		if settings.IsValidHexColor(bg) && settings.IsValidHexColor(text) {
			dcols[name] = settings.ChallengeThemeColors{Bg: bg, Text: text}
		}
	}
	if len(dcols) == 0 {
		return nil
	}
	return dcols
}

// rateZoneNameRE: nginx `limit_req_zone` name syntax (= alnum + underscore, 1..32 chars).
var rateZoneNameRE = regexp.MustCompile(`^[a-zA-Z0-9_]{1,32}$`)

// applyGeoForm: per-country rule axis (= settings.Nginx.Geo).
//
// Form fields:
//
//	geo_default_action : "" / "skip" / "pow_only" / "captcha_only" /
//	                       "pow_then_captcha" / "deny"  (= unmatched countries)
//	geo_country[]      : parallel array of ISO codes
//	geo_action[]       : parallel action per row (empty = inherit default)
//	geo_enabled_<i>    : per-row "1" when ticked (= rule active)
//	geo_updated_at[]   : preserved timestamp per row
//
// Rows are zipped by position.  Trailing empty Country slots are dropped.
// Duplicate Country codes return an error so the LookupRule linear scan
// doesn't silently pick the wrong row.
func applyGeoForm(c *settings.GeoConfig, r *http.Request) error {
	if v := strings.TrimSpace(r.FormValue("geo_default_action")); v != "" {
		if !settings.IsValidGeoAction(v) {
			return fmt.Errorf("geo_default_action invalid (got %q)", v)
		}
		// "skip" IS the resolve default (ResolvedDefaultAction) — store the
		// non-deviation as unset so a no-op save leaves the config untouched.
		if v == settings.GeoActionSkip {
			v = ""
		}
		c.DefaultAction = v
	} else {
		c.DefaultAction = ""
	}
	// Registered-rule inherit target.  pow_then_captcha IS the resolve
	// default (ResolvedDefaultRuleAction) -> store the non-deviation as unset.
	if v := strings.TrimSpace(r.FormValue("geo_default_rule_action")); v != "" {
		if !settings.IsValidGeoAction(v) {
			return fmt.Errorf("geo_default_rule_action invalid (got %q)", v)
		}
		if v == settings.RateChallengePoWThenCaptcha {
			v = ""
		}
		c.DefaultRuleAction = v
	} else {
		c.DefaultRuleAction = ""
	}

	// Default rate the geo tab inherits (registered-rule inherit action is
	// parsed above), mirroring the ASN tab.
	c.DefaultRatePerMin = 0
	if raw := strings.TrimSpace(r.FormValue("geo_default_rate")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			if v > 1_000_000 {
				v = 1_000_000
			}
			c.DefaultRatePerMin = v
		}
	}

	countries := r.Form["geo_country"]
	labels := r.Form["geo_label"]
	actions := r.Form["geo_action"]
	rates := r.Form["geo_rate"]
	enabledArr := r.Form["geo_enabled"]
	createdAt := r.Form["geo_created_at"]
	createdAtCh := r.Form["geo_updated_at"]

	rules := make([]settings.GeoRule, 0, len(countries))
	seen := map[string]bool{}
	now := time.Now().Unix()
	for i, raw := range countries {
		code := strings.ToUpper(strings.TrimSpace(raw))
		if code == "" {
			continue
		}
		if len(code) != 2 {
			return &listFieldError{Field: "geo_country", Value: code, Msg: fmt.Sprintf("country code %q: must be ISO 3166-1 alpha-2 (2 letters)", code)}
		}
		if !ipgeo.IsValidCountry(code) {
			return &listFieldError{Field: "geo_country", Value: code, Msg: fmt.Sprintf("unknown country code %q", code)}
		}
		if seen[code] {
			return &listFieldError{Field: "geo_country", Value: code, Msg: fmt.Sprintf("duplicate country code %q", code)}
		}
		seen[code] = true

		var action string
		if i < len(actions) {
			action = strings.TrimSpace(actions[i])
		}
		if action != "" && !settings.IsValidGeoAction(action) {
			return &listFieldError{Field: "geo_country", Value: code, Msg: fmt.Sprintf("country %s: action invalid (got %q)", code, action)}
		}

		enVal := r.FormValue(fmt.Sprintf("geo_enabled_%d", i))
		if enVal == "" && i < len(enabledArr) {
			enVal = enabledArr[i]
		}
		enOn := enVal == "1"

		var ts, cs int64
		if i < len(createdAt) {
			if n, err := strconv.ParseInt(strings.TrimSpace(createdAt[i]), 10, 64); err == nil {
				ts = n
			}
		}
		if i < len(createdAtCh) {
			if n, err := strconv.ParseInt(strings.TrimSpace(createdAtCh[i]), 10, 64); err == nil {
				cs = n
			}
		}
		if ts == 0 {
			ts = now
		}

		var label string
		if i < len(labels) {
			label = strings.TrimSpace(labels[i])
		}

		// Nullable rate: blank -> nil (inherit DefaultRatePerMin); an explicit
		// number (incl. 0 = "no throttle") -> a pointer to it.  Same as ASN.
		var rate *int
		if i < len(rates) {
			if raw := strings.TrimSpace(rates[i]); raw != "" {
				if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
					if v > 1_000_000 {
						v = 1_000_000
					}
					rv := v
					rate = &rv
				}
			}
		}

		rules = append(rules, settings.GeoRule{
			Country:    code,
			Label:      label,
			Action:     action,
			RatePerMin: rate,
			Enabled:    enOn,
			CreatedAt:  ts,
			UpdatedAt:  clampUpdatedAt(cs, ts, now),
		})
	}
	c.Rules = rules
	return nil
}

// applyAsnForm: receive the ASN sub-section of the geo tab.  The by-network
// sibling of applyGeoForm — same shape, keyed by AS number instead of country
// code.
// asnProviderRow: one catalog provider as the settings UI sees it.
type asnProviderRow struct {
	ID        string
	Label     string
	Enabled   bool
	Action    string // "" = inherit default
	ASNCount  int    // distinct ASNs matched in the loaded mmdb (-1 = not computed / no db)
	AddedIn   string // release the provider joined the catalog (v-form)
	UpdatedIn string // last release that changed its patterns ("updated vX")
	IsNew     bool   // added in a release newer than the operator's SeenVersion
	RateStr   string // per-provider rate override ("" = inherit the config default)
}

// asnProviderView returns the catalog providers merged with the operator's
// current selection, plus the number of ASNs each currently matches in the
// loaded mmdb (one walk for all providers; -1 when no ASN db is loaded).
func (h *Handler) asnProviderView(cfg settings.AsnConfig) []asnProviderRow {
	seenVer := h.snapshotSettings().Nginx.SeenVersion
	sel := map[string]settings.AsnProviderSel{}
	for _, p := range cfg.Providers {
		sel[p.ID] = p
	}
	// One mmdb walk tallies matched-ASN counts per provider.
	counts := map[string]int{}
	haveCounts := false
	if h.IPGeo != nil && h.IPGeo.ASNLoaded() {
		if path := strings.TrimSpace(h.cfg().IPGeo.MMDBASNPath); path != "" {
			pats := map[string][]string{}
			nums := map[string][]uint{}
			for _, hp := range settings.HostingProviders {
				pats[hp.ID] = hp.OrgPatterns
				nums[hp.ID] = hp.ASNs
			}
			if c, err := ipgeo.ASNCountsCached(path, pats, nums); err == nil {
				counts = c
				haveCounts = true
			}
		}
	}
	out := make([]asnProviderRow, 0, len(settings.HostingProviders))
	for _, hp := range settings.HostingProviders {
		row := asnProviderRow{
			ID:        hp.ID,
			Label:     hp.Label,
			ASNCount:  -1,
			AddedIn:   hp.AddedIn,
			UpdatedIn: hp.UpdatedIn,
			IsNew:     nginxconf.PresetIsNew(seenVer, hp.AddedIn),
		}
		if s, ok := sel[hp.ID]; ok {
			row.Enabled = s.Enabled
			row.Action = settings.NetActionWord(s.Action)
			row.RateStr = rateStr(s.RatePerMin)
		}
		if haveCounts {
			row.ASNCount = counts[hp.ID]
		}
		out = append(out, row)
	}
	return out
}

// asnCustomRow: one custom rule (exact ASN or org substring) for the UI.
type asnCustomRow struct {
	Value     string // "AS16509" for exact, or the org string
	IsOrg     bool
	Label     string
	Action    string
	RateStr   string // rate input value: "" = inherit default, "0" = no throttle, "N" = throttle
	Enabled   bool
	CreatedAt int64
	UpdatedAt int64 // unix sec of the last edit, 0 while untouched
}

// rateStr renders a nullable rate override for a form input: nil (inherit) -> "",
// an explicit value (incl. 0) -> its decimal string.
func rateStr(r *int) string {
	if r == nil {
		return ""
	}
	return strconv.Itoa(*r)
}

func asnCustomRuleView(cfg settings.AsnConfig) []asnCustomRow {
	out := make([]asnCustomRow, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		row := asnCustomRow{Label: r.Label, Action: settings.NetActionWord(r.Action), RateStr: rateStr(r.RatePerMin), Enabled: r.Enabled, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
		if r.ASN != 0 {
			row.Value = "AS" + strconv.FormatUint(uint64(r.ASN), 10)
		} else {
			row.Value = r.Org
			row.IsOrg = true
		}
		out = append(out, row)
	}
	return out
}

// labelMax bounds a rule's free-text label where nothing downstream budgets
// it (a honeypot title has its own, reasonRuleMax).  The hunt dialogs' label
// fields carry the same number in data-maxchars.
const labelMax = 200

func applyAsnForm(c *settings.AsnConfig, r *http.Request, lang i18n.Lang) error {
	if v := strings.TrimSpace(r.FormValue("asn_default_action")); v != "" {
		if !settings.IsValidGeoAction(v) {
			return fmt.Errorf("asn_default_action invalid (got %q)", v)
		}
		if v == settings.GeoActionSkip {
			v = "" // "skip" is the resolve default; store as unset (no-op save clean)
		}
		c.DefaultAction = v
	} else {
		c.DefaultAction = ""
	}

	// Registered-rule inherit target.  pow_then_captcha IS the resolve
	// default (ResolvedDefaultRuleAction) -> store the non-deviation as unset.
	if v := strings.TrimSpace(r.FormValue("asn_default_rule_action")); v != "" {
		if !settings.IsValidGeoAction(v) {
			return fmt.Errorf("asn_default_rule_action invalid (got %q)", v)
		}
		if v == settings.RateChallengePoWThenCaptcha {
			v = ""
		}
		c.DefaultRuleAction = v
	} else {
		c.DefaultRuleAction = ""
	}

	// Default rate: blank / 0 -> no default throttle.  A rule/provider inherits
	// this when its own rate is left blank (nil), mirroring DefaultAction.
	c.DefaultRatePerMin = 0
	if raw := strings.TrimSpace(r.FormValue("asn_default_rate")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			if v > 1_000_000 {
				v = 1_000_000
			}
			c.DefaultRatePerMin = v
		}
	}

	// The rule on herds from a cloud: on unless its box is clear.
	c.CloudHerdDisabled = r.FormValue("cloud_herd") != "1"

	// ── preset providers (catalog) ───
	// One checkbox + action select per catalog provider.  Store only enabled
	// ones (or ones with a non-inherit action, so a toggled-off provider that
	// carried an action round-trips its choice); a fully-default+disabled
	// provider is dropped to keep the YAML tidy.
	providers := make([]settings.AsnProviderSel, 0, len(settings.HostingProviders))
	for _, hp := range settings.HostingProviders {
		enOn := r.FormValue("asn_provider_enabled_"+hp.ID) == "1"
		action := strings.TrimSpace(r.FormValue("asn_provider_action_" + hp.ID))
		if action != "" && !settings.IsValidGeoAction(action) {
			return fmt.Errorf("provider %s: action invalid (got %q)", hp.ID, action)
		}
		// Nullable rate override, same rules as the custom rows: blank -> nil
		// (inherit DefaultRatePerMin), an explicit number (incl. 0 = no throttle)
		// -> a pointer to it.
		var rate *int
		if raw := strings.TrimSpace(r.FormValue("asn_provider_rate_" + hp.ID)); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
				if v > 1_000_000 {
					v = 1_000_000
				}
				rv := v
				rate = &rv
			}
		}
		// Drop a fully-default row (disabled, inherit action, inherit rate) to
		// keep the YAML tidy; a rate override alone is enough to keep it.
		if !enOn && action == "" && rate == nil {
			continue
		}
		providers = append(providers, settings.AsnProviderSel{ID: hp.ID, Action: action, Enabled: enOn, RatePerMin: rate})
	}
	c.Providers = providers

	// ── custom rules (exact AS number OR org substring) ───
	nums := r.Form["asn_number"]  // may hold "16509", "AS16509", or an org string
	labels := r.Form["asn_label"] // parallel to the row (org rules use this too)
	actions := r.Form["asn_action"]
	rates := r.Form["asn_rate"] // per-minute cap; "" / "0" -> action every request
	enabledArr := r.Form["asn_enabled"]
	createdAt := r.Form["asn_created_at"]
	createdAtCh := r.Form["asn_updated_at"]

	rules := make([]settings.AsnRule, 0, len(nums))
	seenNum := map[uint]bool{}
	seenOrg := map[string]bool{}
	now := time.Now().Unix()
	for i, raw := range nums {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var action string
		if i < len(actions) {
			action = strings.TrimSpace(actions[i])
		}
		if action != "" && !settings.IsValidGeoAction(action) {
			return &listFieldError{Field: "asn_number", Value: s, Msg: fmt.Sprintf("rule %q: action invalid (got %q)", s, action)}
		}
		var label string
		if i < len(labels) {
			label = strings.TrimSpace(labels[i])
			// Said on the row, as the page says it while typing; not cut.
			if utf8.RuneCountInString(label) > labelMax {
				return &listFieldError{Field: "asn_number", Value: s, Msg: i18n.Tf(lang, "err.value_long", labelMax)}
			}
		}
		enVal := r.FormValue(fmt.Sprintf("asn_enabled_%d", i))
		if enVal == "" && i < len(enabledArr) {
			enVal = enabledArr[i]
		}
		enOn := enVal == "1"
		var ts, cs int64
		if i < len(createdAt) {
			if v, err := strconv.ParseInt(strings.TrimSpace(createdAt[i]), 10, 64); err == nil {
				ts = v
			}
		}
		if i < len(createdAtCh) {
			if v, err := strconv.ParseInt(strings.TrimSpace(createdAtCh[i]), 10, 64); err == nil {
				cs = v
			}
		}
		if ts == 0 {
			ts = now
		}
		// Nullable rate: blank -> nil (inherit DefaultRatePerMin); an explicit
		// number (incl. 0 = "no throttle") -> a pointer to it.
		var rate *int
		if i < len(rates) {
			if raw := strings.TrimSpace(rates[i]); raw != "" {
				if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
					if v > 1_000_000 { // sanity cap; a per-minute rate above this is meaningless
						v = 1_000_000
					}
					rv := v
					rate = &rv
				}
			}
		}

		rule := settings.AsnRule{Label: label, Action: action, RatePerMin: rate, Enabled: enOn, CreatedAt: ts, UpdatedAt: clampUpdatedAt(cs, ts, now)}
		// "AS16509" / "16509" -> exact AS number; anything else -> org substring.
		numStr := strings.TrimPrefix(strings.TrimPrefix(s, "AS"), "as")
		if n, err := strconv.ParseUint(numStr, 10, 32); err == nil && n != 0 {
			if seenNum[uint(n)] {
				return &listFieldError{Field: "asn_number", Value: s, Msg: fmt.Sprintf("duplicate ASN %d", n)}
			}
			seenNum[uint(n)] = true
			rule.ASN = uint(n)
		} else {
			org := s
			// An organisation rule matches on this text: cutting it would
			// change what the rule matches without a word.
			if utf8.RuneCountInString(org) > labelMax {
				return &listFieldError{Field: "asn_number", Value: s, Msg: i18n.Tf(lang, "err.value_long", labelMax)}
			}
			// The text is the entry the challenge page names for the rule
			// (force_rule, inside a script); the page encodes it, and a
			// quote, a backslash or a line break is still refused here, as
			// the UA patterns refuse them.
			if strings.ContainsAny(org, "\"\\\x00\r\n") {
				return &listFieldError{Field: "asn_number", Value: s, Msg: i18n.Tf(lang, "err.rule_pattern_char", org)}
			}
			key := strings.ToLower(org)
			if seenOrg[key] {
				return &listFieldError{Field: "asn_number", Value: s, Msg: fmt.Sprintf("duplicate org rule %q", org)}
			}
			seenOrg[key] = true
			rule.Org = org
		}
		rules = append(rules, rule)
	}
	c.Rules = rules
	return nil
}

// applyNotificationsForm: receive the webhook notifications tab form.
func applyNotificationsForm(c *settings.Notifications, r *http.Request, lang i18n.Lang) error {
	c.Disabled = r.FormValue("disabled") == "1"
	c.URL = postedSecret(r, "url", c.URL)
	c.CriticalURL = postedSecret(r, "critical_url", c.CriticalURL)
	// "crit" is the default and is stored as no value, like the mail language.
	c.CriticalMinSeverity = ""
	if r.FormValue("critical_min_severity") == "warn" {
		c.CriticalMinSeverity = "warn"
	}
	format := strings.TrimSpace(r.FormValue("format"))
	switch format {
	case "slack", "discord", "generic":
		c.Format = format
	default:
		c.Format = "slack"
	}
	// The critical hook's own format; "" (the select's first entry) follows
	// Format, so an operator with two hooks on one service sets nothing.
	c.CriticalFormat = ""
	switch cf := strings.TrimSpace(r.FormValue("critical_format")); cf {
	case "slack", "discord", "generic":
		c.CriticalFormat = cf
	}
	c.SiteLabel = strings.TrimSpace(r.FormValue("site_label"))
	c.BanEvents = r.FormValue("ban_events") == "1"
	c.ChallengeBurst = r.FormValue("challenge_burst") == "1"
	// At least 1: a 0 turned the notification off for as long as the daemon
	// ran and came back as 50 at the next load (the file cannot hold it).
	// challenge_burst above is the switch.
	if v, err := strconv.Atoi(strings.TrimSpace(r.FormValue("burst_threshold_per_5m"))); err == nil && v >= 1 {
		c.BurstThresholdPer5m = v
	}
	c.WebhookDisabled = r.FormValue("webhook_disabled") == "1"
	c.MailDisabled = r.FormValue("mail_disabled") == "1"
	// Every address has to be one: while the field holds anything the alerts
	// go there and nowhere else, and a relay's refusal is only in the log.
	c.MailTo = strings.TrimSpace(r.FormValue("mail_to"))
	for _, a := range c.MailToResolved() {
		if p, err := netmail.ParseAddress(a); err != nil || p.Address != a {
			return errors.New(i18n.Tf(lang, "err.mail_to_invalid", a))
		}
	}
	// English is the default and is stored as no value, so a save that
	// changes nothing writes nothing.
	c.Lang = ""
	if r.FormValue("mail_lang") == "ja" {
		c.Lang = "ja"
	}
	return nil
}

// AdminNotifyTest: POST {base}/admin/api/notify/test — send a test event.
//
// Settings need not be persisted to disk (= we want to try in-flight values
// immediately). Pass url / format from the form directly to a one-shot
// notifier and POST once.
func (h *Handler) AdminNotifyTest(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": 0, "error": "bad_form"})
		return
	}
	url := strings.TrimSpace(r.FormValue("url"))
	if url == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": 0, "error": "url_empty"})
		return
	}
	if settings.IsSecretMask(url) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": 0, "error": i18n.T(i18n.Resolve(r), "err.notify_url_masked")})
		return
	}
	format := strings.TrimSpace(r.FormValue("format"))
	switch format {
	case "slack", "discord", "generic":
	default:
		format = "slack"
	}
	tmp := notifier.New(notifier.Config{
		URL:    url,
		Format: format,
		// Expand __hostname__ here too, so the test message shows exactly the
		// label a real alert would carry.
		Sites:     settings.ExpandHostPlaceholder(strings.TrimSpace(r.FormValue("site_label")), h.HostID),
		BanEvents: true,
	})
	if err := tmp.TestSend(r.Context()); err != nil {
		// Logged as well as answered: the reason must not depend on the
		// answer arriving -- a proxy can still swap it out.
		log.Printf("notify test: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": 0, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": 1})
}

// applyCommunityBansForm: receive the community-bans tab form.
//   - report_enabled  : "share to hub when BANning" (= also records terms accept)
//   - subscribe_mode  : "off" / "fetch" / "fetch_apply"
//
// The hub URLs live in defaults() (communitybans-package constants) and are not
// edited from the UI; the unmask.sh hub is the only target until the feature
// graduates beyond preview.
func applyCommunityBansForm(c *settings.CommunityBans, r *http.Request, lang i18n.Lang) error {
	// report_enabled is the unified clickwrap: one checkbox both enables
	// submission AND records terms acceptance (= ticking it is the
	// affirmative action).
	report := r.FormValue("report_enabled") == "1"
	c.SubmitEnabled = report
	if report {
		// Ticking the box is the acceptance.  Stamp time + version on first
		// accept or on a version bump (= re-accept after terms change).
		if c.TermsAcceptedAt == 0 || c.TermsAcceptedVersion < settings.CurrentCommunityBansTermsVersion {
			c.TermsAcceptedAt = time.Now().Unix()
		}
		c.TermsAcceptedVersion = settings.CurrentCommunityBansTermsVersion
	}
	// Unchecking report stops submission but keeps the acceptance record
	// (= re-enabling later does not require re-reading the terms unless the
	// version bumped in the meantime).
	switch strings.TrimSpace(r.FormValue("subscribe_mode")) {
	case settings.SubscribeOff, settings.SubscribeFetch, settings.SubscribeFetchApply:
		c.SubscribeMode = r.FormValue("subscribe_mode")
	default:
		c.SubscribeMode = settings.SubscribeOff
	}
	// What a hit costs.  Stored blank when the operator leaves it on the
	// default, so the default can move without rewriting every config that
	// never expressed an opinion.  Both wires read it through
	// CommunityBans.ResolvedAction().
	if act := strings.TrimSpace(r.FormValue("community_bans_action")); settings.IsValidRateChallengeMode(act) {
		c.Action = act
	} else {
		c.Action = ""
	}
	// PublishCountry: install-wide opt-out (default ON, set by the Default()
	// constructor so the feed shows a global picture).  When ON, future
	// register / submit / vote / comment requests pass publish_country=true
	// so the hub records the install's country code alongside the entry.
	// Flipping to OFF stops emitting the flag on new requests; old rows
	// keep whatever they recorded until they age out.
	c.PublishCountry = r.FormValue("publish_country") == "1"
	// PublishLiveness: same shape -- install-wide, default ON from Default().
	// When ON the hourly feed pull carries this install's token so the hub can
	// count running deployments; OFF returns the pull to being anonymous and
	// changes nothing else about subscribing.
	c.PublishLiveness = r.FormValue("publish_liveness") == "1"
	// HN override: trim + lowercase, then the hub's own rule (3-32 characters
	// of a-z 0-9 - _, alphanumeric at both ends).  A value that breaks it is
	// refused with the rule, on the page as the operator types and here --
	// it used to be replaced by an empty one, which cleared the override
	// without a word.
	hn, ok := hnOverrideValue(r.FormValue("hn_override"))
	if !ok {
		return errors.New(i18n.T(lang, "err.hn_override_format"))
	}
	c.HNOverride = hn
	// terms acceptance is handled at the top via the unified report_enabled
	// checkbox (= ticking it IS the acceptance).
	return nil
}

// hnOverrideValue is the hub name override as it is saved: trimmed and
// lower-cased, "" clearing the override.  ok is false for a non-empty value
// that breaks the hub's rule (3-32 characters of a-z 0-9 - _, alphanumeric at
// both ends); the hub re-validates on every register / submit, so what is
// saved is what it will accept.
func hnOverrideValue(in string) (hn string, ok bool) {
	s := strings.ToLower(strings.TrimSpace(in))
	if s == "" {
		return "", true
	}
	if len(s) < 3 || len(s) > 32 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return "", false
		}
	}
	alnum := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
	if !alnum(s[0]) || !alnum(s[len(s)-1]) {
		return "", false
	}
	return s, true
}

// applySMTPForm receives the SMTP card of the notifications form.  An empty
// password submit preserves the current value (= the "***" placeholder UX
// where the value is untouched) -- unless the host changed: the stored
// password was given for the old relay, and keeping it would hand it to
// whatever host was typed on the next mail, so a new host takes a new
// password.  Reports that drop, so the save banner can ask for it.  Port:
// 0 / invalid -> 587.
func applySMTPForm(c *settings.SMTP, r *http.Request) (passwordCleared bool) {
	prevHost := c.Host
	c.Host = strings.TrimSpace(r.FormValue("host"))
	if v, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port"))); err == nil && v >= 0 && v <= 65535 {
		c.Port = v
	}
	if c.Port == 0 {
		c.Port = 587
	}
	c.Username = strings.TrimSpace(r.FormValue("username"))
	if v := postedSecret(r, "password", ""); v != "" {
		c.Password = v
	} else if c.Password != "" && !strings.EqualFold(c.Host, prevHost) {
		c.Password = ""
		passwordCleared = true
	}
	c.FromAddress = strings.TrimSpace(r.FormValue("from_address"))
	c.FromName = strings.TrimSpace(r.FormValue("from_name"))
	// Until a relay is named the box stands ticked for the one to come
	// (StartTLSShown); a save of the tab without one settles nothing about it.
	if c.Host != "" {
		c.StartTLS = r.FormValue("starttls") == "1"
	}
	c.InsecureSkipVerify = r.FormValue("insecure_skip_verify") == "1"
	return passwordCleared
}

// smtpRelayChange: whether the posted SMTP card changes where mail goes --
// the relay's host, port, account, password or TLS checks -- against the
// saved card, read the way applySMTPForm reads it.
func smtpRelayChange(saved settings.SMTP, r *http.Request) bool {
	next := saved
	applySMTPForm(&next, r)
	port := func(p int) int {
		if p == 0 {
			return 587
		}
		return p
	}
	return !strings.EqualFold(next.Host, saved.Host) || port(next.Port) != port(saved.Port) || next.Username != saved.Username ||
		next.Password != saved.Password || next.StartTLS != saved.StartTLS || next.InsecureSkipVerify != saved.InsecureSkipVerify
}

// adminLinkBase: what the links in mail are built on -- admin_public_url,
// then the enabled rows of admin_allowed_hosts in their order (resetLinkHost
// takes the first that names a host) -- as one string, to compare a save's
// outcome with what was saved.  A row's note and its dates are left out: they
// move no link.
func adminLinkBase(n settings.Nginx) string {
	return strings.TrimSpace(n.AdminPublicURL) + "\x00" +
		strings.Join(settings.EnabledValues(n.AdminAllowedHosts, n.AdminAllowedHostsDisabled), "\x00")
}

// smtpSameServer reports whether host / port / username name the saved SMTP
// relay -- the only server the saved password may be sent to.  The host
// compares case-insensitively, as names do; a saved port of 0 is 587, as the
// mailer reads it.
func smtpSameServer(saved settings.SMTP, host string, port int, username string) bool {
	savedPort := saved.Port
	if savedPort <= 0 {
		savedPort = 587
	}
	return strings.EqualFold(host, saved.Host) && port == savedPort && username == saved.Username
}

// AdminSMTPTest: POST {base}/admin/api/smtp/test — send a test mail.
//
// To try in-flight values immediately, read from the form and send via a
// one-shot mailer.  An empty password means the saved one (= avoids forcing
// "save → test" in the UI), but only toward the saved relay: host, port and
// username as stored.  With any of them changed the form answers
// password_required instead -- an admin-role user who typed a host of their
// own would otherwise read the saved password off their server.
func (h *Handler) AdminSMTPTest(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": 0, "error": "bad_form"})
		return
	}
	to := strings.TrimSpace(r.FormValue("to"))
	if to == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": 0, "error": "to_empty"})
		return
	}
	host := strings.TrimSpace(r.FormValue("host"))
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": 0, "error": "host_empty"})
		return
	}
	port := 587
	if v, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port"))); err == nil && v > 0 {
		port = v
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := postedSecret(r, "password", "")
	if saved := h.snapshotSettings().SMTP; password == "" && saved.Password != "" {
		if !smtpSameServer(saved, host, port, username) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": 0, "error": "password_required"})
			return
		}
		password = saved.Password
	}
	tmp := mail.New(mail.Config{
		Host:        host,
		Port:        port,
		Username:    username,
		Password:    password,
		FromAddress: strings.TrimSpace(r.FormValue("from_address")),
		// Expand __hostname__ so the test mail's From shows what a real alert would.
		FromName:           settings.ExpandHostPlaceholder(strings.TrimSpace(r.FormValue("from_name")), h.HostID),
		StartTLS:           r.FormValue("starttls") == "1",
		InsecureSkipVerify: r.FormValue("insecure_skip_verify") == "1",
	})
	if err := tmp.TestSend(to); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": 0, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": 1})
}

// tabHelpKey returns the i18n key whose value is the popover content for
// the given settings tab.  Empty result means "no help text → omit the
// ?-button entirely."  Stays as a single lookup table so the template
// does not have to know the per-tab convention (= some keys are "intro",
// some "desc", some "tab_help").
func tabHelpKey(tab string) string {
	switch tab {
	case "network":
		return "settings.network.intro"
	case "notifications":
		return "settings.notify.desc"
	case "retention":
		return "settings.retention.intro"
	case "bypass-ips":
		return "settings.bypass_ips.intro"
	case "bypass-paths":
		return "settings.bypass_paths.intro"
	case "web-bot-auth":
		return "settings.web_bot_auth.help"
	case "privacy-pass":
		return "settings.privacy_pass.help"
	case "global":
		return "settings.global.tab_help"
	case "ua-filter":
		return "settings.ua.intro"
	case "ja4-verdicts":
		return "settings.ja4.desc"
	case "honeypot":
		return "settings.honeypot.desc"
	case "protected":
		return "settings.protected.desc"
	case "rate-limit":
		return "settings.rate_limit.intro"
	case "geo":
		return "settings.geo.intro"
	case "captcha":
		return "settings.captcha.desc"
	case "gateway":
		return "settings.gateway.tab_help"
	case "challenge":
		return "settings.challenge.intro"
	case "theme":
		return "settings.theme.intro"
	case "community-bans":
		return "settings.community_bans.intro"
	case "sites":
		return "settings.sites.intro"
	}
	return ""
}

// retentionStatsView: current size of the data the retention tab controls, so
// the operator can see what they're about to prune.  Zero values are fine when
// the tab is not being rendered (= the template just hides the empty row).
type retentionStatsView struct {
	EventsRows           int    // unmask_event row estimate (MAX(id)-MIN(id)+1; = int so the template's `comma` filter accepts it)
	EventsRowsApprox     bool   // EventsRows is the fast id-range estimate (rendered with "≈"), not an exact COUNT(*)
	EventsOldestTS       int64  // unix seconds of the oldest unmask_event row, or 0 if none
	EventsOldest         string // server-side UTC fallback string ("YYYY-MM-DD HH:MM UTC"), or ""
	CookieMinuteRows     int    // unmask_cookie_minute row count
	CookieMinuteOldestTS int64  // unix seconds of the oldest bucket, or 0 if none
	CookieMinuteOldest   string // UTC fallback string, or ""
	DBSize               int64  // DB size in bytes (sqlite file / mariadb data+index), or 0 if unknown
	DBSizeStr            string // pre-formatted DBSize (e.g. "12.3 MB"), or ""
	DBDriver             string // "sqlite" / "mariadb" (current DB backend)
	DBDetail             string // sqlite path, or mariadb host:port/db (no password)
	// Whole days from the oldest row to now, for a "N days ago" hint shown next
	// to the absolute timestamp.  0 when there is no row.
	EventsOldestDaysAgo       int
	CookieMinuteOldestDaysAgo int
	// TimedOut is set when one of the COUNT(*)/MIN() queries hit the context
	// deadline (or was cancelled) -- typically a large DB whose full-scan COUNT
	// outran the budget.  The template surfaces a warning instead of silently
	// rendering the zeroed-out counts as if the DB were genuinely empty.
	TimedOut bool
	// Per-card timeout flags: the warning has to land on the card whose
	// numbers are missing.  One shared flag put a cookie_minute timeout's
	// banner on the events-prune card -- the operator reads "the prune stats
	// are broken" while the prune stats sit right there, correct.
	EventsTimedOut bool // events prune card (unmask_event count/oldest, DB size)
	// The prune's last-run record (unmask_maint_state), so the card can say
	// whether the prune is keeping up instead of leaving that to the daemon
	// log.  PruneBacklogDays > 0 = the oldest row is that many days past the
	// window; PruneStale = the last completed run is over two days old (or the
	// prune never completed and the last run ended with PruneErr).
	PruneHave        bool
	PruneStartedTS   int64
	PruneCompletedTS int64
	PruneDeleted     int
	PruneChunks      int
	PruneBusyRetries int
	PruneSeconds     int
	PruneErr         string
	PruneBacklogDays int
	PruneStale       bool
	// The write-ahead log next to a SQLite database: its size, and whether
	// it is past the point where checkpoints are evidently not completing.
	WALSize        int64
	WALSizeStr     string
	WALLarge       bool
	CookieTimedOut bool // nginx-log ingest card (unmask_cookie_minute count/oldest)
	// Per-metric success flags: true = the value was read, false = its query
	// errored/timed out and the value is unknown (rendered "??" rather than a
	// misleading 0, so the operator sees WHICH metric could not be computed).
	EventsRowsOK         bool
	EventsOldestOK       bool
	CookieMinuteRowsOK   bool
	CookieMinuteOldestOK bool
	// CookieMinuteRowsApprox mirrors EventsRowsApprox: the count is an O(1)
	// estimate (sqlite rowid endpoints / InnoDB's own statistics), rendered
	// with the same ≈ marker.
	CookieMinuteRowsApprox bool
	// Disk-fill projection (projectRetentionDisk): what the DB grows to at the
	// current retention setting, against the DB volume's free space.  ProjShow
	// gates the whole block (needs >=1 day of history + a known size).
	ProjShow       bool
	ProjRetention  int    // retention days the projection used (0 = forever)
	ProjSizeStr    string // steady-state size at ProjRetention ("" when forever)
	ProjPerDayStr  string // observed growth per day
	DiskFreeStr    string // free space on the DB volume ("" = unknown / mariadb)
	ProjFillRisk   bool   // the volume is projected to fill
	ProjDaysToFull int    // rough days until full (0 = n/a)
	// Write-health probe: a real (no-op) write statement executed by THIS
	// daemon process.  A DB the daemon can read but not write is invisible from
	// the outside — challenges keep serving (config/HMAC only) while every
	// event insert fails, so stats stay empty.  The classic cause is running
	// `unmask migrate` as root, which leaves unmask.sqlite owned root:root.
	WriteChecked    bool   // probe ran (false only when the DB handle is absent)
	WriteOK         bool   // the daemon can write
	WriteHeld       bool   // not probed: a schema update or a compaction holds the write lock
	WriteHeldVacuum bool   // ... a compaction (vacuum.go)
	WriteErr        string // short driver error when NG (e.g. "readonly database")
	DaemonUser      string // user this daemon process runs as
	DBFileOwner     string // sqlite only: "user:group" owner of the DB file
	FixCmd          string // NG + sqlite: suggested chown/restart one-liner
	// Memory plan (sqlite only): the sizing this process resolved.  Shown
	// because the numbers are derived per box (CPU count + memory limit), so an
	// operator cannot judge "is this too much for my VPS" without seeing what
	// their own daemon actually chose.
	MemPlanShow   bool
	MemConns      int
	MemPerConnStr string // e.g. "10.7 MB"
	MemTotalStr   string // everything across the pool -- the headline figure
	MemCacheStr   string // the page cache (anonymous; the OOM-relevant part)
	MemMmapStr    string // "0 B": memory-mapped reads are off (db.go)
	MemAutomatic  bool   // false = pinned via sqlite_cache_mb
	MemCacheMB    int    // the stored override (0 = automatic), for the form
	MemLimitStr   string // the memory limit the budget came from
	MemFromCgroup bool   // that limit was a cgroup limit, not total RAM
	MemCPUs       int    // CPUs the automatic pool sizing derives from
	MemAutoConns  int    // the pool it comes to: what a blank custom field means
	MemMaxConns   int    // stored pool override (0 = CPU-derived), for the form
	MemProfileID  string // the active profile id
	// MemAutoCacheStr is the cache budget the blank ("auto") custom field
	// resolves to on THIS host, so the placeholder can name the number the
	// operator is choosing to keep.
	MemAutoCacheStr string
	// MemStandardTotalStr is what the standard profile would use here.  Shown
	// beside the custom fields so a hand-picked number has a reference point.
	MemStandardTotalStr string
	// MemProfiles powers the profile picker.  Every estimate is computed here,
	// server-side, so the page never re-implements the budget rule in JS and the
	// two cannot drift.
	MemProfiles []memProfileView
}

// memProfileView is one choice in the performance tab's profile picker.
type memProfileView struct {
	ID       string
	LabelKey string
	NoteKey  string
	// TotalStr is the headline: everything this profile would use on THIS host
	// (the page cache).  Operators ask "how much will it take", so the sum
	// leads and the split is the footnote, not the other way round.
	TotalStr string
	SplitStr string // "96.0 MB x 2 connections" -- per-connection x pool size
	// RatioStr is what the profile actually IS ("6% of memory"); TotalStr is
	// only what that works out to on this host.  Leading with the ratio is what
	// makes it obvious the presets follow the machine rather than being fixed
	// sizes -- the confusion that made an extra "automatic" choice feel needed.
	RatioStr string
	Capped   bool // the ratio hit this profile's ceiling, so TotalStr is the cap
	Auto     bool // follows the host (false only for custom)
	Active   bool
}

// retentionStats: cheap point-in-time stats for the retention tab.  Best-
// effort: query errors are logged and produce zero fields rather than fail
// the whole page.
func (h *Handler) retentionStats(ctx context.Context, loc *time.Location) retentionStatsView {
	if loc == nil {
		loc = time.UTC
	}
	v := retentionStatsView{}
	if h == nil || h.DB == nil {
		return v
	}
	// note logs a query error and, when it is a context deadline/cancel, flags
	// the view as incomplete so the template can warn instead of rendering the
	// zeroed-out counts as if the DB were genuinely empty.
	// note logs a query error, flags the view as timed-out on a deadline/cancel,
	// and returns whether the query succeeded so each metric can record its own
	// known/unknown state.
	note := func(label string, sectionTimedOut *bool, err error) bool {
		if err == nil {
			return true
		}
		log.Printf("retentionStats %s: %v", label, err)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			v.TimedOut = true
			if sectionTimedOut != nil {
				*sectionTimedOut = true
			}
		}
		return false
	}
	// Row count via the id range, NOT COUNT(*).  An exact COUNT(*) scans the
	// whole covering index (6.6M entries / ~6GB on web1-us) and, cold or under
	// the aggregation goroutine's write load, outran even the 10s budget — the
	// timeout this tab kept hitting.  unmask_event is append-only and pruned
	// oldest-first, so its id range [MIN(id), MAX(id)] is dense: MAX-MIN+1 is a
	// near-exact estimate (measured 127 rows off out of 6.6M = 0.002% on
	// web1-us).  MIN(id) and MAX(id) MUST be two separate queries: SQLite only
	// applies its min/max-is-one-index-seek optimization to a lone aggregate, so
	// `SELECT MIN(id), MAX(id)` in one statement falls back to a full index SCAN
	// (measured 0.7s) — two statements each SEARCH one endpoint in ~4ms O(1).  It
	// never scans, so it never times out; EventsRowsApprox marks it "≈".
	var minID, maxID int64
	okMin := note("events min id", &v.EventsTimedOut, h.DB.QueryRowContext(ctx,
		`SELECT COALESCE(MIN(id), 0) FROM unmask_event`).Scan(&minID))
	okMax := note("events max id", &v.EventsTimedOut, h.DB.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(id), 0) FROM unmask_event`).Scan(&maxID))
	v.EventsRowsOK = okMin && okMax
	if v.EventsRowsOK {
		v.EventsRowsApprox = true
		if maxID > 0 {
			v.EventsRows = int(maxID - minID + 1)
		}
	}
	// Oldest unmask_event row as unix seconds.
	oldest, err := dashboard.OldestEventTS(ctx, h.DB)
	v.EventsOldestTS = oldest
	v.EventsOldestOK = note("events oldest", &v.EventsTimedOut, err)
	if v.EventsOldestTS > 0 {
		v.EventsOldest = time.Unix(v.EventsOldestTS, 0).In(loc).Format("2006-01-02 15:04 MST")
		v.EventsOldestDaysAgo = int(time.Since(time.Unix(v.EventsOldestTS, 0)).Hours() / 24)
	}
	// The prune's own record, and the backlog it implies (two days of slack:
	// the prune runs hourly, the cutoff moves daily).
	if retention := h.cfg().EventsRetentionDays; retention > 0 {
		if v.EventsOldestOK && v.EventsOldestTS > 0 && v.EventsOldestDaysAgo > retention+2 {
			v.PruneBacklogDays = v.EventsOldestDaysAgo - retention
		}
		var rec db.PruneRecord
		if ok, err := h.DB.LoadMaintState(ctx, db.MaintEventsPrune, &rec); err == nil && ok {
			v.PruneHave = true
			v.PruneStartedTS, v.PruneCompletedTS = rec.StartedAt, rec.CompletedAt
			v.PruneDeleted, v.PruneChunks, v.PruneBusyRetries = int(rec.Deleted), rec.Chunks, rec.BusyRetries
			v.PruneSeconds, v.PruneErr = int(rec.Seconds), rec.Err
			v.PruneStale = (rec.CompletedAt == 0 && rec.Err != "") ||
				(rec.CompletedAt > 0 && time.Since(time.Unix(rec.CompletedAt, 0)) > 48*time.Hour)
		}
	}
	// Row count estimate, NOT COUNT(*): the exact count scans the whole
	// table, and a modest host with a 25-day window (millions of rows)
	// outran the budget — the same failure mode the events card already
	// solved.  sqlite reads the rowid endpoints (dense for this table: rows
	// append per minute bucket, the prune deletes oldest-first, and an
	// upsert that lands on UPDATE allocates no rowid), each endpoint its own
	// statement so the min/max-is-one-seek optimization applies.  mariadb
	// has no rowid; InnoDB's own statistics row is the O(1) estimate there.
	if h.cfg().DB.Driver == "mariadb" {
		v.CookieMinuteRowsOK = note("cookie_minute rows", &v.CookieTimedOut, h.DB.QueryRowContext(ctx,
			`SELECT COALESCE(TABLE_ROWS, 0) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'unmask_cookie_minute'`).Scan(&v.CookieMinuteRows))
		v.CookieMinuteRowsApprox = v.CookieMinuteRowsOK
	} else {
		var cmMin, cmMax int64
		cmOKMin := note("cookie_minute min rowid", &v.CookieTimedOut, h.DB.QueryRowContext(ctx,
			`SELECT COALESCE(MIN(rowid), 0) FROM unmask_cookie_minute`).Scan(&cmMin))
		cmOKMax := note("cookie_minute max rowid", &v.CookieTimedOut, h.DB.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(rowid), 0) FROM unmask_cookie_minute`).Scan(&cmMax))
		v.CookieMinuteRowsOK = cmOKMin && cmOKMax
		if v.CookieMinuteRowsOK {
			v.CookieMinuteRowsApprox = true
			if cmMax > 0 {
				v.CookieMinuteRows = int(cmMax - cmMin + 1)
			}
		}
	}
	var oldestMin int64
	v.CookieMinuteOldestOK = note("cookie_minute oldest", &v.CookieTimedOut, h.DB.QueryRowContext(ctx,
		`SELECT COALESCE(MIN(bucket_min), 0) FROM unmask_cookie_minute`).Scan(&oldestMin))
	if oldestMin > 0 {
		v.CookieMinuteOldestTS = oldestMin * 60
		v.CookieMinuteOldest = time.Unix(v.CookieMinuteOldestTS, 0).In(loc).Format("2006-01-02 15:04 MST")
		v.CookieMinuteOldestDaysAgo = int(time.Since(time.Unix(v.CookieMinuteOldestTS, 0)).Hours() / 24)
	}
	dbc := h.cfg().DB
	v.DBDriver = dbc.Driver
	if v.DBDriver == "" {
		v.DBDriver = "sqlite"
	}
	switch v.DBDriver {
	case "mariadb":
		m := dbc.MariaDB
		v.DBDetail = fmt.Sprintf("%s:%d/%s", m.Host, m.Port, m.Database)
		// data_length + index_length across this schema's tables.  COALESCE so an
		// empty schema reads 0 (not NULL).  No password is exposed.
		var sz int64
		note("mariadb size", &v.EventsTimedOut, h.DB.QueryRowContext(ctx,
			`SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema = DATABASE()`).Scan(&sz))
		if sz > 0 {
			v.DBSize = sz
			v.DBSizeStr = humanBytes(sz)
		}
	default: // sqlite
		v.DBDetail = dbc.SQLitePath
		if dbc.SQLitePath != "" {
			if st, err := os.Stat(dbc.SQLitePath); err == nil {
				v.DBSize = st.Size()
				v.DBSizeStr = humanBytes(v.DBSize)
			}
		}
		// The write-ahead log: the connection knows the file it opened.
		if v.WALSize = h.DB.WALSize(); v.WALSize > 0 {
			v.WALSizeStr = humanBytes(v.WALSize)
			v.WALLarge = v.WALSize >= retentionWALLarge
		}
	}

	// Disk-fill projection: DB growth at the current retention vs the volume's
	// free space.  Free space only for sqlite (the file is local); a MariaDB
	// install still gets the size projection, just no fill check.
	var free int64
	if v.DBDriver != "mariadb" && dbc.SQLitePath != "" {
		free = diskFreeBytes(filepath.Dir(dbc.SQLitePath))
	}
	if v.EventsOldestOK {
		proj := projectRetentionDisk(v.DBSize, v.EventsOldestTS, time.Now().Unix(),
			h.cfg().EventsRetentionDays, free)
		v.ProjShow = proj.Show
		v.ProjRetention = proj.Retention
		v.ProjFillRisk = proj.FillRisk
		v.ProjDaysToFull = proj.DaysToFull
		if proj.Show {
			v.ProjPerDayStr = humanBytes(proj.PerDay)
			if proj.Projected > 0 {
				v.ProjSizeStr = humanBytes(proj.Projected)
			}
			if proj.DiskFree > 0 {
				v.DiskFreeStr = humanBytes(proj.DiskFree)
			}
		}
	}

	// Memory plan: what this process resolved for the SQLite pool.  MariaDB
	// pools its own memory server-side, so the card only shows this for sqlite.
	if v.DBDriver != "mariadb" {
		plan := db.SQLiteMemPlanFor(dbc)
		v.MemPlanShow = true
		v.MemConns = plan.Conns
		v.MemPerConnStr = humanBytes(plan.PerConn)
		v.MemTotalStr = humanBytes(plan.TotalCache + plan.TotalMmap)
		v.MemCacheStr = humanBytes(plan.TotalCache)
		v.MemMmapStr = humanBytes(plan.TotalMmap)
		v.MemAutomatic = plan.Automatic
		v.MemCacheMB = dbc.SQLiteCacheMB
		v.MemFromCgroup = plan.FromCgroup
		if plan.MemLimit > 0 {
			v.MemLimitStr = humanBytes(plan.MemLimit)
		}
		v.MemCPUs, v.MemAutoConns = plan.CPUs, plan.AutoConns
		v.MemMaxConns = dbc.MaxConns
		v.MemProfileID = dbc.ResolvedPerfProfile()
		{
			std := db.SQLiteMemPlanFor(settings.DB{Driver: dbc.Driver, SQLitePath: dbc.SQLitePath, PerfProfile: settings.PerfProfileStandard})
			v.MemStandardTotalStr = humanBytes(std.TotalCache + std.TotalMmap)
			// What "leave it blank" actually means here, in the same unit the
			// field takes (the pool-wide cache budget).
			auto := db.SQLiteMemPlanFor(settings.DB{Driver: dbc.Driver, SQLitePath: dbc.SQLitePath, PerfProfile: settings.PerfProfileCustom})
			v.MemAutoCacheStr = humanBytes(auto.TotalCache)
		}
		// Estimate each profile against THIS host so the picker shows real
		// numbers rather than abstract percentages.
		for _, p := range []struct{ id, label, note string }{
			{settings.PerfProfileConservative, "settings.perf.profile_conservative", "settings.perf.profile_conservative_note"},
			{settings.PerfProfileStandard, "settings.perf.profile_standard", "settings.perf.profile_standard_note"},
			{settings.PerfProfileGenerous, "settings.perf.profile_generous", "settings.perf.profile_generous_note"},
			{settings.PerfProfileCustom, "settings.perf.profile_custom", "settings.perf.profile_custom_note"},
		} {
			// Every branch below assigns total, including custom-with-blank
			// (= auto), so there is no "unknown" case left to seed.
			var total, split, ratio string
			capped, auto := false, p.id != settings.PerfProfileCustom
			if auto {
				pp := db.SQLiteMemPlanFor(settings.DB{Driver: dbc.Driver, SQLitePath: dbc.SQLitePath, PerfProfile: p.id})
				total = humanBytes(pp.TotalCache + pp.TotalMmap)
				split = fmt.Sprintf("%s x %d", humanBytes(pp.PerConn), pp.Conns)
				ratio = fmt.Sprintf("%d%%", pp.SharePercent)
				capped = pp.Capped
			} else if dbc.SQLiteCacheMB > 0 {
				pinned := int64(dbc.SQLiteCacheMB) << 20
				total = humanBytes(pinned)
				split = fmt.Sprintf("%s x %d", humanBytes(pinned/int64(max(v.MemConns, 1))), v.MemConns)
			} else {
				// Custom with the cache field left blank means "auto" (the
				// placeholder says so), and sqlitePerConnBytesFor resolves it
				// exactly like the automatic profiles do.  So the figure is
				// knowable -- showing "—" here claimed the opposite, on the
				// very state a fresh custom selection starts in.
				pp := db.SQLiteMemPlanFor(settings.DB{
					Driver: dbc.Driver, SQLitePath: dbc.SQLitePath,
					PerfProfile: settings.PerfProfileCustom,
				})
				total = humanBytes(pp.TotalCache + pp.TotalMmap)
				split = fmt.Sprintf("%s x %d", humanBytes(pp.PerConn), pp.Conns)
			}
			v.MemProfiles = append(v.MemProfiles, memProfileView{
				ID: p.id, LabelKey: p.label, NoteKey: p.note,
				TotalStr: total, SplitStr: split, RatioStr: ratio,
				Capped: capped, Auto: auto, Active: p.id == v.MemProfileID,
			})
		}
	}

	// Write-health probe.  DELETE of a never-existing id is a real write
	// statement (SQLite starts a write transaction and MariaDB executes a
	// write plan, so a root-owned / readonly DB fails here exactly like the
	// daemon's event inserts do) that touches no data and seeks the primary
	// key — O(1) even on a multi-GB table.  Runs on its own short deadline,
	// independent of the stats budget above: a slow COUNT must not read as
	// "cannot write".
	pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer pcancel()
	v.WriteChecked = true
	switch {
	case h.DB.WritesHeld():
		// A schema update (schema_update.go) or a compaction (vacuum.go)
		// holds the write lock.  The probe would wait out the busy timeout
		// and then call the database unwritable -- with a chown and a
		// restart as the fix, and the restart stops the update.
		v.WriteHeld = true
		v.WriteHeldVacuum = h.DB.WritesHeldForVacuum()
	default:
		if _, err := h.DB.ExecContext(pctx, `DELETE FROM unmask_event WHERE id = -1`); err != nil {
			v.WriteErr = truncateAt(err.Error(), 200)
		} else {
			v.WriteOK = true
		}
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		v.DaemonUser = u.Username
	}
	if v.DBDriver != "mariadb" && dbc.SQLitePath != "" {
		if st, err := os.Stat(dbc.SQLitePath); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				v.DBFileOwner = ownerNames(sys.Uid, sys.Gid)
			}
		}
		if !v.WriteOK && !v.WriteHeld {
			du := v.DaemonUser
			if du == "" {
				du = "unmask"
			}
			// The glob also catches -wal / -shm, which carry the same wrong
			// owner when the daemon could never write them.
			v.FixCmd = fmt.Sprintf("sudo chown %s: %s*", du, dbc.SQLitePath)
			if i18n.RestartCmd != "" {
				v.FixCmd += "  &&  sudo " + i18n.RestartCmd
			}
		}
	}
	return v
}

// ownerNames renders a uid:gid pair with names when resolvable
// ("root:root", "unmask:unmask", or "1001:1001" as the numeric fallback).
func ownerNames(uid, gid uint32) string {
	us := strconv.FormatUint(uint64(uid), 10)
	gs := strconv.FormatUint(uint64(gid), 10)
	if u, err := user.LookupId(us); err == nil && u.Username != "" {
		us = u.Username
	}
	if g, err := user.LookupGroupId(gs); err == nil && g.Name != "" {
		gs = g.Name
	}
	return us + ":" + gs
}

// humanBytes: render a byte count as a one-decimal SI-style string
// (e.g. 12345 -> "12.1 KB").  Returns "" for n<=0.
func humanBytes(n int64) string {
	if n <= 0 {
		return ""
	}
	const k = 1024.0
	switch {
	case n < int64(k):
		return fmt.Sprintf("%d B", n)
	case n < int64(k*k):
		return fmt.Sprintf("%.1f KB", float64(n)/k)
	case n < int64(k*k*k):
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	default:
		return fmt.Sprintf("%.2f GB", float64(n)/(k*k*k))
	}
}

// --- branding form helpers ----------------------------------------------

// allowed logo file extensions, mapped from MIME-ish suffixes accepted on
// upload.  Kept tight so a misnamed file (.exe disguised as .png) just gets
// rejected — Content-Type sniffing on the upload side is non-trivial in
// pure Go, so we lean on the extension here and rely on the visitor-side
// serve handler to set the Content-Type per the on-disk extension.
var brandingAllowedExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true,
	".svg": true, ".webp": true, ".gif": true,
}

// pickLogoExt returns the lowercase extension (with the dot) when it sits
// in brandingAllowedExt, plus ok=true.  Unknown extensions return ok=false.
func pickLogoExt(filename string) (string, bool) {
	ext := strings.ToLower(filepath.Ext(filename))
	if brandingAllowedExt[ext] {
		return ext, true
	}
	return "", false
}

// sanitizeSVG strips the most common JS-execution vectors out of an SVG
// payload before it lands in the static serve.  This is a regex-based
// best-effort filter (not a full XML parser): the threat model is
// "operator uploads a malicious SVG that runs JS in visitors' browsers",
// which is a defence-in-depth concern -- the operator is already admin,
// but the challenge page is rendered for unauthenticated visitors.
//
// Strips:
//   - <script>...</script> blocks
//   - <foreignObject>, <iframe>, <object>, <embed> elements
//   - on*= event-handler attributes (= onload / onclick / ...)
//   - href / xlink:href values starting with "javascript:" or "data:text/html"
func sanitizeSVG(data []byte) []byte {
	src := string(data)
	src = svgDropScript.ReplaceAllString(src, "")
	src = svgDropForeign.ReplaceAllString(src, "")
	src = svgDropIframe.ReplaceAllString(src, "")
	src = svgDropObject.ReplaceAllString(src, "")
	src = svgDropEmbed.ReplaceAllString(src, "")
	src = svgStripOnAttr.ReplaceAllString(src, "")
	src = svgStripJSHref.ReplaceAllString(src, "")
	return []byte(src)
}

var (
	svgDropScript  = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>|<script\b[^>]*/?>`)
	svgDropForeign = regexp.MustCompile(`(?is)<foreignObject\b[^>]*>.*?</foreignObject\s*>|<foreignObject\b[^>]*/?>`)
	svgDropIframe  = regexp.MustCompile(`(?is)<iframe\b[^>]*>.*?</iframe\s*>|<iframe\b[^>]*/?>`)
	svgDropObject  = regexp.MustCompile(`(?is)<object\b[^>]*>.*?</object\s*>|<object\b[^>]*/?>`)
	svgDropEmbed   = regexp.MustCompile(`(?is)<embed\b[^>]*/?>`)
	svgStripOnAttr = regexp.MustCompile(`(?i)\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]*)`)
	svgStripJSHref = regexp.MustCompile(`(?i)\s(?:xlink:)?href\s*=\s*("(?:javascript|data:text/html)[^"]*"|'(?:javascript|data:text/html)[^']*'|(?:javascript|data:text/html)[^\s>]*)`)
)

// brandingLogoDir: where uploaded logos are persisted.  Variable data lives
// under /var/lib (FHS), NOT next to config.yml in /etc — binary uploads in
// /etc surprise operators and config-management tooling.  A var so tests can
// point it at a temp dir.  Configs from before this move keep working: the
// serve path reads the absolute LogoPath stored in the config, and the next
// upload writes here and removes the old file wherever it was.
var brandingLogoDir = settings.DefaultBrandingLogoDir

// brandingLogoName: per-scope logo file name.  The Default record and every
// per-site override MUST land on distinct files — a single shared "logo.<ext>"
// silently cross-overwrote Default and site logos (the reason per-site logos
// never worked).  scope "" = Default.
func brandingLogoName(scope, ext string) string {
	if scope == "" {
		return "logo" + ext
	}
	s := strings.ToLower(scope)
	var b strings.Builder
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-':
			b.WriteRune(c)
		default:
			b.WriteRune('_')
		}
	}
	return "logo." + b.String() + ext
}

// applyBrandingForm mutates cur in place with the values from the branding
// form (= section=branding).  scope selects the logo file name ("" =
// Default, else the site identifier) so records never share a file; the
// bytes are persisted under brandingLogoDir.
//
// Operates on a *settings.BrandingValues record (= one Default or one site
// entry).  applyBrandingFormV2 wraps this for the default + sites save path.
//
// The logo file accepts a single upload.  Missing file = leave existing
// logo untouched (= operator only changed text fields).  branding_logo_clear=1
// removes the on-disk file + clears LogoPath.
// brandingFormHasEdits reports whether a per-site branding POST carried values
// the operator typed or picked.  Used to tell "uncheck the override and save"
// (= a deliberate drop, arrives empty because the page disables the fields)
// apart from "the fields were live and are about to be discarded".
func brandingFormHasEdits(r *http.Request) bool {
	if r.MultipartForm != nil && len(r.MultipartForm.File["branding_logo_file"]) > 0 {
		return true
	}
	for _, k := range []string{"branding_site_name", "branding_footer_text", "branding_logo_height", "branding_privacy_url"} {
		if strings.TrimSpace(r.FormValue(k)) != "" {
			return true
		}
	}
	return false
}

// brandingSiteNameMax / brandingFooterMax bound the two free-text branding
// fields; the page carries the same numbers on the fields.
const (
	brandingSiteNameMax = 80
	brandingFooterMax   = 160
)

func applyBrandingForm(cur *settings.BrandingValues, scope string, r *http.Request, files *heldFiles) error {
	cur.SiteName = strings.TrimSpace(r.FormValue("branding_site_name"))
	cur.FooterText = strings.TrimSpace(r.FormValue("branding_footer_text"))
	// The privacy address: taken from a page that posts the field, kept as
	// it is from one that does not (config.yml sets it today).  An address
	// the page could not link is refused by name.
	if v, posted := r.Form["branding_privacy_url"]; posted {
		u := ""
		if len(v) > 0 {
			u = strings.TrimSpace(v[0])
		}
		if u != "" && linkableURL(u) == "" {
			return fmt.Errorf("privacy url: %q is not an https:// address or a path on this site", u)
		}
		cur.PrivacyURL = u
	}
	// Logo height: blank = the image's own size.  Out-of-range values are
	// clamped rather than refused, like the text lengths below: the preview
	// shows what was kept.
	cur.LogoHeight = 0
	if v := strings.TrimSpace(r.FormValue("branding_logo_height")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("logo height: %q is not a whole number of pixels", v)
		}
		cur.LogoHeight = min(max(n, settings.LogoHeightMin), settings.LogoHeightMax)
	}
	if p := strings.TrimSpace(r.FormValue("branding_copy_preset")); settings.IsValidBrandingPreset(p) {
		cur.CopyPreset = p
	} else {
		cur.CopyPreset = settings.BrandingPresetFriendly
	}
	// Deny page design (rate-limit "retry" + ban "blocked") is part of this
	// appearance record, so it is parsed here and follows the same Default /
	// per-site resolution as the logo.  Done before the logo early-returns so it
	// always runs.  Empty / invalid theme -> auto; empty preset -> inherit.
	if err := parseDenyThemeField(r, "deny_theme", &cur.DenyRateTheme); err != nil {
		return err
	}
	if err := parseDenyPresetField(r, "deny_copy_preset", &cur.DenyRateCopyPreset); err != nil {
		return err
	}
	cur.DenyRateColors = parseDenyColorsField(r, "deny")
	if err := parseDenyThemeField(r, "ban_deny_theme", &cur.DenyBanTheme); err != nil {
		return err
	}
	if err := parseDenyPresetField(r, "ban_copy_preset", &cur.DenyBanCopyPreset); err != nil {
		return err
	}
	cur.DenyBanColors = parseDenyColorsField(r, "ban")
	// Length caps so a runaway paste doesn't bloat the config file or
	// overflow the challenge layout.
	// Said, not cut: the page says the same on the field as the operator
	// types, so this is for a request that did not come through it.
	if n := utf8.RuneCountInString(cur.SiteName); n > brandingSiteNameMax {
		return fmt.Errorf("site name: at most %d characters (%d given)", brandingSiteNameMax, n)
	}
	if n := utf8.RuneCountInString(cur.FooterText); n > brandingFooterMax {
		return fmt.Errorf("footer text: at most %d characters (%d given)", brandingFooterMax, n)
	}
	// Logo handling: explicit clear takes priority over file upload.
	if r.FormValue("branding_logo_clear") == "1" {
		if cur.LogoPath != "" {
			files.remove(cur.LogoPath)
		}
		cur.LogoPath = ""
		return nil
	}
	f, fh, err := r.FormFile("branding_logo_file")
	if err == http.ErrMissingFile || f == nil {
		// No upload this time — keep the existing on-disk file.
		return nil
	}
	if err != nil {
		return fmt.Errorf("logo: read upload: %w", err)
	}
	defer func() { _ = f.Close() }()
	ext, ok := pickLogoExt(fh.Filename)
	if !ok {
		return fmt.Errorf("logo: unsupported extension (allowed: png, jpg, jpeg, svg, webp, gif)")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4<<20+1))
	if err != nil {
		return fmt.Errorf("logo: read failed: %w", err)
	}
	if len(data) > 4<<20 {
		return errors.New("logo: the file is larger than 4 MB")
	}
	if ext == ".svg" {
		data = sanitizeSVG(data)
	}
	if err := os.MkdirAll(brandingLogoDir, 0o755); err != nil {
		return fmt.Errorf("logo: mkdir failed: %w", err)
	}
	path := filepath.Join(brandingLogoDir, brandingLogoName(scope, ext))
	if err := files.write(path, data, 0o644); err != nil {
		return fmt.Errorf("logo: write failed: %w", err)
	}
	// Drop the record's prior file when the new upload landed elsewhere — an
	// extension change, or a legacy location (pre-move configs stored logos
	// next to config.yml in /etc/unmask/branding).  Only this record's own
	// path, so Default and site overrides can never remove each other's files.
	if old := cur.LogoPath; old != "" && old != path {
		files.remove(old)
	}
	cur.LogoPath = path
	return nil
}

// applyBrandingFormV2: top-level entry point for the branding tab save.
// In v2 there is a single form per tab that edits the Default record only;
// per-site cards have their own add / edit / delete endpoints (see the
// HandleBrandingSite* methods below).  Until the cards land, this is a thin
// adapter onto applyBrandingForm targeting cur.Default.
func applyBrandingFormV2(cur *settings.Branding, r *http.Request, files *heldFiles) error {
	return applyBrandingForm(&cur.Default, "", r, files)
}

// applyChallengeFormV2: top-level entry point for the challenge tab save.
// Mirrors applyBrandingFormV2: the Default record is edited via the same
// form fields, per-site entries via dedicated card endpoints.
func applyChallengeFormV2(cur *settings.ChallengeConfig, r *http.Request) error {
	if err := applyChallengeForm(&cur.Default, r); err != nil {
		return err
	}
	// Collapse Default back to "unset" where the submitted value is what unset
	// already means.  Sparsify does this for a SITE record (against Default);
	// Default has no parent, so it is compared against the shipped resolution
	// instead.  Without this, opening the tab and saving without touching
	// anything writes public_test_pages_site_picker: true into config.yml --
	// the same "an untouched save pins a value" problem the checkboxes were
	// just fixed for, only one level up.
	// Unset resolves to ON (IsPublicTestPagesSitePicker), so an explicit true
	// on Default carries no information.
	if p := cur.Default.PublicTestPagesSitePicker; p != nil && *p {
		cur.Default.PublicTestPagesSitePicker = nil
	}
	// And the script's place: unset is "a file beside the page", so the
	// unticked box is not written out as challenge_js_inline: false.
	if p := cur.Default.ChallengeJSInline; p != nil && !*p {
		cur.Default.ChallengeJSInline = nil
	}
	// And the page's compression: unset is "the daemon compresses it", so
	// the ticked box is not written out as challenge_page_gzip: true.
	if p := cur.Default.ChallengePageGzip; p != nil && *p {
		cur.Default.ChallengePageGzip = nil
	}
	return nil
}

// AdminBrandingSiteSave: POST {base}/admin/settings/branding/site/save
//
// Persists one Sites[<host>] entry for the branding wrapper.  The form
// carries the site identifier in `site` plus the same field names as the
// default form (branding_site_name / branding_footer_text /
// branding_copy_preset / branding_logo_file / branding_logo_clear).  Empty
// fields are persisted as-is (= the v2 contract is "complete record",
// nothing inherits from Default).  Already-existing sites are overwritten;
// the same handler covers add + edit.  Redirects back to the theme tab,
// where the per-site card section lives.
func (h *Handler) AdminBrandingSiteSave(w http.ResponseWriter, r *http.Request) {
	h.adminScalarSiteSave(w, r, "theme", func(cur *settings.Settings, site string, files *heldFiles) error {
		// "Override on" checkbox.  Off → flip the existing entry's Disabled
		// flag so Resolve falls back to Default but the carefully-edited
		// values stay around for next time.  No entry yet + off = no-op (=
		// nothing to remember).  This avoids the destructive "save erases
		// the override" path the operator hit when toggling the checkbox.
		overrideOn := r.FormValue("use_site_override") == "1"
		if !overrideOn {
			// Refuse to report success while throwing the operator's edits
			// away.  The page disables every field when the toggle is off, so
			// a normal "uncheck + save" (= drop the override) arrives with
			// nothing filled in and proceeds below.  Fields DO arrive when
			// that script never ran -- JS disabled, a stale tab rendered
			// before the toggle sync landed, a hand-built POST -- and the old
			// code then silently discarded them, logo upload included, and
			// still redirected with "saved".  A save that keeps nothing must
			// not look like a save that worked.
			if brandingFormHasEdits(r) {
				return fmt.Errorf("nothing was saved: %q is off for this site. "+
					"Tick it and save again to store these values, or clear the fields to turn the override off", "override settings for this host")
			}
			// Only the branding record.  It used to disable the challenge
			// record as well, from the days theme + show_credit lived there;
			// the two records are independent settings now, and the other
			// tab's override is the other tab's business.
			if cur.Branding.Sites != nil {
				if v, ok := cur.Branding.Sites[site]; ok {
					v.Disabled = true
					cur.Branding.Sites[site] = v
				}
			}
			return nil
		}
		if cur.Branding.Sites == nil {
			cur.Branding.Sites = map[string]settings.BrandingValues{}
		}
		// Seed from the existing entry so that an edit that does not touch
		// the logo file preserves it (= applyBrandingForm leaves LogoPath
		// alone when there is no upload).  When a site is being created for
		// the first time via the scope picker, the form arrives with the
		// Default values pre-filled, so the new entry inherits Default's
		// fields with whatever the operator changed.
		prev := cur.Branding.Sites[site]
		bv := prev
		if err := applyBrandingForm(&bv, site, r, files); err != nil {
			return err
		}
		// theme + show_credit ride the same form as the logo, and now land on
		// the same record.  They used to be written to cur.Challenge.Sites[site]
		// instead -- and because a challenge record is inherited whole or owned
		// whole, storing them there meant seeding a full snapshot of
		// Challenge.Default for the site.  Choosing a theme therefore minted a
		// challenge-behaviour override the operator never asked for, which then
		// stopped tracking Default forever after.
		t := strings.TrimSpace(r.FormValue("theme"))
		if !challengeThemes[t] {
			t = "auto"
		}
		bv.Theme = t
		bv.ShowCredit = settings.BoolPtr(r.FormValue("show_credit") == "1")
		// A deny theme the form states is the site's, "auto" included: as
		// applyBrandingForm writes it for the Default record, "auto" is the
		// empty string, which on a site's record is "follow Default" -- under
		// a dark Default a site could not be given the theme that follows the
		// visitor's system.
		if _, posted := r.Form["deny_theme"]; posted {
			bv.DenyRateTheme = bv.ResolvedDenyRateTheme()
		}
		if _, posted := r.Form["ban_deny_theme"]; posted {
			bv.DenyBanTheme = bv.ResolvedDenyBanTheme()
		}
		// The theme colours.  They were read for the Default record only:
		// the site's form carried the same inputs and the site's save
		// dropped them.
		def := cur.Branding.Default
		bv.CustomColors = siteColors(parseChallengeCustomColors(r), prev.CustomColors, def.CustomColors)
		bv.DenyRateColors = siteColors(bv.DenyRateColors, prev.DenyRateColors, def.DenyRateColors)
		bv.DenyBanColors = siteColors(bv.DenyBanColors, prev.DenyBanColors, def.DenyBanColors)
		bv.Disabled = false
		// The form submits every field, so store only what actually differs
		// from Default: the rest keeps tracking Default instead of freezing at
		// whatever it happened to say the day this site was first saved.
		cur.Branding.Sites[site] = settings.SparsifyBranding(bv, def)
		return nil
	})
}

// siteColors: the set of theme colours a site's form states, as the site's
// record holds it.  posted is what the form's ticked boxes come to (nil when
// none is ticked), prev the record's set before this save, def Default's.
//
// A record's set stands in for Default's as a whole, and a record with no
// set follows Default's.  So "no colours of its own" has to be said where
// Default recolours a theme: an entry with no colours for each theme Default
// recolours.  The page reads an entry without two valid colours as no
// override (settings.CustomColorsFor), and the form shows its box unticked.
// Without it the save was taken, and the page came back with Default's
// colours ticked for the site.
func siteColors(posted, prev, def map[string]settings.ChallengeThemeColors) map[string]settings.ChallengeThemeColors {
	if len(posted) > 0 {
		return posted
	}
	// The record says "none" already: as it is, so that a save of the form
	// as shown writes what was there, whatever Default has come to since.
	if len(prev) > 0 {
		none := true
		for _, c := range prev {
			if settings.IsValidHexColor(c.Bg) && settings.IsValidHexColor(c.Text) {
				none = false
			}
		}
		if none {
			return prev
		}
	}
	var out map[string]settings.ChallengeThemeColors
	for name, c := range def {
		if settings.IsValidHexColor(c.Bg) && settings.IsValidHexColor(c.Text) {
			if out == nil {
				out = map[string]settings.ChallengeThemeColors{}
			}
			out[name] = settings.ChallengeThemeColors{}
		}
	}
	return out
}

// AdminBrandingSiteDelete: POST {base}/admin/settings/branding/site/delete
// Drops cur.Branding.Sites[<site>] entirely, returning the site to Default
// verbatim on the next request.
func (h *Handler) AdminBrandingSiteDelete(w http.ResponseWriter, r *http.Request) {
	// Only this tab's record: the theme and the challenge record are
	// independent settings, and a delete here must not take a challenge
	// policy the operator set on the other tab.  The scope picker keeps the
	// host listed while the other record exists, and says so.
	h.adminScalarSiteApply(w, r, "theme", func(cur *settings.Settings, site string, _ *heldFiles) error {
		delete(cur.Branding.Sites, site)
		return nil
	}, true)
}

// AdminChallengeSiteSave: POST {base}/admin/settings/challenge/site/save
//
// Persists cur.Challenge.Sites[<site>].  Targeted by the challenge tab when
// the scope picker selects a host (= scope=<host>).  When the per-site entry
// did not exist before, it is seeded from cur.Challenge.Default so fields the
// challenge tab does not edit (= theme + show_credit, which live on the theme
// tab) are not zeroed out.
func (h *Handler) AdminChallengeSiteSave(w http.ResponseWriter, r *http.Request) {
	h.adminScalarSiteSave(w, r, "challenge", func(cur *settings.Settings, site string, _ *heldFiles) error {
		// "Override on" checkbox.  Off → flip Disabled on the existing entry
		// (= values stay for next time, Resolve falls back to Default).
		// First-time off with no entry yet is a no-op.
		overrideOn := r.FormValue("use_site_override") == "1"
		if !overrideOn {
			if cur.Challenge.Sites != nil {
				if v, ok := cur.Challenge.Sites[site]; ok {
					v.Disabled = true
					cur.Challenge.Sites[site] = v
				}
			}
			return nil
		}
		if cur.Challenge.Sites == nil {
			cur.Challenge.Sites = map[string]settings.ChallengeValues{}
		}
		// From the site's own record, or from nothing: a field this form
		// does not carry (the CAPTCHA provider, observe-only) stays as the
		// record has it, and one the record does not set follows Default.
		cv := cur.Challenge.Sites[site]
		if err := applyChallengeForm(&cv, r); err != nil {
			return err
		}
		// The display style the form states is the site's, "visible"
		// included: as applyChallengeForm writes it for the Default record,
		// "visible" is the empty string, which on a site's record is "follow
		// Default" -- under an invisible Default a site could not be given
		// the visible page.
		if _, posted := r.Form["challenge_display_style"]; posted {
			cv.DisplayStyle = cv.ResolvedDisplayStyle()
		}
		// The captcha provider is read only from a form that carries its
		// fields (the captcha tab's names).  The per-site challenge form has
		// none: read anyway, the absent provider meant "builtin" and blank
		// site keys, so saving a site's cookie lifetime switched that site's
		// CAPTCHA from Turnstile (or any provider) to the built-in one.  The
		// theme is NOT read here either: it belongs to the branding record,
		// and picking one must not create a challenge override.
		if _, ok := r.Form["provider"]; ok {
			if err := applyCaptchaForm(&cv.CaptchaProvider, r, i18n.Resolve(r)); err != nil {
				return err
			}
		}
		cv.Disabled = false
		// Same as the branding save: keep only the fields this site really
		// overrides, so the others follow Default when Default changes.
		cur.Challenge.Sites[site] = settings.SparsifyChallenge(cv, cur.Challenge.Default)
		return nil
	})
}

// AdminChallengeSiteDelete: POST {base}/admin/settings/challenge/site/delete
func (h *Handler) AdminChallengeSiteDelete(w http.ResponseWriter, r *http.Request) {
	h.adminScalarSiteApply(w, r, "challenge", func(cur *settings.Settings, site string, _ *heldFiles) error {
		delete(cur.Challenge.Sites, site)
		return nil
	}, true)
}

// deletedSiteParam: the host a per-site delete just dropped, from the
// redirect's ?deleted=, or "" when the request carries none (or names the
// default record, which no delete removes).
func deletedSiteParam(r *http.Request) string {
	v := strings.TrimSpace(r.URL.Query().Get("deleted"))
	if v == "" {
		return ""
	}
	if v = normalizeSite(v); v == defaultSite {
		return ""
	}
	return v
}

// adminScalarSiteSave is the shared body for all four per-site card endpoints.
// It loads the latest settings from disk, runs mutate, saves atomically, and
// swaps the in-memory snapshot under settingsMu.  Errors are surfaced via the
// same flash cookie + redirect contract as AdminSettingsSave.
func (h *Handler) adminScalarSiteSave(w http.ResponseWriter, r *http.Request, tab string, mutate func(*settings.Settings, string, *heldFiles) error) {
	h.adminScalarSiteApply(w, r, tab, mutate, false)
}

// adminScalarSiteApply is adminScalarSiteSave with the redirect target as a
// parameter: a save returns to the site just edited, a delete returns to the
// Default scope -- the picker force-lists the scope being edited, so going
// back to a deleted host showed it as the selected option.
func (h *Handler) adminScalarSiteApply(w http.ResponseWriter, r *http.Request, tab string, mutate func(*settings.Settings, string, *heldFiles) error, backToDefault bool) {
	if h.ConfigPath == "" {
		http.Error(w, "config path unknown", http.StatusBadRequest)
		return
	}
	// branding endpoints can carry multipart (= the save form has a logo
	// upload); challenge + delete are plain.  Decide by the actual content
	// type instead of the URL path so a delete via x-www-form-urlencoded
	// against the /branding/ subtree still parses cleanly.
	ctype := r.Header.Get("Content-Type")
	if strings.HasPrefix(ctype, "multipart/") {
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			http.Error(w, "bad form (multipart): "+err.Error(), http.StatusBadRequest)
			return
		}
	} else if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	base := h.cfg().Server.BasePath
	// Carry scope back to the redirect so the operator lands on the same
	// per-site form they just saved (= same picker option still selected).
	// The deletes redirect to the Default form (= scope="") which is correct
	// because the entry the operator just dropped no longer has a form.
	site := normalizeSite(strings.TrimSpace(r.FormValue("site")))
	// The host a successful delete was for, named by the banner on the page
	// the delete lands on (the Default scope, where the host is not in view).
	deleted := ""
	// reload: the save changed what nginx's configuration should be.  A
	// per-site PoW difficulty is rendered (http.inc's host map of
	// $unmask_pow_difficulty, which the module verifies against), so the
	// same RenderSignature diff as the main save decides, the files are
	// rendered, and the banner asks for a reload.  Without it the daemon
	// served the site's new difficulty at once while nginx kept verifying
	// the old one -- a lower difficulty sent every solve back to the
	// challenge, and a reload did not help, nothing having been rendered.
	reload := false
	// inPage, as in AdminSettingsSave: the page sent the form and stays.
	inPage := wantsJSON(r)
	redirBack := func(msg string, scopeHost string) {
		dst := base + "/admin/settings/" + tab + "/"
		sep := "?"
		if scopeHost != "" {
			dst += sep + "scope=" + url.QueryEscape(scopeHost)
			sep = "&"
		}
		if msg == "" {
			dst += sep + "saved=1&section=" + url.QueryEscape(tab)
			if reload {
				dst += "&reload=1"
			}
			if deleted != "" {
				dst += "&deleted=" + url.QueryEscape(deleted)
			}
		} else {
			setFlash(w, r, base, "err", msg)
		}
		if inPage {
			writeJSON(w, http.StatusOK, map[string]any{"to": dst})
			return
		}
		http.Redirect(w, r, dst, http.StatusFound)
	}
	if site == "" {
		redirBack("site is required", "")
		return
	}
	var beforeYAML string
	stale := false // the page has to be drawn anew, over what is saved now
	lang := i18n.Resolve(r)
	files := &heldFiles{}
	defer files.discard()
	saved, err := h.mutateSettings(func(cur *settings.Settings) error {
		beforeYAML, _ = auditSnapshotYAML(*cur)
		// The settings as they are, whole, for a save from an older page to
		// be merged with (mergeStaleSave, after the form is applied).
		theirsYAML, theirsErr := settings.SavedYAML(*cur)
		before, beforeErr := nginxconf.RenderSignature(*cur, "", h.Version)
		if err := mutate(cur, site, files); err != nil {
			return err
		}
		// A save from a page opened before another save landed, as on the
		// main save: the form puts every field it carries back to what that
		// page showed, so it is merged three ways -- what the page showed,
		// this save, the settings now -- and a setting both changed
		// differently refuses the save.  The site's forms carried no version
		// and were applied as they came: a second tab's save of a site's
		// record undid the first one's without a word.  Not for a delete,
		// which drops the record whole and touches nothing else.
		if pageVer := strings.TrimSpace(r.FormValue("_base")); !backToDefault && pageVer != "" && theirsErr == nil && pageVer != h.baseVersion(theirsYAML) {
			if err := h.mergeStaleSave(cur, pageVer, theirsYAML, files); err != nil {
				stale = true
				return errors.New(staleSaveMessage(lang, err))
			}
		}
		after, afterErr := nginxconf.RenderSignature(*cur, "", h.Version)
		reload = beforeErr != nil || afterErr != nil || after != before
		return nil
	})
	if err != nil {
		if inPage && !stale {
			writeJSON(w, http.StatusUnprocessableEntity, refusedForm(r.Form, err))
			return
		}
		redirBack(err.Error(), site)
		return
	}
	filesErr := files.place()
	// The audit row, like the main save's and before the render for the same
	// reason.  A site's record carries its CAPTCHA provider and keys, its
	// proof-of-work difficulty, its branding: these saves and deletes wrote
	// nothing to the log at all.  The section names the tab and the site.
	if pay := SessionFromContext(r); pay != nil && h.UserRepo != nil {
		username := ""
		if u, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil {
			username = u.Username
		}
		afterYAML, _ := auditSnapshotYAML(saved)
		auditWriteSettingsSave(r.Context(), h, pay.UserID, username, tab+"@"+site, beforeYAML, afterYAML)
	}
	if reload {
		if err := nginxconf.RenderFor(saved, "", h.Version, nginxconf.RenderCause{Kind: nginxconf.RenderBySettings, Detail: tab}); err != nil {
			// As the main save: the settings are saved, nginx keeps the old
			// configuration until the render succeeds.  A delete still lands
			// on the Default scope, its host having no record left.
			scope := site
			if backToDefault {
				scope = ""
			}
			redirBack("save ok / render failed: "+err.Error(), scope)
			return
		}
	}
	if filesErr != nil {
		redirBack("save ok / its files could not be stored: "+filesErr.Error(), site)
		return
	}
	// Stay on the just-saved scope even when the save dropped the entry
	// (= operator unchecked "override on" + saved).  The redirect target is
	// still ?scope=<host>, where the picker keeps the host selected and the
	// banner shows "editing <that host>" + override toggle off.  Operators that
	// truly want to leave the per-site view do so via the side menu (which
	// drops scope intentionally) or by typing default into the scope picker.
	// A delete is the exception: its host is gone, so the Default scope it is.
	if backToDefault {
		deleted = site
		redirBack("", "")
		return
	}
	redirBack("", site)
}

// applyRateLimitValuesForm was used by the v2 per-site rate-limit card
// (AdminRateLimitSiteSave) and removed in step b along with the per-site
// scalar wrapper.  See applyRateLimitForm for the install-wide Default
// path; per-site rate variations now live in RateZone rows with Site.

// AdminRateLimitSiteSave: POST {base}/admin/settings/rate_limit/site/save
// Rate-limit per-site scalar overrides were dropped along with honeypot's:
// every per-site rate variation can be expressed by adding a RateZone with
// a Site column instead, which leaves a single place in the UI to look at
// per-host rate behaviour.  Install-wide Default still applies when no
// zone matches.

// Honeypot per-site scalar overrides were dropped: the BAN list is keyed on
// IP+JA4 and not on the visited host, so a per-host BanDurationSec did not
// have a coherent meaning.  BanDurationSec lives directly on HoneypotConfig
// and applies install-wide; per-site URL filtering still works via the
// HoneypotURL.Site column.

// IPRangeSyncInfo: state shape consumed by the settings template's hub-sync
// status card.  Zero-value LastSyncedAt = no successful pull yet.
type IPRangeSyncInfo struct {
	Enabled      bool
	HubURL       string
	LastSyncedAt int64 // unix seconds, 0 if never
	LastError    string
}

// IPRangeSyncStatus returns the current state of the subscribe goroutine for
// the bypass-ips tab's hub-sync card.  Nil-safe (= disabled state).
func (h *Handler) IPRangeSyncStatus() IPRangeSyncInfo {
	if h.IPRangeSync == nil {
		return IPRangeSyncInfo{}
	}
	info := IPRangeSyncInfo{
		Enabled:   true,
		HubURL:    h.IPRangeSync.HubURLString(),
		LastError: h.IPRangeSync.LastError(),
	}
	if t := h.IPRangeSync.LastSyncedAt(); !t.IsZero() {
		info.LastSyncedAt = t.Unix()
	}
	return info
}

// applyWebBotAuthForm: receive the web-bot-auth tab form.
//
//   - enabled         : verify signed-agent requests at all
//   - preset_operator : checked preset checkboxes (one repeated field per host)
//   - operator        : custom add-rows (one repeated field per host)
//   - cache_ttl_sec   : per-operator directory cache lifetime
//
// AllowedOperators = checked presets + custom rows, deduped (case-insensitive).
// A row is held against the host of an agent's address as a whole, so one with
// a scheme or a path is no operator's and is refused.  Public key directories
// are fetched lazily by the Verifier; this form only configures gating.
func applyWebBotAuthForm(c *settings.WebBotAuthConfig, r *http.Request, lang i18n.Lang) error {
	c.Enabled = r.FormValue("enabled") == "1" // also triggers form parsing

	c.AllowedOperators = nil
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		k := strings.ToLower(s)
		if s != "" && !seen[k] {
			seen[k] = true
			c.AllowedOperators = append(c.AllowedOperators, s)
		}
	}
	for _, op := range r.Form["preset_operator"] {
		add(op)
	}
	for _, op := range r.Form["operator"] {
		if v := strings.TrimSpace(op); v != "" && !isHostPort(v) {
			return &listFieldError{Field: "operator", Value: v, Msg: i18n.Tf(lang, "err.wba_operator", v)}
		}
		add(op)
	}

	raw := strings.TrimSpace(r.FormValue("cache_ttl_sec"))
	n, err := strconv.Atoi(raw)
	switch {
	case raw == "": // unset: the verifier's own
		n = 0
	case err != nil || n < 60 || n > 86400: // the field's min and max
		return &listFieldError{Field: "cache_ttl_sec", Row: 1, Msg: i18n.T(lang, "err.wba_cache_ttl")}
	}
	c.CacheTTLSec = n
	return nil
}

// isHostPort: s is a host name or an address, with a port or without, and
// nothing else -- the host of an URL as net/url has it.
func isHostPort(s string) bool {
	u, err := url.Parse("https://" + s)
	return err == nil && u.Host == s && !strings.HasSuffix(s, ":") &&
		(settings.ValidSiteHost(u.Hostname()) || net.ParseIP(u.Hostname()) != nil)
}

// applyPrivacyPassForm: receive the privacy-pass tab form.
//
//   - enabled        : verify "Authorization: PrivateToken" (PAT) headers at all
//   - pp_issuer_name : issuer host add-rows (the challenge issuer_name + label)
//   - pp_issuer_key  : the matching token-key (DER SubjectPublicKeyInfo,
//     id-RSASSA-PSS, base64), parallel-indexed with pp_issuer_name
//
// An empty row is dropped.  One with half of it, a name that is no host's or a
// key no token can be verified with is refused: the verifier would skip it.
func applyPrivacyPassForm(c *settings.PrivacyPassConfig, r *http.Request, lang i18n.Lang) error {
	c.Enabled = r.FormValue("enabled") == "1" // also triggers form parsing

	c.EnabledIssuerPresets = nil
	for _, id := range r.Form["pp_preset"] {
		if id = strings.TrimSpace(id); id != "" {
			c.EnabledIssuerPresets = append(c.EnabledIssuerPresets, id)
		}
	}

	c.Issuers = nil
	names := r.Form["pp_issuer_name"]
	keys := r.Form["pp_issuer_key"]
	for i := range names {
		name := strings.TrimSpace(names[i])
		key := ""
		if i < len(keys) {
			key = strings.TrimSpace(keys[i])
		}
		if name == "" && key == "" {
			continue
		}
		refuse := func(field, id string, args ...any) error {
			return &listFieldError{Field: field, Row: i + 1, Msg: i18n.Tf(lang, id, args...)}
		}
		switch err := privacypass.CheckTokenKey(key); {
		case name == "":
			return refuse("pp_issuer_name", "err.pp_issuer_no_name")
		case !isHostPort(name):
			return refuse("pp_issuer_name", "err.pp_issuer_name", name)
		case key == "":
			return refuse("pp_issuer_key", "err.pp_issuer_no_key", name)
		case err != nil:
			return refuse("pp_issuer_key", "err.pp_issuer_key", name, err)
		}
		c.Issuers = append(c.Issuers, settings.PrivacyPassIssuer{Name: name, Key: key})
	}
	return nil
}

// AdminIPRangeSync: POST {base}/admin/api/iprange/sync — force one pull
// from the hub right now.  Returns ok=1 + last_synced_at on success, or
// ok=0 + error message.  Settings UI calls this from the "Sync now" button.
func (h *Handler) AdminIPRangeSync(w http.ResponseWriter, r *http.Request) {
	if h.IPRangeSync == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": 0, "error": "sync_disabled"})
		return
	}
	if err := h.IPRangeSync.PullOnce(r.Context()); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": 0, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             1,
		"last_synced_at": h.IPRangeSync.LastSyncedAt().Unix(),
	})
}

// aiEndpointHost is the host (port included) an advisor endpoint sends the
// key to: "" for the provider's own, lower-cased so a change of case is not a
// change of host.  A value that does not parse as a URL is taken whole --
// it is still where the key would go.
func aiEndpointHost(endpoint string) string {
	e := strings.TrimSpace(endpoint)
	if e == "" {
		return ""
	}
	if u, err := url.Parse(e); err == nil && u.Host != "" {
		return strings.ToLower(u.Host)
	}
	return strings.ToLower(e)
}

// applyAIAdvisorForm reads the AI-advisor tab.  The API key field is
// write-only in the UI: it renders empty and an empty submit keeps the stored
// key, so saving an unrelated field on the tab never wipes the credential.
// Submitting the literal "-" clears it.  So does moving the key: the stored
// one was issued for one destination, so when the provider or the endpoint's
// host changes (set, replaced, or dropped back to the provider's own)
// without a new key typed, it is dropped rather than sent where it was never
// meant to go.  Reports that drop, so the save banner can ask for the key.
func applyAIAdvisorForm(c *settings.AIAdvisorConfig, r *http.Request) (keyCleared bool) {
	prevProvider, prevHost := c.ResolvedProvider(), aiEndpointHost(c.Endpoint)
	c.Enabled = r.FormValue("ai_enabled") == "1"
	// What the page shows for an unset field is not written for it, here and
	// in the two figures below: a save that changed nothing changes nothing.
	switch v := strings.TrimSpace(r.FormValue("ai_provider")); v {
	case "anthropic", "openai", "ollama":
		if v != c.ResolvedProvider() {
			c.Provider = v
		}
	}
	c.Endpoint = strings.TrimSpace(r.FormValue("ai_endpoint"))
	c.Model = strings.TrimSpace(r.FormValue("ai_model"))
	c.NotifyEnabled = r.FormValue("ai_notify_enabled") == "1"
	if v, err := strconv.Atoi(strings.TrimSpace(r.FormValue("ai_notify_interval"))); err == nil && time.Duration(v)*time.Hour != c.ResolvedNotifyInterval() {
		c.NotifyIntervalHours = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(r.FormValue("ai_notify_min_score"))); err == nil && v != c.ResolvedNotifyMinScore() {
		c.NotifyMinScore = v
	}
	if k := postedSecret(r, "ai_api_key", ""); k != "" {
		if k == "-" {
			c.APIKey = ""
		} else {
			c.APIKey = k
		}
	} else if c.APIKey != "" && (c.ResolvedProvider() != prevProvider || aiEndpointHost(c.Endpoint) != prevHost) {
		c.APIKey = ""
		keyCleared = true
	}
	return keyCleared
}

// retentionWALLarge is the write-ahead log size the retention tab warns
// from (db.WALLargeBytes; a variable so a test can lower it).
var retentionWALLarge int64 = db.WALLargeBytes

// relayStatusRow: the relay egress list as the network tab reports it.
type relayStatusRow struct {
	Prefixes, Countries int
	GeneratedTS         int64
	Generated           string
}

// relayStatus: what the relay list in memory holds, nil before the first pull.
// Reported whether or not the list is switched off: that is the operator's
// setting, shown beside it.
func relayStatus() *relayStatusRow {
	t := relay.Current()
	if t == nil {
		return nil
	}
	row := &relayStatusRow{Prefixes: t.Prefixes, Countries: t.Countries}
	if !t.GeneratedAt.IsZero() {
		row.GeneratedTS = t.GeneratedAt.Unix()
		row.Generated = t.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	return row
}
