// nginxconf.Render: generate nginx config snippets for native mode
// from settings.
//
// Output (= unified under <OutputDir>/.  Restructured on 2026-05-13):
//   - http.inc       http scope: JA4 maps + assorted decision maps + log_format + unmask upstream
//   - server.inc     server scope: access_log syslog + ban enforcement +
//     @unmask_rate_challenge + `location ^~ /unmask/` proxy
//     to admin.  Restricting which Host gets the admin UI is
//     done at the HTTP layer by settings.Nginx.AdminAllowedHosts.
//   - protect.inc    location/server scope: limit_req + final_challenge rewrite
//
// The forward-auth-mode static snippets (= /etc/unmask/forward-auth/{server,protect}.inc)
// are placed by the unmask-web-nginx package (= this code does not touch them).
//
// Callers:
//   - CLI: `unmask render-nginx [-config PATH] [-out-dir DIR]`
//   - web: will be called from the handler after settings are saved
//     (= no auto-reload, but render runs)
package nginxconf

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aiagents"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/nginxpath"
	"github.com/unmask-sh/unmask/admin/internal/relay"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

//go:embed templates/*.tmpl
var templatesFS embed.FS

// Render: write the native-mode snippets from settings into
// <outDir>/.
//   - <outDir>/http.inc      http scope: JA4 maps / log_format / rate-zone
//   - <outDir>/server.inc    server scope: access_log + ban + @unmask_rate_challenge + `location ^~ /unmask/`
//   - <outDir>/protect.inc   location/server scope: protection trigger
//     (= the unmask upstream block now lives at the tail of http.inc)
//
// If outDir is empty, settings.Nginx.OutputDir is used (= default /var/lib/unmask/nginx).
// version is for display (= written in the header of the generated file).
//
// When outDir carries the plugin's fail-safe marker (FailsafeMarker), the
// files are rendered for a host whose module is not loaded: see
// renderData.Degraded -- and, when the marker says nginx does not read
// http.inc either, renderData.Inert.

// ObserveHostRow is one site whose monitor-mode answer differs from the
// default record's: Value is 1 (the site is being watched) or 0 (enforcing).
type ObserveHostRow struct {
	Host  string
	Value int
}

// tmplFuncs: what the config template may call.  "rx" resolves an operator
// pattern to the expression the map should match on -- a literal pattern means
// itself and is escaped as a regex (settings.PatternRegex; the admin's own
// matcher resolves it through the same helper, so the two wires cannot read a
// pattern differently) -- and then quotes it for the double-quoted key the
// template puts it in (nginxQuote), whatever its mode.  A regex pattern used
// to be written as typed: the path, honeypot and redirect-exemption forms
// accept a `"` in one (it is a valid regex), and that quote closed the key
// and handed the rest of the pattern to nginx as directives, in a file it
// loads as root.  Quoting every mode here rather than in PatternRegex keeps
// the escape nginx's reader needs at the one place that writes nginx config.
//
// "uarx" is "rx" for the User-Agent maps that take the crawler list's
// patterns: the same, after classify.MatchExpr -- which gives a pattern that
// is matched as written a group that keeps its case inside the map's "~*".
// The daemon's matchers resolve the list through the same function, so the
// two cannot read a crawler's name differently.
var tmplFuncs = template.FuncMap{
	"nq": nginxQuote, "mapkey": mapKey, "word": nginxWord,
	"rx":    func(p string) string { return nginxQuote(settings.PatternRegex(p)) },
	"ja4rx": func(p string) string { return nginxQuote(settings.JA4PatternRegex(p)) },
	"uarx":  func(p string) string { return nginxQuote(settings.PatternRegex(classify.MatchExpr(p))) },
}

// Render renders with no cause named: RenderFor with the zero RenderCause,
// for a dry run or a caller that has nothing to say about why.
func Render(s settings.Settings, outDir, version string) error {
	return RenderFor(s, outDir, version, RenderCause{})
}

// RenderFor renders nginx's configuration from s into outDir and, when a
// file changed, keeps why (cause) and what moved (per block) beside the
// files, for the reload notice to tell the operator.
func RenderFor(s settings.Settings, outDir, version string, cause RenderCause) error {
	return renderFor(s, outDir, version, cause, nil)
}

// RenderForChange is RenderFor, and says whether the render changed
// anything nginx has to load: what the reload notice goes by.  False for a
// render that moved only bypass addresses, which the module reads as it
// runs, or nothing at all.  For a caller that tells the operator what to do
// next.
func RenderForChange(s settings.Settings, outDir, version string, cause RenderCause) (changed bool, err error) {
	err = renderFor(s, outDir, version, cause, &changed)
	return changed, err
}

func renderFor(s settings.Settings, outDir, version string, cause RenderCause, changedOut *bool) error {
	// One render at a time in this process: the settings save, the IP-range
	// pull and the GeoIP update each render, and two interleaved renders
	// could leave a set of files that are not one render -- an http.inc whose
	// render id (rv=) describes files that are not the ones beside it.
	renderMu.Lock()
	defer renderMu.Unlock()
	if outDir == "" {
		outDir = LiveOutputDir(s)
	}
	// outDir is already the nginx-specific dir (= /var/lib/unmask/nginx/);
	// the renderer writes directly into it, no sub-directory.  When apache
	// support lands it gets its own /var/lib/unmask/apache/ alongside.
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", outDir, err)
	}
	// And one render at a time in this directory, across processes: the
	// CLI's render-nginx runs beside the daemon's (render_lock.go).
	defer lockRenderDir(outDir)()

	data, err := buildRenderData(s, outDir, version)
	if err != nil {
		return err
	}
	data.Gateway = gatewayRenderOf(s, outDir)
	// What config.yml's other writers can put where nginx reads it as
	// written (render_inputs.go).
	if err := checkRenderInputs(data); err != nil {
		return err
	}
	id, err := renderIDOf(data)
	if err != nil {
		return err
	}
	data.RenderID = id
	// Surface a host map_hash mismatch (probed in buildRenderData) once per actual
	// render.  RenderSignature shares buildRenderData but must not log, so the
	// warning rides on the (unexported) renderData field and is emitted only here.
	if data.mapHashWarning != "" {
		log.Printf("unmask: WARNING: %s", data.mapHashWarning)
	}
	if data.siteWarning != "" {
		log.Printf("unmask: WARNING: %s", data.siteWarning)
	}
	for _, w := range data.restWarnings {
		log.Printf("unmask: WARNING: %s", w)
	}
	if w := lbExtraWarning(s.Nginx.TrustedLBExtra); w != "" {
		log.Printf("unmask: WARNING: %s", w)
	}

	// The files are written in two steps.  Each is first rendered beside
	// the file it replaces (stageFile); only when every one has rendered are
	// they moved into place, one rename after another.  A template that
	// fails leaves the previous render's files as they were: before, the
	// files rendered ahead of it had already replaced theirs, and nginx was
	// left an http.inc of one render beside a server.inc of the one before,
	// a set it can refuse.
	var staged []stagedFile
	discard := func() {
		for _, f := range staged {
			f.discard()
		}
	}
	stage := func(outName, tmplPath string, perm os.FileMode) error {
		f, err := stageFile(outDir, outName, tmplPath, data, perm)
		if err != nil {
			discard()
			return err
		}
		staged = append(staged, f)
		return nil
	}

	// http scope: JA4 maps / log_format / rate-zone.  The postinstall
	// drops a symlink to /etc/nginx/conf.d/00-unmask.conf to auto-load it.
	if err := stage("http.inc", httpTemplate(data), 0o640); err != nil { // 0640: carries bv_secret
		return err
	}
	// upstream.conf was retired -- the `upstream unmask { ... }` block
	// now lives at the tail of http.inc so a single `include http.inc;`
	// covers it (= one fewer file + one fewer symlink in conf.d/).
	// server scope: access_log + ban enforcement + @unmask_rate_challenge +
	// `location ^~ /unmask/` proxy.  The user's vhost adds
	// `include /var/lib/unmask/nginx/server.inc;` on each vhost where the
	// challenge should fire OR the admin UI should be reachable.  Per-host
	// gating of /admin/* is done at the HTTP layer (= AdminAllowedHosts).
	if err := stage("server.inc", "templates/server.inc.tmpl", 0o644); err != nil {
		return err
	}
	// location/server scope: protection trigger (= rate-limit + final_challenge rewrite).
	if err := stage("protect.inc", "templates/protect.inc.tmpl", 0o644); err != nil {
		return err
	}
	// http scope (forward-auth): defines $unmask_fa_ja4 = the LB-forwarded client
	// JA4 gated on the source IP being a trusted LB, for forward-auth/server.inc.
	// Always emitted (a no-op `default ""` when no LB is configured) so the
	// variable resolves and `nginx -t` passes; the unmask-web-nginx postinstall
	// symlinks it into conf.d/.  Plugin-var-free, so it loads without the module.
	if err := stage("forward-auth-lbtrust.conf", "templates/forward-auth-lbtrust.conf.tmpl", 0o644); err != nil {
		return err
	}
	// Container gateway (settings > Gateway): the vhost name and certificate
	// source the unmask nginx image's gateway template includes.  Only when
	// a gateway is configured -- a host install never gets these files.
	if data.Gateway.Active {
		// A self-signed entry's pair must exist before the include that
		// names it is written (nginx -t reads the files).
		if err := ensureGatewaySelfSigned(s, outDir); err != nil {
			discard()
			return err
		}
		for _, gt := range gatewayTemplates {
			if err := stage(gt[0], gt[1], 0o644); err != nil {
				return err
			}
		}
	}
	// The daemon upstream both deploy modes proxy to (`upstream
	// unmask_daemon`) -- the ONLY place it is defined (http.inc carries
	// none, so loading http.inc + upstream.conf together never duplicates
	// it).  The unmask-web-nginx postinstall symlinks it into conf.d/.
	// Rendered (not just postinstall-generated) so it tracks server.bind /
	// port on every save.
	if err := stage("upstream.conf", "templates/upstream.conf.tmpl", 0o644); err != nil {
		return err
	}

	// The bypass list, for the module to read at run time.  The module reads
	// it from beside the ban file, wherever these files were rendered to, and
	// takes a change at once, with no reload.  So only the render into the
	// configuration's own directory writes it there.  A render into another
	// one is a look at what a configuration would produce (render-nginx
	// -out-dir, -dry-run, doctor's own): it used to write the list as well,
	// and what the running nginx bypassed changed there and then, from
	// settings nobody had applied -- a copy of config.yml edited to see the
	// difference was enough.  Such a render leaves its list beside its other
	// files, to be compared with the one in use (and writes none where that
	// would be the one in use: PreviewBypassPath).
	//
	// Before the other files: a list just turned on is in it by the time nginx
	// can load the http.inc that leaves its crawlers to their addresses.  And a
	// list just turned off stays until nginx has loaded the one that passes
	// them by name again (bypass_hold.go).
	bypassPath := BypassRuntimePath(data.BanFilePath)
	live := IsLiveOutputDir(s, outDir)
	var kept []string
	if live {
		prev := staged[0].prev // http.inc
		if !nginxRuns(id) || renderIDIn(prev) != id {
			cur, _ := os.ReadFile(bypassPath)
			kept = keptLists(cur, prev, data.PassingLists)
		}
	} else {
		bypassPath = PreviewBypassPath(s, outDir)
	}
	bypassText := bypassRuntimeText(data.PassingLists, kept, data.BypassIPs, data.StatsExcludeIPs)
	werr := writeBypassRuntimeFile(bypassPath, bypassText)
	if live {
		noteBypassWrite(bypassPath, bypassText, werr)
	}
	if werr != nil {
		// Not "the ranges in http.inc apply": they apply only where there
		// is no list, and a list the module read before is still there.
		log.Printf("unmask: WARNING: bypass list for the module not written: %v (until it is, nginx's module goes on with the list it read last -- or, with none, the ranges in http.inc)", werr)
	}

	// Every file rendered: move them into place.  Each reports whether it
	// changed anything beyond the render stamps; the marker below records
	// the moment any of them did.
	changed := false
	var changes []RenderChange
	for i, f := range staged {
		ch, err := f.publish()
		if err != nil {
			for _, rest := range staged[i+1:] {
				rest.discard()
			}
			return err
		}
		if !ch {
			continue
		}
		// The bypass ranges reach the module through bypass-ip.txt at run
		// time; a render that moved nothing else in http.inc -- the hub's
		// crawler list arriving, a bypass row saved -- is no change nginx
		// has to load, so it raises no reload notice and no marker.  The
		// render stamps are left out of the comparison: the file is
		// rewritten with this second's, which is no change either.
		if f.name == "http.inc" &&
			maskBypassStatic(StripRenderStamps(f.prev)) == maskBypassStatic(StripRenderStamps(f.next)) {
			continue
		}
		// What moved, block by block, for the reload notice -- not the
		// static bypass geo, which is no reason to reload, nor the render's
		// own id, which moves with anything else: the access log's format
		// carries it, and was named as changed by every render.
		for _, c := range changedBlocks(f.name, []byte(MaskRenderID(string(f.prev))), []byte(MaskRenderID(string(f.next)))) {
			if !strings.Contains(c.Block, "$unmask_bypass_ip_static") {
				changes = append(changes, c)
			}
		}
		changed = true
	}
	// The http.inc just written `include`s the community-bans map files when
	// fetch_apply mode is active (= data.CommunityBansMapDir is then non-empty).
	// Those files are normally produced by the community-bans pull loop, which
	// only runs once the admin daemon is up -- so a fresh install's
	// `unmask render-nginx` (postinstall) would emit an http.inc that `nginx -t`
	// rejects with "open() .../community-bans-*.map failed" until the daemon's
	// first tick.  Lay down empty placeholders here, keyed on the same condition
	// and dir as the include, so the rendered config is always self-consistent.
	// Populated maps are never clobbered (O_EXCL).
	if data.CommunityBansMapDir != "" {
		ensureCommunityBanMapPlaceholders(data.CommunityBansMapDir)
	}
	// Record WHEN the config last actually changed.  Best-effort: a marker we
	// could not write makes doctor's reload check stay silent, which is the
	// right failure -- it never reports a stale nginx it cannot prove.
	if changed {
		now := time.Now()
		_ = os.WriteFile(filepath.Join(outDir, SubstantiveRenderMarker),
			[]byte(now.UTC().Format(time.RFC3339)+"\n"), 0o644)
		// Why, and what moved: the reload notice names both, of this render
		// and of those before it that wait.
		recordRender(outDir, RenderRecord{At: now.Unix(), ID: id, Cause: cause, Changes: changes})
		// And that nginx has yet to load this render (cleared by the render
		// watch once the access log names its id).  Only where that log
		// reaches the daemon: an install that sends none could never clear
		// it, and a marker nothing clears says nothing.
		if data.NginxLogEnabled && !data.Degraded {
			writeReloadNeeded(outDir, id)
		}
	}
	// The render without the module is not one to ask a reload for.  An
	// nginx that was running when the fail-safe took the module out has it
	// loaded still, and whatever reloads by this marker -- the timer, an
	// alert's playbook -- would end the protection with it.  Nor does an
	// earlier render's marker stay: what it names is not on disk any more.
	// The render that has the module again writes it again.
	if data.Degraded {
		ClearReloadNeeded(outDir, "")
	}
	if changedOut != nil {
		*changedOut = changed
	}
	return nil
}

// communityBanMapFiles are the 3 nginx map snippets http.inc `include`s in
// fetch_apply mode.  Kept in sync by hand with communitybans.WriteMapFiles: the
// import graph (communitybans -> nginxconf) forbids importing that writer here,
// so Render lays down its own empty placeholders.
var communityBanMapFiles = []string{
	"community-bans-ipja4.map",
	"community-bans-ja4.map",
	"community-bans-ip.map",
}

// ensureCommunityBanMapPlaceholders creates an empty community-bans map file in
// dir for each name that does not exist yet, so http.inc's `include` directives
// resolve before the community-bans pull loop's first write.  O_EXCL leaves an
// already-present file (placeholder or daemon-populated) untouched and refuses
// to follow a symlink.  Best-effort: a failure just defers to the daemon, so
// Render never errors on it.
func ensureCommunityBanMapPlaceholders(dir string) {
	const header = "# generated by unmask communitybans. DO NOT EDIT.\n"
	for _, name := range communityBanMapFiles {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			continue // already exists, or a write error we leave to the daemon
		}
		_, _ = f.WriteString(header)
		_ = f.Close()
	}
}

// buildUpstreamServer: look at settings.Server.Bind and return the
// value for the upstream block's `server XXX;`.
//   - TCP    : "host:port"  (= existing behavior)
//   - unix   : "unix:/path/to.sock"
//
// nginx.upstream_addr overrides the bind-derived form when set -- useful
// when nginx and admin live in different network namespaces (docker
// compose, k8s sidecar) and the upstream needs the service hostname
// instead of the loopback address admin binds to.  If bind has a "unix:"
// prefix, it's socket mode.
func buildUpstreamServer(s settings.Settings) string {
	if addr := strings.TrimSpace(s.Nginx.UpstreamAddr); addr != "" {
		return addr
	}
	bind := strings.TrimSpace(s.Server.Bind)
	if strings.HasPrefix(bind, "unix:") {
		return bind
	}
	host := s.Server.TCPHost()
	if host == "" || host == "0.0.0.0" || host == "::" {
		// Point upstream at localhost (= proxy to the same-host admin).
		// Even if bind covers every interface, nginx can just talk to loopback.
		host = "127.0.0.1"
	}
	port := s.Server.Port
	if port == 0 {
		port = 9477
	}
	// Brackets around an IPv6 host, as nginx's `server` wants it.
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// StripRenderStamps drops the per-render header lines (generated_at,
// unmask_version) so two renders can be compared on what they actually tell
// nginx to do.  Every render rewrites those two lines whether or not anything
// else moved, so any "did this change?" question has to ignore them.
func StripRenderStamps(b []byte) string {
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

// SubstantiveRenderMarker is touched by Render whenever a rendered file's
// content actually changed.  It exists so "when was this config last actually
// different?" has an answer: every render rewrites every file, so the .inc
// mtimes say when a render RAN, which is not the same question and is usually
// a package upgrade.  doctor's reload check reads this to decide whether the
// running nginx is behind -- against the mtimes it reported all seven fleet
// nodes stale after an upgrade that changed nothing.
const SubstantiveRenderMarker = ".substantive-render"

// stagedFile is one file of a render, rendered beside the file it replaces
// and waiting to be moved into place (publish) or dropped (discard).
type stagedFile struct {
	name string      // the file's name in the output directory
	dst  string      // the live file
	tmp  string      // the rendered file; "" when it renders as the live one
	perm os.FileMode // the mode the live file is to have
	prev []byte      // the live file before the render (nil when there was none)
	next []byte      // what the render wrote
}

// execTemplate runs one template.  A variable so a test can make one fail.
var execTemplate = func(t *template.Template, w io.Writer, data any) error {
	return t.Execute(w, data)
}

// stageFile renders tmplPath into a temporary file beside outDir/outName.
// A result that differs from the live file in its render stamps alone is not
// kept: publishing it would still be correct config, but the live file is
// left completely alone -- mtime included -- so that its mtime keeps meaning
// "when this config last changed".
func stageFile(outDir, outName, tmplPath string, data any, perm os.FileMode) (stagedFile, error) {
	body, err := fs.ReadFile(templatesFS, tmplPath)
	if err != nil {
		return stagedFile{}, fmt.Errorf("read template %s: %w", tmplPath, err)
	}
	t, err := template.New(outName).Funcs(tmplFuncs).Parse(string(body))
	if err != nil {
		return stagedFile{}, fmt.Errorf("parse template %s: %w", tmplPath, err)
	}
	f := stagedFile{name: outName, dst: filepath.Join(outDir, outName), perm: perm}
	prev, rerr := os.ReadFile(f.dst)
	if rerr == nil {
		f.prev = prev
	}
	// CreateTemp uses a random name + O_EXCL, so a pre-planted symlink at a
	// predictable "<dst>.tmp" path can't redirect this (possibly root-run) write
	// to an attacker-chosen target.
	tf, err := os.CreateTemp(outDir, outName+".tmp-*")
	if err != nil {
		return stagedFile{}, fmt.Errorf("create temp in %s: %w", outDir, err)
	}
	tmp := tf.Name()
	var buf bytes.Buffer
	if err := execTemplate(t, io.MultiWriter(tf, &buf), data); err != nil {
		_ = tf.Close()
		_ = os.Remove(tmp)
		return stagedFile{}, fmt.Errorf("exec template %s: %w", tmplPath, err)
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		_ = os.Remove(tmp)
		return stagedFile{}, fmt.Errorf("fsync: %w", err)
	}
	if err := tf.Close(); err != nil {
		_ = os.Remove(tmp)
		return stagedFile{}, fmt.Errorf("close: %w", err)
	}
	f.next = buf.Bytes()
	if rerr == nil && StripRenderStamps(prev) == StripRenderStamps(f.next) {
		_ = os.Remove(tmp)
		return f, nil
	}
	// CreateTemp makes the file 0600; set the intended perm before publishing.
	// http.inc carries bv_secret, so it must not be world-readable.
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return stagedFile{}, fmt.Errorf("chmod: %w", err)
	}
	f.tmp = tmp
	return f, nil
}

// publish moves the rendered file into place and reports whether it replaced
// the live one.  A file that rendered as the live one only has its mode put
// right: a wrong mode is a real difference (http.inc carries bv_secret) that
// identical content must not mask.
func (f stagedFile) publish() (bool, error) {
	if f.tmp == "" {
		if fi, err := os.Stat(f.dst); err == nil && fi.Mode().Perm() != f.perm {
			_ = os.Chmod(f.dst, f.perm)
		}
		return false, nil
	}
	if err := os.Rename(f.tmp, f.dst); err != nil {
		_ = os.Remove(f.tmp)
		return false, fmt.Errorf("rename: %w", err)
	}
	return true, nil
}

// discard drops a rendered file that is not to be published.
func (f stagedFile) discard() {
	if f.tmp != "" {
		_ = os.Remove(f.tmp)
	}
}

// renderToString: same template execute as stageFile, returns the output
// as a string instead of writing it.  Used by RenderSignature.
func renderToString(tmplPath string, data any) (string, error) {
	body, err := fs.ReadFile(templatesFS, tmplPath)
	if err != nil {
		return "", fmt.Errorf("read template %s: %w", tmplPath, err)
	}
	t, err := template.New(tmplPath).Funcs(tmplFuncs).Parse(string(body))
	if err != nil {
		return "", fmt.Errorf("parse template %s: %w", tmplPath, err)
	}
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		return "", fmt.Errorf("exec template %s: %w", tmplPath, err)
	}
	return b.String(), nil
}

// RenderSignature: render all nginx fragments for the given settings and
// return their concatenation.  Two settings snapshots produce identical
// signatures iff the rendered nginx conf would be byte-identical -- so the
// settings-save handler can compare before/after and prompt for a reload
// ONLY when the conf actually changed.  No files are written.
//
// REQUIRES the render to be deterministic: every map iterated into the
// output must be sorted first (= see collectUpstreamPatternsByMode).  The
// volatile GeneratedAt timestamp is blanked here so identical settings match.
func RenderSignature(s settings.Settings, outDir, version string) (string, error) {
	if outDir == "" {
		outDir = s.Nginx.OutputDir
	}
	if outDir == "" {
		outDir = settings.DefaultOutputDir
	}
	data, err := buildRenderData(s, outDir, version)
	if err != nil {
		return "", err
	}
	data.Gateway = gatewayRenderOf(s, outDir)
	data.GeneratedAt = ""
	var sig strings.Builder
	for _, tmpl := range renderedTemplates(data) {
		out, err := renderToString(tmpl, data)
		if err != nil {
			return "", err
		}
		sig.WriteString("\x00" + tmpl + "\x00")
		sig.WriteString(out)
	}
	return sig.String(), nil
}

// renderedTemplates: every template Render writes, in a fixed order.
func renderedTemplates(data renderData) []string {
	tmpls := []string{
		httpTemplate(data),
		"templates/server.inc.tmpl",
		"templates/protect.inc.tmpl",
		"templates/forward-auth-lbtrust.conf.tmpl",
		"templates/upstream.conf.tmpl",
	}
	if data.Gateway.Active {
		for _, gt := range gatewayTemplates {
			tmpls = append(tmpls, gt[1])
		}
	}
	return tmpls
}

// httpTemplate is the template http.inc is rendered from.
func httpTemplate(data renderData) string {
	if data.Inert {
		return "templates/http-inert.conf.tmpl"
	}
	return "templates/http.conf.tmpl"
}

// inertDefinitions reads, from the http.inc a degraded render writes, what an
// inert one keeps: the name of every variable it defines, and the directives a
// site can depend on -- the log formats, by name, and the real_ip block, which
// says whose address $remote_addr is.
func inertDefinitions(d renderData) (vars, keep []string, err error) {
	full, err := renderToString("templates/http.conf.tmpl", d)
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	for _, n := range ParseConf(full) {
		switch n.Words[0] {
		case "map", "geo":
			if v := n.Words[len(n.Words)-1]; !seen[v] {
				seen[v] = true
				vars = append(vars, v)
			}
		case "log_format":
			keep = append(keep, "log_format "+n.Words[1]+" '"+strings.Join(n.Words[2:], "")+"';")
		case "set_real_ip_from", "real_ip_header", "real_ip_recursive":
			keep = append(keep, strings.Join(n.Words, " ")+";")
		}
	}
	return vars, keep, nil
}

// renderMu serialises Render within the process.
var renderMu sync.Mutex

// renderIDOf: the id of the configuration data renders to -- the first 12
// hex digits of a SHA-256 over every file, without the render stamps and
// without the id itself (rendered here with RenderID empty).  Two renders of
// the same configuration get the same id whichever build or process wrote
// them, so a package upgrade that changes nothing keeps the id nginx already
// logs; any change nginx would see changes it.
func renderIDOf(data renderData) (string, error) {
	data.RenderID = ""
	data.GeneratedAt = ""
	// Nor the bypass ranges: the module reads them from bypass-ip.txt at run
	// time, so a change to them is no change for nginx to load (see Render).
	data.BypassIPs = nil
	h := sha256.New()
	for _, tmpl := range renderedTemplates(data) {
		out, err := renderToString(tmpl, data)
		if err != nil {
			return "", err
		}
		_, _ = io.WriteString(h, "\x00"+tmpl+"\x00")
		_, _ = io.WriteString(h, StripRenderStamps([]byte(out)))
	}
	return hex.EncodeToString(h.Sum(nil))[:12], nil
}

// BypassRuntimeFile is the name of the list the module reads at run time
// ($unmask_bypass_ip_rt), in the ban file's directory -- where the module
// looks for it, having no directive of its own to be told.
const BypassRuntimeFile = "bypass-ip.txt"

// BypassRuntimePath: where the module looks for the run-time bypass list,
// given the ban file's path; "" when the ban file names no directory (the
// module then reads none).
func BypassRuntimePath(banFilePath string) string {
	i := strings.LastIndexByte(banFilePath, '/')
	if i < 0 {
		return ""
	}
	return banFilePath[:i+1] + BypassRuntimeFile
}

// LiveOutputDir is the directory the configuration renders into, and nginx is
// set up to read: nginx.output_dir, or the default.  The value is read the
// way the daemon reads it before it hands it to RenderFor, space around it
// dropped, so that the two name one directory.
func LiveOutputDir(s settings.Settings) string {
	if d := strings.TrimSpace(s.Nginx.OutputDir); d != "" {
		return d
	}
	return settings.DefaultOutputDir
}

// IsLiveOutputDir reports whether dir is the directory s renders into
// (LiveOutputDir; "" is that directory, as it is to RenderFor).  A render
// into any other is a preview: it writes that directory and nothing the
// running nginx reads.
func IsLiveOutputDir(s settings.Settings, dir string) bool {
	return dir == "" || sameDir(dir, LiveOutputDir(s))
}

// sameDir reports whether a and b name one directory: as written, made
// absolute and cleaned, or -- for one that exists -- with its symlinks
// followed.
func sameDir(a, b string) bool {
	norm := func(p string) string {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		return filepath.Clean(p)
	}
	return norm(a) == norm(b)
}

// BypassRuntimePathOf: where the module of an nginx that runs s's
// configuration reads the run-time bypass list; "" when it reads none.
func BypassRuntimePathOf(s settings.Settings) string {
	return BypassRuntimePath(trimSpaceAndQuotes(s.Nginx.Honeypot.BanFilePath))
}

// PreviewBypassPath: where a render of s into dir -- a directory other than
// the configuration's own -- leaves its bypass list: beside its other files.
// "" when dir is the directory that holds the ban file: the file of that name
// there is the list the module reads, a preview replaces nothing in use, and
// it writes no list.
func PreviewBypassPath(s settings.Settings, dir string) string {
	if live := BypassRuntimePathOf(s); live != "" && sameDir(dir, filepath.Dir(live)) {
		return ""
	}
	return filepath.Join(dir, BypassRuntimeFile)
}

// bypassRuntimeText is the text of the run-time bypass list: the entries of
// lists, each once, one a line, under a header.  on are the published lists
// among them, by id, and kept the ones that stay although they are turned off,
// whose prefixes it adds (bypass_hold.go).
func bypassRuntimeText(on, kept []string, lists ...[]string) []byte {
	var b strings.Builder
	b.WriteString("# Written by unmask at every render: the addresses and ranges that skip the\n")
	b.WriteString("# challenge, read by nginx's unmask module at run time ($unmask_bypass_ip_rt).\n")
	b.WriteString("# Edits here are lost at the next render; change the settings instead.\n")
	b.WriteString(bypassListsLine)
	for _, id := range append(slices.Clone(on), kept...) {
		b.WriteString(" " + id)
	}
	b.WriteString("\n")
	if len(kept) > 0 {
		b.WriteString("# No longer on, and kept until nginx loads the configuration without them: " + strings.Join(kept, " ") + "\n")
		lists = append(slices.Clone(lists), FlattenBypassPresets(kept))
	}
	seen := map[string]bool{}
	for _, l := range lists {
		for _, e := range l {
			if e == "" || seen[e] {
				continue
			}
			seen[e] = true
			b.WriteString(e + "\n")
		}
	}
	return []byte(b.String())
}

// writeBypassRuntimeFile writes the bypass list -- the rendered geo's own
// entries -- to path, for the module to read at run time: one address or
// range a line, under a header.  Written whole and renamed into place (a
// worker reads one list or the other), only when the text changed, so a
// render that moves nothing does not make every worker read it again.  0644:
// nginx's workers read it, and it holds nothing secret.  An empty path (a
// ban file that names no directory: BypassRuntimePath) writes nothing.
func writeBypassRuntimeFile(path string, text []byte) error {
	if path == "" {
		return nil
	}
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, text) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(path, text, 0o644)
}

// bypassStaticRE: the rendered `geo $unmask_bypass_ip_static`, its body
// between what opens it and what closes it.
var bypassStaticRE = regexp.MustCompile(`(?s)(\ngeo \$unmask_bypass_ip_static \{\n)(.*?)(\n\}\n)`)

// maskBypassStatic blanks the static bypass geo's entries in a rendered
// http.inc, for telling a render that changed only those from one nginx has
// to load.
func maskBypassStatic(conf string) string {
	return bypassStaticRE.ReplaceAllString(conf, "${1}${3}")
}

// renderIDRE finds the id in a rendered http.inc: the rv= of the
// unmask_minimal log format.
var renderIDRE = regexp.MustCompile(`log_format unmask_minimal '[^'\n]* rv=([0-9a-f]{12}) `)

// renderIDMaskRE: the same rv=, with what surrounds the id captured, and the
// variable nginx hands the id to the daemon in ($unmask_render_id).
var renderIDMaskRE = regexp.MustCompile(`(log_format unmask_minimal '[^'\n]* rv=|\nmap "" \$unmask_render_id \{\n    default ")[0-9a-f]{12}([ "])`)

// MaskRenderID blanks the render id in a rendered http.inc, for comparing two
// renders on what they tell nginx.  The id hashes every file, and the files
// name the directory they were written to, so the same configuration
// rendered into another directory -- doctor's dry-run -- carries another id.
func MaskRenderID(conf string) string {
	return renderIDMaskRE.ReplaceAllString(conf, "${1}${2}")
}

// RenderIDOnDisk: the render id the http.inc in dir was written with, and
// when that file was written.  id is "" when the file is missing, unreadable
// or from a build that did not write one.
func RenderIDOnDisk(dir string) (id string, written time.Time) {
	p := filepath.Join(dir, "http.inc")
	fi, err := os.Stat(p)
	if err != nil {
		return "", time.Time{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", time.Time{}
	}
	return renderIDIn(b), fi.ModTime()
}

// renderIDIn: the render id in a rendered http.inc, or "".
func renderIDIn(conf []byte) string {
	if m := renderIDRE.FindSubmatch(conf); m != nil {
		return string(m[1])
	}
	return ""
}

// gatewayRender: the container gateway's vhost name and certificate source,
// resolved from settings.Gateway for the gateway-*.inc templates.  Only
// meaningful when Active; the files are not rendered otherwise.
type gatewayRender struct {
	Active   bool
	TLSNone  bool // no https here (TLS terminated in front): no :443 server at all
	HTTPNone bool // no :80 server: https only
	// The first block, for the 0.1.37 nginx image's single-block template
	// (gateway-server.inc / gateway-tls.inc); a 0.1.38 image renders every
	// block from gateway-vhosts.inc instead.
	ServerName string
	TLSMode    string // "acme" | "files" | "none"
	CertPath   string
	KeyPath    string
	Vhosts     []gatewayVhostRender
	// HostsListed: the hostnames are a list.  :443 has it as its servers'
	// names; for the :80 server (gateway-server.inc) it is HostPatterns, what
	// $host is held against, and HealthChecks, the exemptions of the HTTPS
	// redirect, tell a health check that asks for no name.
	// HostsWait: the list is not held on :80 yet (GatewayListWaits).
	HostsListed  bool
	HostsWait    bool
	Hostnames    string // the list in words, for the container's log
	HostPatterns []string
	HealthChecks []RedirectExemptClause
	// The proxy target (gateway-location.inc), and the trusted proxy ranges
	// with the header they name the visitor in (gateway-proxies.inc:
	// settings > Network's trusted LB / CDN set, the same one trusted for
	// the JA4 header; realIPTrust); empty = the nginx image's own
	// environment.
	Upstream       string
	TrustedProxies []string
	RealIPHeader   string
	// The shared ACME account, rendered when any certificate uses it.
	ACME          bool
	ACMEEmail     string
	ACMEDirectory string
	ACMEVerify    string // "on" | "off"
}

// gatewayVhostRender: one :443 server block.  Reject = a handshake-refusing
// default for hostnames outside the custom list (no certificate needed).
type gatewayVhostRender struct {
	Names    string
	Default  bool
	Reject   bool
	TLSMode  string
	CertPath string
	KeyPath  string
}

// gatewayRenderOf turns hostnames + certificates into server blocks: one
// per certificate that names something the gateway answers for, then the
// default block -- the first certificate for any other hostname (all mode)
// or for the custom names no certificate covers, and a handshake-rejecting
// block for everything else in custom mode.  The :80 server is the image's
// one for every hostname, so there the list is a refusal of its own.
func gatewayRenderOf(s settings.Settings, outDir string) gatewayRender {
	g := s.Gateway
	g.Normalize()
	if !g.Active() {
		return gatewayRender{}
	}
	out := gatewayRender{Active: true, ACMEVerify: "on", Upstream: g.Upstream, HTTPNone: !g.ListenHTTP()}
	out.TrustedProxies, out.RealIPHeader = realIPTrust(EffectiveLBs(s.Nginx))
	if !g.HostnamesAll() {
		out.HostsWait = GatewayListWaits(s)
		out.HostsListed = !out.HostsWait
		out.Hostnames = gatewayHostsInWords(g.HostnameList())
		out.HostPatterns = gatewayHostPatterns(g.HostnameList())
		out.HealthChecks = httpsRedirectExempt(s.Nginx)
	}
	if g.TLSInFront() {
		out.TLSNone = true
		out.TLSMode = "none"
		out.ServerName = "_"
		return out
	}
	tlsOf := func(c settings.GatewayCertificate) (mode, cert, key string) {
		if c.ModeResolved() == settings.GatewayTLSACME {
			return "acme", "", ""
		}
		return "files", c.CertPathResolved(outDir), c.KeyPathResolved(outDir)
	}
	custom := map[string]bool{}
	for _, n := range g.HostnameList() {
		custom[n] = true
	}
	for _, c := range g.Certificates {
		var names []string
		for _, d := range c.DomainList() {
			if g.HostnamesAll() || custom[d] {
				names = append(names, d)
			}
		}
		if len(names) == 0 {
			continue
		}
		mode, cert, key := tlsOf(c)
		out.Vhosts = append(out.Vhosts, gatewayVhostRender{Names: strings.Join(names, " "), TLSMode: mode, CertPath: cert, KeyPath: key})
	}
	if len(g.Certificates) > 0 {
		def := g.Certificates[0]
		mode, cert, key := tlsOf(def)
		if g.HostnamesAll() {
			out.Vhosts = append(out.Vhosts, gatewayVhostRender{Names: "_", Default: true, TLSMode: mode, CertPath: cert, KeyPath: key})
		} else {
			if un := g.Uncovered(); len(un) > 0 {
				out.Vhosts = append(out.Vhosts, gatewayVhostRender{Names: strings.Join(un, " "), TLSMode: mode, CertPath: cert, KeyPath: key})
			}
			out.Vhosts = append(out.Vhosts, gatewayVhostRender{Names: "_", Default: true, Reject: true})
		}
	}
	if len(out.Vhosts) > 0 {
		first := out.Vhosts[0]
		out.ServerName, out.TLSMode, out.CertPath, out.KeyPath = first.Names, first.TLSMode, first.CertPath, first.KeyPath
		if first.Reject {
			out.TLSMode = "files"
		}
	}
	if g.UsesACME() {
		out.ACME = true
		out.ACMEEmail = strings.TrimSpace(g.ACMEEmail)
		out.ACMEDirectory = g.ACMEDirectoryResolved()
		if g.ACMEInsecure {
			out.ACMEVerify = "off"
		}
	}
	return out
}

// gatewayHostPatterns is the hostname list as regular expressions for nginx's
// `if ($host ~ ...)`, each for as many names as fit: nginx reads no word of a
// configuration longer than 4096 bytes.  A name matches what it matches as a
// server_name -- which is what the list is on :443 -- with its wildcards and
// its "~" for an expression.  $host is a name alone, with no port and no dot
// at its end, so that is what is taken of an entry that is more, an address
// copied from the browser among them: config.yml and the container's
// environment can hold one the form refuses.
//
// Not a server_name on :80 as well, nor a map's key: nginx keeps both in
// tables whose size is the configuration's to set, and starts with neither a
// name that does not fit nor, in a map, one that is there twice.  A list that
// nothing read while https was off can hold either.
func gatewayHostPatterns(names []string) []string {
	const (
		longest = 2048 // a pattern of several names
		word    = 4000 // what nginx takes as one word, less the rest of the line
		dnsName = 253  // the longest hostname there is
	)
	var out, alt []string
	size := 0
	flush := func() {
		if len(alt) > 0 {
			out = append(out, "^(?:"+strings.Join(alt, "|")+")$")
		}
		alt, size = nil, 0
	}
	seen := map[string]bool{}
	for _, name := range names {
		expr, isExpr := strings.CutPrefix(name, "~")
		if !isExpr {
			if _, rest, ok := strings.Cut(name, "://"); ok {
				name, _, _ = strings.Cut(rest, "/")
			}
			name = strings.TrimSuffix(hostPortRE.ReplaceAllString(name, ""), ".")
		}
		if seen[name] || strings.Trim(name, ".~") == "" || !isExpr && len(name) > dnsName {
			continue // there already, or the name of nothing
		}
		seen[name] = true
		if isExpr {
			// On its own: one that does not compile, or names a group as
			// another does, is a fault of that line and not of its neighbours.
			if len(nginxQuote(expr)) <= word {
				out = append(out, expr)
			}
			continue
		}
		var p string
		switch {
		case strings.HasPrefix(name, "*."):
			p = ".+" + regexp.QuoteMeta(name[1:])
		case strings.HasPrefix(name, "."):
			p = `(?:.+\.)?` + regexp.QuoteMeta(name[1:])
		case strings.HasSuffix(name, ".*"):
			p = regexp.QuoteMeta(name[:len(name)-1]) + ".+"
		default:
			p = regexp.QuoteMeta(name)
		}
		if size+len(p) > longest {
			flush()
		}
		alt = append(alt, p)
		size += len(p) + 1
	}
	flush()
	return out
}

// hostPortRE: the port at the end of a Host.
var hostPortRE = regexp.MustCompile(`:[0-9]+$`)

// gatewayHostsInWords is the list for a comment of the configuration, which is
// as short as any word of it: nginx does not start with a longer one.
func gatewayHostsInWords(names []string) string {
	const longest = 1000
	var b strings.Builder
	for i, n := range names {
		if b.Len()+len(n) > longest {
			fmt.Fprintf(&b, "and %d more", len(names)-i)
			break
		}
		b.WriteString(n + " ")
	}
	return strings.TrimSpace(b.String())
}

// GatewayHostMatcher tells whether a gateway with this list of hostnames
// answers a request for a host, given as nginx's $host has it (lower case, no
// port, no dot at its end).
func GatewayHostMatcher(names []string) func(host string) bool {
	var list []*regexp.Regexp
	for _, p := range gatewayHostPatterns(names) {
		if re, err := regexp.Compile(p); err == nil {
			list = append(list, re)
		}
	}
	return func(host string) bool {
		return slices.ContainsFunc(list, func(re *regexp.Regexp) bool { return re.MatchString(host) })
	}
}

// gatewayTemplates: output name -> template, in render order.
var gatewayTemplates = [][2]string{
	{"gateway-server.inc", "templates/gateway-server.inc.tmpl"},
	{"gateway-tls.inc", "templates/gateway-tls.inc.tmpl"},
	{"gateway-acme.inc", "templates/gateway-acme.inc.tmpl"},
	{"gateway-vhosts.inc", "templates/gateway-vhosts.inc.tmpl"},
	{"gateway-location.inc", "templates/gateway-location.inc.tmpl"},
	{"gateway-proxies.inc", "templates/gateway-proxies.inc.tmpl"},
}

// renderData: flat struct passed to text/template.
type renderData struct {
	Gateway     gatewayRender
	GeneratedAt string
	Version     string
	OutputDir   string
	// Degraded: the plugin's fail-safe marker (FailsafeMarker) sits in the
	// output dir, so the module is NOT loaded.  The templates then leave out
	// its directives, define the variables the render reads from it as
	// empty maps, and leave out every gate that enforces -- nginx starts,
	// the admin UI is reachable through server.inc's proxy, and protection
	// is off until place-module clears the marker and renders again.  Each
	// file says so in a banner at its top.
	Degraded bool
	// Inert: the marker also says that nginx does not read http.inc, or
	// refuses it (FailsafeInert).  server.inc then carries no directive at
	// all -- everything it names is defined in http.inc -- protect.inc is the
	// inert file the degraded render already writes, and http.inc is
	// templates/http-inert.conf.tmpl: the names of unmask's variables
	// (InertVars) and what else is kept (InertKeep), with nothing nginx could
	// refuse.  A server that includes them starts and serves as if unmask
	// were not installed.
	Inert                 bool
	InertVars             []string
	InertKeep             []string
	BVSecret              string
	BVPowValidSeconds     int // unmask_bv_pow_valid_seconds     (= per-kind seconds)
	BVCaptchaValidSeconds int // unmask_bv_captcha_valid_seconds (= per-kind seconds)
	PowDifficulty         int
	// PowDifficultyHosts: the sites whose own pow_difficulty differs from the
	// default, for the $unmask_pow_difficulty map the module verifies against.
	PowDifficultyHosts []PowDifficultyHost
	// PowValidHosts / CaptchaValidHosts: the sites whose own pass windows
	// differ from the default's, for the $unmask_pow_valid_seconds and
	// $unmask_captcha_valid_seconds maps the module holds a pass to.
	PowValidHosts     []ValidSecondsHost
	CaptchaValidHosts []ValidSecondsHost
	// RenderID: this render's id, logged on every access-log line (rv=) so
	// the daemon can tell whether nginx runs it.  See renderIDOf.  Empty
	// while the id itself is being computed, and in RenderSignature.
	RenderID string
	// Resolved Global-axis actions for the no-match fallback in the
	// final_challenge nginx map.  fall-back ladder is KnownBrowserAction →
	// DefaultAction → "pow_only" (= the same chain handlers.go uses when
	// rendering chMode for the challenge HTML).  Values are exactly the
	// settings enum ("pass" / "pow_only" / "pow_then_captcha" /
	// "captcha_only" / "deny").  nginx side only cares whether they are
	// "pass" or not; the actual chain choice happens admin-side.
	KnownBrowserAction string
	UnknownUAAction    string
	// Monitor mode (challenge.default.observe_only, overridable per site).
	// MonitorMode: some site is in it, so the maps that fold it in are
	// rendered at all -- off, the template is its usual self (zero
	// rendered-config diff on upgrade).  ObserveDefault is the default
	// record's answer; ObservePerHost the site rows that answer differently,
	// keyed the way $host arrives.
	MonitorMode    bool
	ObserveDefault bool
	ObservePerHost []ObserveHostRow
	// Stale-browser tier (Global.StaleBrowserEnabled).  When off, none of
	// these are used and the template emits its original $final_challenge map
	// verbatim (zero rendered-config diff on upgrade).  When on:
	//   StaleBrowserPattern : an nginx regex matching a Chrome/<major>. token
	//                         whose major is >= StaleBrowserLag behind current
	//                         stable (built by staleBrowserPattern()).
	StaleBrowserEnabled bool
	StaleBrowserPattern string
	// HeaderIntegrityEnabled (Global.HeaderIntegrity): fold a header-integrity
	// escalation into $final_challenge.  When off, the maps are not emitted
	// (zero rendered-config diff).  Fires for a Chromium UA over https on h2/h3
	// with no Sec-CH-UA -- clamped to a challenge, keyed after every exemption.
	HeaderIntegrityEnabled bool
	// HeaderIntegrityLBFronted: a trusted LB is configured, so $scheme /
	// $server_protocol describe the LB->nginx hop (TLS-terminated, HTTP/1.1),
	// not the visitor.  The header-integrity map then keys off the LB-forwarded
	// scheme ($unmask_forwarded_proto) and treats any LB-forwarded request as a
	// modern context -- without this the h2/h3 precondition is unsatisfiable
	// behind a TLS-terminating LB and the axis never fires.
	HeaderIntegrityLBFronted bool
	// UATLSEnabled (UATLSActive): fold the UA-TLS consistency tier into
	// $final_challenge -- a Chromium fingerprint under a Firefox / Safari
	// name, or a TLS 1.3 session under a browser version from before TLS 1.3.
	// Off, its maps are not emitted.
	UATLSEnabled bool
	// StaleBrowserCaptchaGrade / HeaderIntegrityCaptchaGrade /
	// UATLSCaptchaGrade: the tier's screen ends in a CAPTCHA, so the pass that
	// keeps a client the tier names out of it is a CAPTCHA-grade one.  Each
	// tier escalates only a would-pass request, and "would pass" used to read
	// $bv_any_valid: a proof-of-work cookie -- which the page the tier serves
	// hands out before its CAPTCHA, and which a client that reads the page
	// mints for itself -- satisfied a screen meant to be the CAPTCHA.  With
	// the flag the tier reads $bv_captcha_valid instead, the grade its own
	// screen mints; a tier whose action is pow_only keeps reading any pass.
	StaleBrowserCaptchaGrade    bool
	HeaderIntegrityCaptchaGrade bool
	UATLSCaptchaGrade           bool
	// TierAsksCaptcha: one of the three is on with a screen that ends in a
	// CAPTCHA.  It asks for that CAPTCHA in its own key, beside the grade maps
	// (GradeCheckedPass), so the word the daemon is given takes both together
	// from a map of its own ($unmask_gate_captcha).
	TierAsksCaptcha bool
	// UATLSReverse: the opt-in reverse check (settings.ua_tls_reverse_check)
	// joins the tier's key.
	UATLSReverse bool
	// ChromiumJA4C: nginxconf.ChromiumJA4C as a regex alternation, the
	// extension hashes a Chromium fingerprint must carry for the family check.
	ChromiumJA4C string
	UpstreamAddr string
	// UpstreamServer: value to write for `server XXX;` in upstream.conf.
	// Switches based on the bind format:
	//   TCP    : "127.0.0.1:9477"
	//   socket : "unix:/run/unmask/http.sock"
	// Determined by looking at server.bind in config.yml.
	UpstreamServer string

	SearchBotPatterns []string // flatten of enabled presets + extras
	// NotifPreviewPatterns: UA patterns of the notification-preview group
	// (Apple push-notification rich-preview fetchers).  Deliberately NOT in
	// SearchBotPatterns: these clients call from residential device IPs with
	// no vendor ranges, so their rescue is a composite -- the UA must be
	// backed by Apple's TLS stack (NotifPreviewJA4Regex against
	// $effective_ja4) or the request goes through the normal challenge flow.
	NotifPreviewPatterns []string
	NotifPreviewJA4Regex string
	// RangeGate: the crawler-list names held to their vendor's published
	// addresses (uagate.go) -- absent from SearchBotPatterns, passed by the
	// maps the template draws from this.  Empty when no gate is in force.
	RangeGate []RangeGateRender
	// RangeVerifiedUACount: crawler UA patterns deliberately absent from
	// SearchBotPatterns because their vendor's IP-range presets carry the
	// rescue (see uarange.go).  Rendered as a conf comment so an operator
	// diffing the conf understands why a Googlebot line is missing.
	RangeVerifiedUACount int
	JA4Verdicts          []JA4VerdictRule
	HoneypotPatterns     []string // OR list of honeypot path patterns (= deprecated; kept while callers migrate)
	// HoneypotPatternsGlobal / HoneypotPatternsPerHost are the per-site
	// render split: one global path map + one map per unique Site + a host
	// dispatcher.  Same four-stage shape as Bypass paths.
	HoneypotPatternsGlobal  []string            // patterns from rules with Site == ""
	HoneypotPatternsPerHost []HoneypotHostMaps  // one entry per unique non-empty Site
	ProtectedPaths          []ProtectedPathRule // protected paths {Pattern, Mode, Site} (= source-of-truth list)
	// ProtectedPathsGlobal / ProtectedPathsPerHost are the rendered split:
	// global rules emit one path -> mode map; per-host rules emit one path
	// map per unique Site plus a host dispatcher (= same pattern as bypass).
	ProtectedPathsGlobal  []ProtectedPathRule     // rules with Site == ""
	ProtectedPathsPerHost []ProtectedPathHostMaps // one entry per unique non-empty Site
	BypassPaths           []BypassPathRule        // whitelist paths {Pattern, Site} (= source-of-truth list)
	// BypassPathsGlobal / BypassPathsPerHost are the rendered split:
	// global rules feed a `map $unmask_path ...` block directly, while per-host
	// rules group by Site and are emitted as separate path-only maps + a host
	// dispatcher map.  Both keep the original Pattern (= `^/api/` form) intact;
	// no anchor stripping needed because no map ever concatenates host + uri.
	BypassPathsGlobal  []string             // patterns from rules with Site == "" (any method)
	BypassPathsPerHost []BypassPathHostMaps // one entry per unique non-empty Site
	// BypassPathsGlobalSafe / BypassPathsPerHostSafe: the rules that pass GET /
	// HEAD / OPTIONS only -- the SafeMethodsOnly presets (global) and the
	// operator's rows set to them (global or per site) -- in maps of their
	// own, ANDed with the method.
	BypassPathsGlobalSafe  []string
	BypassPathsPerHostSafe []BypassPathHostMaps
	// GeoExemptPaths* / AsnExemptPaths*: per-axis path exemptions (RSS/Atom
	// feeds etc.).  Same global + per-host split as bypass paths, but each
	// feeds its own signal ($is_geo_exempt_path / $is_asn_exempt_path), which
	// drops ONLY that axis inside $is_net_challenge (ja4/honeypot/rate still
	// run).  No presets -- operators list their own feed paths.
	GeoExemptPathsGlobal    []string
	GeoExemptPathsPerHost   []BypassPathHostMaps
	AsnExemptPathsGlobal    []string
	AsnExemptPathsPerHost   []BypassPathHostMaps
	ChallengeTargetPatterns []string // OR list of UA patterns for $is_challenge_target
	// OwnPassUAPatterns / OwnStopUAPatterns: the UA filter rows the operator
	// wrote, enabled ones only.  They make $unmask_ua_own_pass, which takes a
	// UA out of the three lists above and below: a name the operator passes on
	// purpose is not stopped by a bundled group it also falls under
	// (python-requests in an in-house tool's name).  Their own stop rows come
	// first.  Nothing is rendered for an install without a pass row.
	OwnPassUAPatterns []string
	OwnStopUAPatterns []string
	// HardDenyActive: any axis on this install can resolve to "deny".  When it
	// cannot -- which is most installs -- none of the deny plumbing is emitted
	// at all, and that is a performance decision, not tidiness.
	//
	// The dispatch is an `if` in the SERVER rewrite phase, so it is read on
	// every request to the vhost, including ones served by locations that do
	// not include protect.inc.  Those locations never read $final_challenge, so
	// today they never evaluate the axis variables either; making them build
	// $unmask_deny_now would newly cost them a $is_search_bot UA-regex sweep
	// per request for a decision that can only ever come out "no".
	//
	// (Where protect.inc IS included the marginal cost is small: $final_challenge
	// is a composite-key map, so nginx already builds every one of those
	// variables to form the key -- the pass cookie short-circuits the DECISION,
	// never the computation -- and map variables are cached per request.  What
	// is left is one extra UA map plus a few short composite-key lookups.)
	HardDenyActive bool
	// HardDenyUAPatterns: the subset of ChallengeTargetPatterns whose resolved
	// action is "deny".  Rendered into $unmask_ua_deny, which server.inc acts on
	// BEFORE the pass cookie -- so a UA the operator denied cannot buy its way
	// past by clearing one challenge.  Empty on every install that denies
	// nothing by UA, which is most of them, and the map is then not emitted at
	// all (no rendered-config diff).
	HardDenyUAPatterns []string
	// HardDenyJA4Patterns: JA4 patterns whose verdict resolves to action=deny
	// (the JA4 tab's default, a preset override, or the row's own).  Emitted as
	// $unmask_ja4_deny and folded into $unmask_axis_deny, so a JA4 deny is a 403
	// like the UA / geo / ASN ones -- it used to be a UI option that reached no
	// deny path on either wire.  The rescues still sit above it
	// ($unmask_deny_unrescued): a search bot or bypassed address is never denied
	// by a fingerprint, which matters because a JA4 is far easier to share
	// between a crawler and a real browser than a UA string is.
	HardDenyJA4Patterns []string
	// GateDenyActive: the Operating mode (PostureDeny: a bucket's action), a
	// trap (HoneypotDenyActive) or the stale-browser tier (StaleBrowserDeny) is
	// set to "deny", so protect.inc refuses (http.inc, "Refusals at the gate").
	// The three are not in the hard deny above, which acts for the whole server.
	// Off, none of it is rendered.
	GateDenyActive   bool
	PostureDeny      bool
	StaleBrowserDeny bool
	// HoneypotDenyAll: every trap denies, and the page asks for no pattern a
	// second time.  Otherwise HoneypotDenyPatterns is what denies on every host,
	// and HoneypotDenyPerHost says that some host has rules of its own that do
	// (HoneypotHostMaps.DenyPatterns).
	HoneypotDenyActive   bool
	HoneypotDenyAll      bool
	HoneypotDenyPatterns []string
	HoneypotDenyPerHost  bool
	// The same of the traps whose chain ends in a CAPTCHA, the source of
	// $unmask_needs_captcha_grade among them ($unmask_hp_captcha).
	// HoneypotCaptchaAll: every trap that does not deny does.
	HoneypotCaptchaActive   bool
	HoneypotCaptchaAll      bool
	HoneypotCaptchaPatterns []string
	HoneypotCaptchaPerHost  bool
	// CaptchaGradeJA4Patterns: the subset of JA4 verdict rows (preset + extra)
	// whose resolved chain ends in a CAPTCHA -- the by-fingerprint source of
	// $unmask_needs_captcha_grade, sibling of HardDenyJA4Patterns above.  Only
	// an explicitly configured chain lands here (a blank resolve falls back to
	// the operating posture, which must not demand the grade).
	CaptchaGradeJA4Patterns []string
	// CaptchaGradeUAPatterns: the subset of challenge-target UAs whose chain
	// ends in a CAPTCHA.  For those, holding SOME pass cookie is not enough --
	// the cookie has to be a CAPTCHA-grade one.  Empty (and the maps then not
	// emitted at all) on an install that puts no UA on a captcha chain.
	CaptchaGradeUAPatterns []string
	// ProtectedNeedsCaptchaGrade: the PROTECTED-PATH axis puts some request on
	// a CAPTCHA-grade requirement (a rule / preset whose mode ends in a
	// CAPTCHA), so a PoW cookie must not satisfy it.
	ProtectedNeedsCaptchaGrade bool
	// CommunityBansNeedsCaptchaGrade: same, for a community-feed hit whose
	// action ends in a CAPTCHA.
	CommunityBansNeedsCaptchaGrade bool
	// GlobalNeedsCaptchaGrade: the global posture -- the known-browser or the
	// unknown-UA bucket's chain -- ends in a CAPTCHA, so a PoW cookie must not
	// satisfy it on a request the posture decided ($unmask_global_captcha;
	// the key stands down where another axis decided and serves its own
	// chain).
	GlobalNeedsCaptchaGrade bool
	// CommunityBansDeny: the community-feed action is "deny", so a hit is a
	// hard block ($unmask_axis_deny) rather than a challenge.
	CommunityBansDeny bool
	// GradeCheckedPass: ANY of the grade sources above is live, so the
	// grade maps must be emitted and $final_challenge must consult
	// $bv_pass_ok instead of the plain $bv_any_valid.  One field rather than an
	// or-chain in the template: every source added to the chain and missed in
	// one of its two use sites silently downgrades every request on the
	// install back to "any cookie will do".
	GradeCheckedPass    bool
	HTTPSRedirect       bool                   // true -> emit an HTTP->HTTPS 301 at the top of server.inc
	HTTPSRedirectExempt []RedirectExemptClause // rewrite-phase `break`s emitted before the 301 (ACME path + LB-health UA presets + custom rules)

	BypassIPs []string // whitelist that lets challenge / rate_limit pass through (= IP or CIDR)
	// PassingLists: the published lists whose ranges are among BypassIPs, by
	// id (EffectiveBypassIPPresets).  No template reads it; the run-time list
	// names them in its header (bypass_hold.go).
	PassingLists []string
	// StoppedCrawlers: the crawlers the UA filter stops at addresses BypassIPs
	// lets through (stoppedCrawlerRender).  Nil when there is none, and the
	// template then draws the bypass as it always was.
	StoppedCrawlers *StoppedCrawlerRender
	// StatsExcludeIPs: IP/CIDR list dropped entirely from statistics (= own
	// monitoring tools etc.).  Rendered into the $is_bypass_ip geo (so they
	// skip the challenge) and into a dedicated $unmask_stats_excluded geo that
	// gates the unmask_minimal access_log via `if=`.
	StatsExcludeIPs []string
	BanFilePath     string // ban list file watched by the unmask module (= "" disables it)

	NginxLogEnabled bool
	NginxLogSocket  string

	// AIServices: the AI services an access-log line names as the sender of
	// a visitor (ai=), by the host of the Referer or by utm_source.
	AIServices []aiagents.Service

	// Admin / metrics IP allowlists are NOT rendered into nginx config: both
	// are enforced at the admin HTTP layer (AdminIPAllowMiddleware /
	// handlers.Metrics).  They used to be copied into this struct anyway,
	// which no template ever read — removed so the data flow matches reality.

	LBIPRanges []LBIPRange // per-vendor LB IP range presets (= expand as geo $unmask_lb_<id>)
	// TrustedLBRealIP: emit set_real_ip_from for the set's ranges and the
	// real_ip_header they name the visitor in (settings > Network,
	// trusted_lb_realip; realIPTrust), unless something else in nginx's
	// http{} declares a real_ip_header (a second one is a fatal duplicate;
	// see realIPEmission).
	TrustedLBRealIP bool
	RealIPFrom      []string
	RealIPHeader    string

	// RateZones: derived from settings.RateLimit.  Render limit_req_zone into http {}.
	// [0] is the default zone (= when there's no name, use "unmask_rate").
	RateZones []RateZoneRender
	// RatePathZones: path-pattern zones applied with a path-conditional key in
	// protect.inc (= no shadow location).  See RatePathZoneRender.
	RatePathZones []RatePathZoneRender
	// RateSites: the keys of the map behind $unmask_rate_site (rateSites).
	RateSites []string
	// DefaultRateZone: name + burst used for limit_req zone= in protect.inc.tmpl.
	DefaultRateZoneName  string
	DefaultRateZoneBurst int
	// ComposeMode: true when the host nginx supports limit_req_dry_run (>= 1.17.6),
	// resolved by ComposeCapable (nginx.rate_compose_mode override + the startup
	// probe).  Switches protect.inc to the unified flow -- limit_req runs in
	// dry-run and the plugin's ACCESS-phase handler composes the rate + captcha
	// decision, so a deny zone can win over the protected captcha (which the
	// REWRITE-phase gate would otherwise pre-empt).  Off -> the classic
	// error_page-429 + rewrite flow (the only valid flow on nginx < 1.17.1, where
	// limit_req_dry_run would fail `nginx -t`).
	ComposeMode bool
	// ProxyCache: the host's nginx has its HTTP cache, which server.inc turns
	// off in unmask's own locations.  One built without it refuses the line.
	ProxyCache bool
	// AccessModule, AuthBasicModule and LimitConnModule: the host's nginx knows
	// allow, auth_basic and limit_conn, which the detour's locations answer for
	// themselves (server.inc).  One built without them refuses the lines.
	AccessModule, AuthBasicModule, LimitConnModule bool
	// CookieFlags: the host's nginx has proxy_cookie_flags, which server.inc
	// turns off next to the site's other words on cookies.
	CookieFlags bool

	// AuthRequest: the host's nginx has auth_request, which server.inc turns
	// off for the challenge (withAuthRequest).
	AuthRequest bool
	// DaemonDownTest: what server.inc's @unmask_daemon_down tells a daemon
	// that is down by -- DaemonDownByConnect, DaemonDownByBytes or
	// DaemonDownByStatus, resolved from the host nginx's version
	// (DaemonDownTest).
	DaemonDownTest string
	// RateLimitKeyExpr: nginx variable expression for the limit_req zone key.
	//   "ip"     -> "$unmask_client_net"
	//   "ja4"    -> "$effective_ja4"
	//   "ip+ja4" -> "$unmask_client_ja4" (the two, joined by a map)
	// Empty Key falls back to "ip" (= the default).  $unmask_client_net is the
	// plugin-provided client IP folded to a network granularity (IPv4 = /32,
	// IPv6 = /64) so a v6 client can't multiply its budget by rotating privacy
	// addresses within its /64; the plugin sets it.
	RateLimitKeyExpr string
	// RateKeyVariants: extra $rate_limit_key_<suffix> (and _deny_<suffix>) maps
	// for zones whose per-zone key kind differs from the install-wide one.
	// Empty for configs that never override -- their rendered output is
	// byte-identical to before per-zone keys existed.
	RateKeyVariants []RateKeyVariantRender
	// RatePlainZones: no-path zones protect.inc must APPLY (limit_req) in
	// addition to declaring.  Historically no-path custom zones were declared
	// only -- an operator was expected to hand-place the limit_req -- so a
	// zone could be configured and never enforced.  Now the render applies
	// them.  Includes the built-in JA4 companion when enabled.
	RatePlainZones []RatePlainZoneRender
	// ReuseZone: the pass-cookie reuse cap (settings.rate_limit.reuse), nil
	// while it is off or held by the upgrade review.  Its own block rather than a RateZones entry: every
	// other key drops a request with a valid _bv, and this one keeps ONLY
	// those.  See ReuseZoneRender.
	ReuseZone *ReuseZoneRender
	// NamedRescueZone: the name-only crawler budget (settings.search_bots
	// .name_only_rate_per_min).  http.inc declares a zone keyed on the client
	// address of a request passed on a crawler's name alone (no pass cookie,
	// no bypass); protect.inc applies it through RatePlainZones.  nil when the
	// operator turned the budget off.
	NamedRescueZone *NamedRescueZoneRender

	// GeoCIDRs: pre-rendered "  <cidr> <ISO>;\n" lines for every IP range
	// resolving to one of the operator-registered Geo rule countries.
	// Embedded into a `geo $remote_addr $unmask_country { ... }` block in
	// http.inc so the native nginx plugin path picks up country without
	// needing libmaxminddb.  $remote_addr (not $binary_remote_addr) is used
	// so real_ip rewrites (= set_real_ip_from + X-Forwarded-For) apply.
	// Empty when no Geo rules exist or the mmdb is missing — the geo block
	// then degrades to default "" and the action map's default "skip"
	// carries the request through unchanged.
	GeoCIDRs string
	// BindKeyCIDRs: pre-rendered `    <prefix> "<prefix>";` lines for every
	// published relay egress range (relay.Active), for the
	// `geo $remote_addr $unmask_bind_key` block in http.inc: inside such a
	// range a pass cookie is bound to the range rather than to the address
	// the relay happened to use for the request.  Empty without a relay list.
	BindKeyCIDRs string
	// GeoRules: pre-resolved per-country actions for the $unmask_geo_action
	// map.  One entry per rule.Enabled.  Action falls back to ResolvedDefault
	// when the rule's own Action is empty.
	GeoRules []GeoRuleRender
	// GeoDefaultAction: action applied to countries NOT in GeoRules (= the
	// long-tail of unlisted countries).  Mirrors settings.Geo.DefaultAction.
	GeoDefaultAction string

	// AsnCIDRs / AsnRules / AsnDefaultAction: the by-network sibling of the
	// Geo* fields above.  Native mode gets a `geo $remote_addr $unmask_asn`
	// block (only the CIDRs of the operator's targeted ASNs, walked from the
	// ASN mmdb) + a `map $unmask_asn $unmask_asn_action` block.  Empty when no
	// ASN rules exist or the ASN mmdb is missing -- the axis then no-ops.
	AsnCIDRs         string
	AsnRules         []AsnRuleRender
	AsnDefaultAction string
	// CustomRulesReadASN: a custom rule has an AS number among its conditions,
	// and http.inc defines $unmask_cr_asn, whose body CustomRuleASNCIDRs is:
	// the networks of the numbers the rules name, and of no others.
	CustomRulesReadASN bool
	CustomRuleASNCIDRs string
	// CustomRulesReadHosting, CustomRuleHostingCIDRs: the same for hosting
	// companies and $unmask_cr_hosting, whose values are the companies' ids.
	CustomRulesReadHosting bool
	CustomRuleHostingCIDRs string
	// PreviewVerify: the link-preview fetchers the country and ASN axes leave
	// alone when the fetcher's name and the calling network agree
	// (previewverify.go).  Nil when the check is inert; the template then
	// renders $unmask_preview_verified as the constant 0.
	PreviewVerify *PreviewVerifyRender
	// GeoRateZones: one limit_req zone per RatePerMin>0 country rule (the
	// by-country twin of AsnRateZones; keyed on $unmask_country).
	GeoRateZones []GeoRateZoneRender
	// AsnRateZones: one limit_req zone per RatePerMin>0 ASN rule.  Each throttles
	// the rule's networks to N req/min (counter keyed per AS number, via a geo
	// block over ipgeo.ASNRateCIDRs), with verified crawlers / bypass IPs exempt
	// (SEO safety).  Empty when no rate rule / ASN mmdb.
	AsnRateZones []AsnRateZoneRender
	// CustomRules: the operator's own rules as the conf draws them, in order
	// (CustomRuleRender); CustomRuleRateZones: the throttling ones, each a
	// limit_req zone keyed on the client address while the rule matches.
	CustomRules         []CustomRuleRender
	CustomRuleRateZones []CustomRuleRateZoneRender
	// CustomRuleFirstPick: what $unmask_cr_id reads -- the first rule's pick
	// variable, or "" when there are no rules (a literal here, so the
	// undefined-variable scan does not see a name that only exists when a
	// rule does).  CustomRuleFirstBypassed: the same for a bypassed path.
	CustomRuleFirstPick     string
	CustomRuleFirstBypassed string

	// CommunityBans: the unmask.sh community feed (= submit + pull from the
	// distribution-side install).  Include the 3 map snippets only when
	// CommunityBansSubscribe is true.  MapDir is the base directory of the
	// include (= communitybans.WriteMapFiles output destination).
	CommunityBansSubscribe bool
	CommunityBansMapDir    string
	// CommunityBansMapHashBucket/Max: emit map_hash_bucket_size / map_hash_max_size
	// at the top of http.inc.  nginx's default bucket (64 bytes) holds keys up to
	// 46 bytes, and a longer key anywhere -- a community-bans ip:ja4 key (44-76),
	// a long host name in a per-site map, a long exact path -- makes nginx refuse
	// the configuration; a large feed also exceeds the default
	// map_hash_max_size (2048).  The bucket is set whenever it is known to be
	// safe (the host's files neither set it nor open a map before http.inc),
	// the max with fetch_apply; never when the host's files set the directive
	// (a duplicate is a fatal `nginx -t` error).  See hostMapHash.
	CommunityBansMapHashBucket bool
	CommunityBansMapHashMax    bool

	// EmitVariablesHash: emit variables_hash_max_size / _bucket_size at the top
	// of http.inc.  unmask's many maps (rate-limit / per-site / challenge axes)
	// push nginx's variables hash past its 1024 default, so nginx warns "could
	// not build optimal variables_hash" on every reload.  Unlike map_hash these
	// are not tied to a preceding map block, so it is emitted whenever the host
	// nginx.conf does not already declare one (a duplicate is a fatal error).
	EmitVariablesHash bool

	// WebBotAuthEnabled mirrors settings.Nginx.WebBotAuthActive() (= the advanced
	// master switch AND WebBotAuth.Enabled), on an nginx that can read the
	// detour (DetoursReadable).  The signed-agent
	// branch in server.inc (= the RFC 9421 / Web Bot Auth detect + auth_request
	// + try_files machinery) is rendered ONLY when this is true.  With WBA
	// disabled (the default) the whole branch is omitted, so a request that
	// merely carries a Signature-Input header is never re-routed through the
	// signed-route: it stays on the normal native flow and a proxied path like
	// /rss/ is served by its own location instead of the signed-route's
	// try_files (which =404s a proxied URI that has no file on disk).
	WebBotAuthEnabled bool

	// PrivacyPassEnabled mirrors settings.Nginx.PrivacyPassActive() (= the
	// advanced master switch AND PrivacyPass.Enabled), under the same
	// condition.  The PAT
	// detour/verify machinery in server.inc + the gate maps in http.inc are
	// rendered ONLY when this is true.  With it disabled the whole branch is
	// omitted, so a request carrying an "Authorization: PrivateToken" stays on
	// the normal native flow (the admin still emits the WWW-Authenticate
	// challenge from ServeChallenge, but no native pre-content verify happens).
	PrivacyPassEnabled bool

	// mapHashWarning: non-empty when the host nginx.conf already declares a
	// map_hash_bucket_size too small for the community-bans maps, or could not be
	// read to check.  Logged by Render only -- RenderSignature must stay
	// side-effect free.  Unexported so the template can't reference it.
	mapHashWarning string
	// siteWarning: per-site rows left out of the host maps because their
	// Site cannot key one (settings.ValidSiteHost); logged like the above.
	siteWarning string
	// restWarnings: the country filter and the ASN filter left out for want of
	// a database (RestingAxes); logged like the above.
	restWarnings []string
	// AtRest: the same for the head of http.inc (restNote).
	AtRest []string
}

// RateZoneRender: zone values used to generate the nginx config.  KeyVar is
// the limit_req_zone key variable: "$rate_limit_key" for the default zone, one
// per kind for the default card's other rows, and "$rl_<zone>_key" for a named
// zone, whatever the zone counts and on whichever paths.
//
// A zone keeps its key variable for good: nginx refuses to reload a zone whose
// variable changed (`limit_req "api" uses the "$b" key while previously it used
// the "$a" key`), and with it the whole configuration.  `nginx -t` knows
// nothing of the zones in use and passes, `nginx -s reload` says nothing and
// exits 0, and every setting saved after that waited for a restart as well.
// What a zone counts is in the variable's map, which a reload may change.
type RateZoneRender struct {
	Name           string
	RequestsPerMin int
	Burst          int
	KeyVar         string
	Size           string
}

// rateZoneSize is the memory of every zone but the named ones, which take
// namedZoneSize.  Until 0.1.63 a named zone's key variable went by what the
// zone counted; a zone of another size is a new zone to nginx, and is the one
// thing that lets the reload of the upgrade take the new variable.
const (
	rateZoneSize  = "10m"
	namedZoneSize = "11m"
)

// zoneVarName is what stands for a named zone in its variables' names.  nginx
// reads a variable's name without regard to case and a zone's with it: the
// zones "api" and "API" had one pair of maps between them, and the first was
// not counted.  A name that is not a plain lower-case one carries a digest of
// how it is written.
func zoneVarName(zone string) string {
	plain := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			return r
		case r >= 'A' && r <= 'Z':
			return r - 'A' + 'a'
		}
		return '_'
	}, zone)
	if plain == zone {
		return zone
	}
	sum := sha256.Sum256([]byte(zone))
	return plain + "_" + hex.EncodeToString(sum[:4])
}

// zoneNames is the name each of zones is rendered under, "" for one that is
// not.  A zone with a site has the site's fragment in front of its own name
// (hostToNginxVarSegment).  Of "api" on "a-b.example" and "api" on
// "a.b.example", which come out the same, the later one gets a number.  Any
// other keeps its name, which a vhost may have in a limit_req of its own.
func zoneNames(zones []settings.RateZone, defaultName string) []string {
	names, taken := make([]string, len(zones)), map[string]bool{defaultName: true}
	seen, second := map[[2]string]bool{}, []int{}
	for i, z := range zones {
		zone := [2]string{strings.TrimSpace(z.Site), strings.TrimSpace(z.Name)}
		if z.Disabled || zone[1] == "" || seen[zone] {
			continue
		}
		seen[zone] = true
		name := zone[1]
		if zone[0] != "" {
			name = hostToNginxVarSegment(zone[0]) + "__" + name
		}
		if !taken[name] {
			names[i], taken[name] = name, true
		} else if zone[0] != "" {
			second = append(second, i)
		}
	}
	for _, i := range second {
		site, name := hostToNginxVarSegment(strings.TrimSpace(zones[i].Site)), strings.TrimSpace(zones[i].Name)
		for n := 2; names[i] == ""; n++ {
			if numbered := fmt.Sprintf("%s_%d__%s", site, n, name); !taken[numbered] {
				names[i], taken[numbered] = numbered, true
			}
		}
	}
	return names
}

// withAuthRequest asks the nginx on PATH; a test answers for its own.
var withAuthRequest = nginxpath.WithAuthRequest

// rateKeyExpr / rateKeySuffix: the nginx counter expression and the map-name
// suffix for one rate-limit key kind.  Suffix has no "+" (nginx var names).
func rateKeyExpr(kind string) string {
	switch kind {
	case settings.RateLimitKeyJA4:
		return "$effective_ja4"
	case settings.RateLimitKeyIPAndJA4:
		return "$unmask_client_ja4"
	default:
		return "$unmask_client_net"
	}
}

func rateKeySuffix(kind string) string {
	switch kind {
	case settings.RateLimitKeyJA4:
		return "ja4"
	case settings.RateLimitKeyIPAndJA4:
		return "ipja4"
	default:
		return "ip"
	}
}

// RatePlainZoneRender: an all-paths zone protect.inc applies next to the
// default (its key map already carries every exemption, so the limit simply
// counts everywhere protect.inc is included).
type RatePlainZoneRender struct {
	ZoneName string
	Burst    int
	Label    string // comment label: "zone" for operator rows, "JA4 companion" for the built-in
	// KeyVar / BaseKey: for an operator's zone, its own key variable and the
	// smart key the variable's map hands on (RateZoneRender says why it has
	// one).  "" for the built-in zones, whose variables are fixed already.
	KeyVar  string
	BaseKey string
	ZoneSite
}

// ZoneSite is the site an operator's zone is limited to.  The zone's key goes
// through a map on $unmask_rate_site then (renderData.RateSites), and is ""
// for a request to another site, which nginx neither counts nor limits.
type ZoneSite struct {
	Site string // the row's, for a comment; "" = every site
	// SiteKey is Site as the key of that map: an expression where the name is
	// longer than a key may be (regexHostKeys), "" where it cannot be one
	// (dropUnkeyableSites).  The zone stays, a hand-written limit_req may
	// name it, and counts nothing.
	SiteKey string
}

func zoneSite(z settings.RateZone) ZoneSite {
	site := settings.SiteName(z.Site)
	if site == "" {
		site = z.Site // names nothing, and is not every site
	}
	site = OneLine(site)
	return ZoneSite{Site: site, SiteKey: site}
}

// rateSites lists the hosts the settings name as sites of their own, for the
// map that says which site a request counts for: the zones' and, where the
// operator declares the sites, those.  nil when no zone has one.
func rateSites(d *renderData, declared map[string]bool) []string {
	set := map[string]bool{}
	for _, z := range zoneSites(d) {
		if z.SiteKey != "" {
			set[z.SiteKey] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	for site := range declared {
		if site = settings.SiteName(site); settings.ValidSiteHost(site) {
			set[site] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// NamedRescueZoneRender: the name-only crawler budget zone.  Name is the zone,
// RequestsPerMin the budget (the burst equals it: one minute's worth), KeyExpr
// the counted expression (the client address).
type NamedRescueZoneRender struct {
	Name           string
	RequestsPerMin int
	KeyExpr        string
}

// ReuseZoneRender: the pass-cookie reuse cap.  http.inc declares a zone keyed
// on $rate_limit_key_reuse -- the client address for a request carrying a
// valid _bv other than a solved CAPTCHA, "" otherwise (and for search bots /
// bypass IPs / bypass paths) -- at RequestsPerMin (the per-day budget, rounded
// up to a whole number a minute); protect.inc applies it with Burst.  Over it,
// the request takes the rate route like any zone, and the daemon tells this
// cap apart by the valid _bv (ServeChallengeOrJSON).
type ReuseZoneRender struct {
	Name           string
	RequestsPerMin int
	Burst          int
	KeyExpr        string
	// CaptchaRequestsPerMin / CaptchaBurst: the budget a solved CAPTCHA's
	// holder draws on, reuseCaptchaFactor times the cap (zone "<Name>_captcha").
	CaptchaRequestsPerMin int
	CaptchaBurst          int
	// PassCap: whether the per-pass tier renders (zone "<Name>_pass", keyed
	// on $unmask_bv_id -- the pass that verified, not the address it came
	// from), with PassBurst requests for one pass refilling at
	// PassRequestsPerMin: the operator's figure, and that figure over its
	// window's minutes.  False while the upgrade review holds the tier
	// (ReusePassActive): the address tiers above render on their own then.
	PassCap            bool
	PassRequestsPerMin int
	PassBurst          int
}

// reuseCaptchaFactor: a solved CAPTCHA's budget, as a multiple of the reuse
// cap.  Not counting it at all was the cap's own way out, and the right one
// for a person behind a busy address -- but a client that answers the
// built-in CAPTCHA by script earned fourteen days of unmetered requests per
// address for one answer.  Five times the cap keeps an office proxy or a
// carrier NAT from meeting the CAPTCHA again in a day.
const reuseCaptchaFactor = 5

// reuseCaptchaRatePerMin: the refill of the solved CAPTCHA's address zone,
// reuseCaptchaFactor times the cap's.
func reuseCaptchaRatePerMin(ru settings.ReuseLimitConfig) int {
	return ru.RatePerMin() * reuseCaptchaFactor
}

// ReuseRetryAfter: the Retry-After the reuse cap's answers carry, in seconds
// -- when a request from a holder over the cap next gets through.  nginx
// turns away what is over a zone without counting it, and lets one request
// in each time the zone refills one, every 60/rate seconds, so the answer is
// the slowest refill among the zones that count this pass: the address zone
// (for a solved CAPTCHA, its own five-fold one), and the per-pass zone while
// that tier is in force.  The answers carried the challenge's fixed ten
// minutes before, and a page that honours Retry-After -- a search box whose
// suggestions met the cap -- waited all of it out for a budget that refills
// in seconds.
func ReuseRetryAfter(s settings.Settings, solvedCaptcha bool) int {
	ru := s.RateLimit.Reuse
	rate := ru.RatePerMin()
	if solvedCaptcha {
		rate = reuseCaptchaRatePerMin(ru)
	}
	secs := refillSeconds(rate)
	if ReusePassActive(s) {
		secs = max(secs, refillSeconds(ru.PassRatePerMin()))
	}
	return secs
}

// refillSeconds: how long a limit_req zone refilling rate requests a minute
// takes to let one more in, rounded up to a whole second.
func refillSeconds(rate int) int {
	rate = max(rate, 1)
	return (60 + rate - 1) / rate
}

// PowDifficultyHost: one row of the $unmask_pow_difficulty map.
type PowDifficultyHost struct {
	Host       string
	Difficulty int
}

// powDifficultyHosts lists the sites whose resolved PoW difficulty differs
// from the default's, as the hosts they are keyed by.  The challenge page
// already served each site its own number (Challenge.Resolve); the module
// verified every cookie against the directive's, so a site set below the
// default produced a PoW the verifier rejected, and its visitors looped.
func powDifficultyHosts(s settings.Settings) []PowDifficultyHost {
	def := s.Challenge.Default.ResolvedPowDifficulty()
	var out []PowDifficultyHost
	for site, v := range s.Challenge.Sites {
		if v.Disabled || site == "" || site == "default" {
			continue
		}
		if d := s.Challenge.Resolve(site).ResolvedPowDifficulty(); d != def {
			out = append(out, PowDifficultyHost{Host: site, Difficulty: d})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// ValidSecondsHost: one row of the $unmask_pow_valid_seconds or the
// $unmask_captcha_valid_seconds map.
type ValidSecondsHost struct {
	Host    string
	Seconds int
}

// passWindowHosts lists the sites whose resolved pass windows differ from
// the default's, as the hosts they are keyed by: the proof-of-work window's
// rows and the CAPTCHA window's.  The daemon holds a pass to the window of
// the site it is presented on (Challenge.Resolve); the module knew the
// default's alone, so a site set to an hour kept its passes at nginx for the
// default's seven or fourteen days -- and one set longer than the default
// lost them there early, with the daemon still counting them good.
func passWindowHosts(s settings.Settings) (pow, captcha []ValidSecondsHost) {
	defPow := s.Challenge.Default.PowCookieValidSecondsResolved()
	defCaptcha := s.Challenge.Default.CaptchaCookieValidSecondsResolved()
	for site, v := range s.Challenge.Sites {
		if v.Disabled || site == "" || site == "default" {
			continue
		}
		r := s.Challenge.Resolve(site)
		if n := r.PowCookieValidSecondsResolved(); n != defPow {
			pow = append(pow, ValidSecondsHost{Host: site, Seconds: n})
		}
		if n := r.CaptchaCookieValidSecondsResolved(); n != defCaptcha {
			captcha = append(captcha, ValidSecondsHost{Host: site, Seconds: n})
		}
	}
	sort.Slice(pow, func(i, j int) bool { return pow[i].Host < pow[j].Host })
	sort.Slice(captcha, func(i, j int) bool { return captcha[i].Host < captcha[j].Host })
	return pow, captcha
}

// RateKeyVariantRender: one $rate_limit_key_<suffix> map (per-zone key kinds).
// Deny=true renders the $rate_limit_key_deny_<suffix> twin (no _bv exemption).
type RateKeyVariantRender struct {
	Suffix string // "ip" / "ja4" / "ipja4"
	Expr   string // the counter expression for this kind
	Deny   bool
}

// RatePathZoneRender: a rate-limit zone restricted to specific path patterns.
// Instead of a dedicated nginx location (which, being more specific, would
// shadow the operator's protect.inc and silently disable the challenge /
// honeypot / ban / geo protections for that path), the zone is applied with a
// path-conditional key: $rl_<zone>_key resolves to the normal IP key when the
// request URI matches one of Patterns, else "" (= nginx skips limiting).  The
// limit_req sits in protect.inc next to the default zone, so a rate-limited
// path keeps every other protection -- the two features compose in one
// location.  MatchVar / KeyVar name the two maps emitted in http.inc.
// A named zone without paths has the same key variable, from BaseKey alone
// (RatePlainZoneRender).
type RatePathZoneRender struct {
	ZoneName string
	Burst    int
	MatchVar string // $rl_<zone>_match  (= "1" when $request_uri matches)
	KeyVar   string // $rl_<zone>_key    (= IP key when matched, else "")
	BaseKey  string // smart key fed in on match: $rate_limit_key, or
	// $rate_limit_key_deny for a "deny" zone (counts _bv holders)
	Patterns []string // regex-escaped literal path prefixes (anchored as ~^<pattern>)
	ZoneSite
}

// HereVar is the key of a zone with a site before the site is asked: what
// KeyVar's map on the site hands on for a request to it.  Asked in this order a
// request to another site pays one lookup of its name, and none of the zone's
// expressions.
func (z RatePathZoneRender) HereVar() string {
	return strings.TrimSuffix(z.KeyVar, "_key") + "_here"
}

// actionEndsInCaptcha reports whether clearing a rule with this action mints a
// CAPTCHA-grade cookie -- the same question grade_gate.go's chainEndsInCaptcha
// answers for served chains, asked of geo/ASN rule actions at render time so
// the grade block (and its $unmask_geo_captcha / $unmask_asn_captcha inputs)
// is emitted whenever some network rule will demand the grade.
func actionEndsInCaptcha(action string) bool {
	return action == settings.RateChallengeCaptchaOnly ||
		action == settings.RateChallengePoWThenCaptcha
}

// GeoRuleRender: one entry of the $unmask_geo_action map.
type GeoRuleRender struct {
	Country string // ISO 3166-1 alpha-2 uppercase
	Action  string // resolved action (= rule.Action || geo.DefaultAction)
}

// AsnRuleRender: one entry of the $unmask_asn_action map.  Key is the token
// the geo block writes for a matching CIDR ("AS<n>" or "org:<pattern>").
type AsnRuleRender struct {
	Key    string // map key ("AS16509" / "org:microsoft")
	Action string // resolved action (= rule.Action || asn.DefaultAction)
}

// asnThrottle is an entry of the ASN walk that has a rate: the key its
// networks get there, and the rate.
type asnThrottle struct {
	key    string
	perMin int
}

// AsnRateZoneRender: one native rate zone for a RatePerMin>0 ASN rule.  GeoBody
// is the "<CIDR> <ASN>;" block from ipgeo.ASNRateCIDRs, written into a
// `geo $remote_addr <RawVar>` so the counter is per AS number; <KeyVar> is
// RawVar for the requests the rule is about: not for verified crawlers and
// bypass IPs, which are never throttled, nor on a bypassed path or one the ASN
// filter exempts.
type AsnRateZoneRender struct {
	ZoneName       string // asnrate_<i>
	RequestsPerMin int
	Burst          int
	RawVar         string // $asnrate_<i>_raw : the network's ASN, else ""
	KeyVar         string // $asnrate_<i>_key : RawVar minus the exemptions
	GeoBody        string // rendered "<CIDR> <ASN>;" lines
}

// CustomRuleRender: one custom rule as http.inc draws it.  Each condition
// line becomes a map to 0/1 on its own variable ({{Var}}_c1, _c2 and on);
// Keys joins those variables and Match is the all-ones value, so one more map
// ANDs them into {{Var}}.  The rules are then chained first-match through
// {{Var}}_pick: a rule's pick is its id when it matched, else the next rule's
// pick (Next), the last falling to "".
type CustomRuleRender struct {
	ID         string
	Var        string
	Next       string // the next rule's pick variable, or "" for the last
	Conds      []CustomCondRender
	Action     string // the action map entry; "" for monitor
	RateAction string // over the rule's rate limit: "" = the rate limit's own mode
	Keys       string
	Match      string
	// Bypassed: the rule is one of a bypassed path too: it has a condition on
	// the path, and something to say there.  Written for an API whose clients
	// cannot solve a challenge, its rate limit is the one such a path can have.
	// Its answer on a match does nothing there, and a rule with nothing else
	// takes no request from the ones below it.  These are chained first-match
	// as well, through {{Var}}_bp and BypassedNext.
	Bypassed     bool
	BypassedNext string
}

// CustomCondRender: one condition line as a 0/1 map (or geo block, for
// addresses) over its nginx source variable; Entries are the map's keys,
// quoted as nginx expects.
type CustomCondRender struct {
	Var     string
	Geo     bool
	Source  string
	Entries []string
}

// CustomRuleRateZoneRender: a throttling rule's limit_req zone.  The key is
// the client address while the rule is the one whose limit the request is under
// ($unmask_cr_rate_id: the one that decides, or on a bypassed path the first of
// those that are Bypassed), "" otherwise, and for a verified crawler and a
// bypass address.  Until 0.1.65 it went by the rule's own conditions, whatever
// rule stood above it: a partner's 600 a minute on top of 60 for everybody
// abroad was 60 for the partner as well.
type CustomRuleRateZoneRender struct {
	ID             string
	KeyVar         string
	ZoneName       string
	RequestsPerMin int
	Burst          int
}

// nginxQuote makes a value safe inside a double-quoted nginx map key.
//
// nginx's config reader treats a backslash inside quotes as an escape: `\"`
// is a literal quote, `\\` a literal backslash, and any other pair is kept
// as written.  So the backslash has to be doubled BEFORE the quote is
// escaped.  Escaping the quote alone turned a pattern ending in `\"` (a
// literal quote in RE2, which the form's regex check accepts) into `\\"`:
// nginx read `\\` as one backslash and the `"` closed the key, and whatever
// followed in the pattern was parsed as directives, in a file nginx loads as
// root.  Control characters are dropped rather than escaped; a key has no
// use for them.
func nginxQuote(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
	v = strings.ReplaceAll(v, `\`, `\\`)
	return strings.ReplaceAll(v, `"`, `\"`)
}

// nginxWord is v as one argument of a directive: as it is, or in quotes where
// nginx would read more than one word of it -- a directory with a space in it.
func nginxWord(v string) string {
	if strings.ContainsAny(v, " \t;{}'\"\\$#") {
		return `"` + nginxQuote(v) + `"`
	}
	return v
}

// mapKey makes a value a LITERAL key of an nginx map, for use inside double
// quotes like nginxQuote.
//
// nginx reads a few things in a map's key position as its own, quoted or
// not: `default` is the map's default (a second one is "duplicate default map
// parameter"), `include` opens the file the value names, and a leading `~`
// starts a regex.  A leading backslash says "none of those": map strips it
// and takes the rest as the key.  Inside quotes that backslash is written
// `\\`; a single one before t, n or r would become the control character.
// Values that need no escape come out exactly as nginxQuote leaves them, so
// the keys of an existing render do not move.
func mapKey(v string) string {
	q := nginxQuote(v)
	if strings.HasPrefix(v, "~") || strings.HasPrefix(v, `\`) {
		return `\\` + q
	}
	for _, w := range []string{"default", "include", "hostnames", "volatile"} {
		if strings.EqualFold(v, w) {
			return `\\` + q
		}
	}
	return q
}

// OneLine makes an operator-supplied string safe on a `# ...` comment line of
// the rendered config: a newline would end the comment and hand the rest of
// the string to nginx as directives.  Other control characters go too.  The
// settings form runs it on the way in and the renderer on the way out, so a
// hand-edited config gets the same treatment.
func OneLine(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, v)
}

// customRulesRender lays the enabled rules out for the templates and
// returns the countries they name, which join the country filter's address
// walk (a rule's country condition reads $unmask_country, and that resolves
// the addresses the walk emitted), and the AS numbers and the values of the
// hosting conditions, which get a walk and a variable of their own each
// ($unmask_cr_asn, $unmask_cr_hosting).
//
// The two differ because the filters do.  A country is one answer per address
// whoever asks.  What the ASN filter keeps of an address is the row it falls
// under -- an AS number, an organisation's name, a provider -- so a number
// that only a custom rule named took the address away from the organisation's
// row, the provider and the throttle it belonged to, and left it to the
// default action.  An address has one value in each of the two as well: its AS
// number, and the company the number belongs to, and rules may name both.
func customRulesRender(s settings.Settings) (rules []CustomRuleRender, zones []CustomRuleRateZoneRender, countries []string, asns []uint32, hosting []string) {
	enabled := s.Nginx.EnabledCustomRules()
	seenCC, seenASN := map[string]bool{}, map[uint32]bool{}
	for i, r := range enabled {
		v := fmt.Sprintf("$unmask_cr_%d", i+1)
		cr := CustomRuleRender{ID: r.ID, Var: v}
		if i+1 < len(enabled) {
			cr.Next = fmt.Sprintf("$unmask_cr_%d_pick", i+2)
		}
		var keys []string
		for j, c := range r.Conditions {
			cv := fmt.Sprintf("%s_c%d", v, j+1)
			cc := CustomCondRender{Var: cv}
			switch c.Kind {
			case settings.CustomCondIP:
				cc.Geo, cc.Source = true, "$remote_addr"
				cc.Entries = append(cc.Entries, c.Values...)
			case settings.CustomCondJA4:
				cc.Source = "$effective_ja4"
				for _, x := range c.Values {
					if strings.HasSuffix(x, "*") {
						cc.Entries = append(cc.Entries, `"~^`+strings.TrimSuffix(x, "*")+`"`)
					} else {
						cc.Entries = append(cc.Entries, `"`+mapKey(x)+`"`)
					}
				}
			case settings.CustomCondCountry:
				cc.Source = "$unmask_country"
				for _, x := range c.Values {
					cc.Entries = append(cc.Entries, `"`+mapKey(x)+`"`)
					if !seenCC[x] {
						seenCC[x] = true
						countries = append(countries, x)
					}
				}
			case settings.CustomCondASN:
				cc.Source = "$unmask_cr_asn"
				for _, x := range c.Values {
					cc.Entries = append(cc.Entries, `"`+mapKey("AS"+x)+`"`)
					if n, err := strconv.ParseUint(x, 10, 32); err == nil && !seenASN[uint32(n)] {
						seenASN[uint32(n)] = true
						asns = append(asns, uint32(n))
					}
				}
			case settings.CustomCondHosting:
				cc.Source = "$unmask_cr_hosting"
				for _, hp := range settings.HostingProvidersIn(c.Values) {
					cc.Entries = append(cc.Entries, `"`+mapKey(hp.ID)+`"`)
				}
				hosting = append(hosting, c.Values...)
			case settings.CustomCondUA:
				cc.Source = "$http_user_agent"
				for _, x := range c.Values {
					cc.Entries = append(cc.Entries, `"~*`+nginxQuote(x)+`"`)
				}
			case settings.CustomCondPath:
				cc.Source = "$request_uri"
				for _, x := range c.Values {
					cc.Entries = append(cc.Entries, `"~`+nginxQuote(x)+`"`)
				}
			case settings.CustomCondHost:
				// A literal key: `default` here would be the map's second
				// default, and nginx refuses the configuration.
				cc.Source = "$host"
				for _, x := range c.Values {
					cc.Entries = append(cc.Entries, `"`+mapKey(x)+`"`)
				}
			default:
				continue
			}
			if len(cc.Entries) == 0 {
				continue
			}
			cr.Conds = append(cr.Conds, cc)
			keys = append(keys, cv)
		}
		if len(keys) == 0 {
			continue
		}
		cr.Keys = strings.Join(keys, ":")
		cr.Match = strings.TrimSuffix(strings.Repeat("1:", len(keys)), ":")
		// The action on every match, and beside it the rate limit with its
		// own answer over the limit (both may be set).
		if r.Action != settings.CustomRuleMonitor {
			cr.Action = r.Action
		}
		if r.RatePerMin > 0 {
			name := fmt.Sprintf("crrate_%d", i+1)
			zones = append(zones, CustomRuleRateZoneRender{ID: r.ID, KeyVar: "$" + name + "_key", ZoneName: name, RequestsPerMin: r.RatePerMin, Burst: r.RatePerMin})
			cr.RateAction = r.RateAction
		}
		cr.Bypassed = (r.RatePerMin > 0 || cr.Action == "") && slices.ContainsFunc(cr.Conds, func(c CustomCondRender) bool { return c.Source == "$request_uri" })
		rules = append(rules, cr)
	}
	next := ""
	for i := len(rules) - 1; i >= 0; i-- {
		if rules[i].Bypassed {
			rules[i].BypassedNext, next = next, rules[i].Var+"_bp"
		}
	}
	return rules, zones, countries, asns, hosting
}

// firstBypassedRule is where the chain of the rules of a bypassed path begins:
// the variable of the first, or an empty string where there is none.
func firstBypassedRule(rules []CustomRuleRender) string {
	for _, r := range rules {
		if r.Bypassed {
			return r.Var + "_bp"
		}
	}
	return `""`
}

// customRulesRead: whether a condition reads the variable, which nginx refuses
// the configuration without, whatever the values are.
func customRulesRead(rules []CustomRuleRender, variable string) bool {
	return slices.ContainsFunc(rules, func(r CustomRuleRender) bool {
		return slices.ContainsFunc(r.Conds, func(c CustomCondRender) bool { return c.Source == variable })
	})
}

// GeoRateZoneRender: one native rate zone for a RatePerMin>0 country rule --
// the by-country twin of AsnRateZoneRender.  No GeoBody: the zone keys on the
// already-resolved $unmask_country (whose geo block includes rate-mode
// countries), so the counter is per country.  The key map drops verified
// crawlers and bypass IPs, bypassed paths and the ones the country filter
// exempts.
type GeoRateZoneRender struct {
	ZoneName       string // georate_<i>
	RequestsPerMin int
	Burst          int
	KeyVar         string // $georate_<i>_key
	Country        string // ISO code the zone counts
}

// sanitizeConfPath strips characters that could break out of an nginx
// `include <path>;` directive -- newline (a new directive), NUL, quotes, the
// statement terminator, and braces.  These dir paths come from operator yaml, so
// this is belt-and-suspenders against a malformed value reaching the rendered
// config (L-2).  A legitimate filesystem path never contains them.
func sanitizeConfPath(p string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', 0, '"', '\'', ';', '{', '}':
			return -1
		}
		return r
	}, p)
}

// httpsRedirectExempt: the requests the HTTPS redirect leaves alone, from the
// presets and the operator's own rows, whether the redirect is on or not.
func httpsRedirectExempt(n settings.Nginx) []RedirectExemptClause {
	ex := n.HTTPSRedirectExempt
	custom := make([]CustomExemptRule, 0, len(ex.Rules))
	for _, r := range ex.Rules {
		custom = append(custom, CustomExemptRule{Type: r.Type, Pattern: r.Pattern, Disabled: r.Disabled})
	}
	return ResolveRedirectExemptClauses(ex.EnabledPresets, ex.DisabledPresets, custom)
}

// ja4VerdictsInForce is the verdict rows nginx is given: those of the preset
// groups that are on and not held for the review, and the operator's own.
func ja4VerdictsInForce(n settings.Nginx) (rows []JA4VerdictRule) {
	disabled := toSet(n.JA4Verdicts.DisabledPresets)
	for _, g := range JA4VerdictGroups {
		if !disabled[g.ID] && !EnforcementHeld(n, g.AddedIn) {
			rows = append(rows, g.Rules...)
		}
	}
	for i, r := range n.JA4Verdicts.Extra {
		// Rows that are off, and rows whose Pattern/Verdict could break out of
		// the quoted map value and inject an nginx directive into the
		// ROOT-loaded config.  The settings-tab form validates this, but the
		// hunt "ja4_bot" path appends without it -- so re-validate at the
		// render layer (the single chokepoint that also covers a config.yml
		// hand-edit).
		if !n.JA4Verdicts.Applied(i) {
			continue
		}
		action := r.Action
		if !IsValidJA4Action(action) {
			action = JA4ActionOK
		}
		rows = append(rows, JA4VerdictRule{Pattern: r.Pattern, Verdict: r.Verdict, Action: action})
	}
	return rows
}

func buildRenderData(s settings.Settings, outDir, version string) (renderData, error) {
	d := renderData{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Version:     version,
		OutputDir:   sanitizeConfPath(outDir),
		Degraded:    FailsafeActive(outDir),
		Inert:       FailsafeInert(outDir),
		BVSecret:    s.Secret.BVSecret,
		// _bv HMAC validation runs in nginx with one shared secret.  The
		// cookie windows and the PoW difficulty are the defaults here and
		// per-host maps beside them (PowValidHosts, CaptchaValidHosts,
		// PowDifficultyHosts), which the module reads for the request's
		// host; the other per-site challenge fields (theme, branding etc.)
		// are resolved in admin's serve handler via Challenge.Resolve(site).
		BVPowValidSeconds:     s.Challenge.Default.PowCookieValidSecondsResolved(),
		BVCaptchaValidSeconds: s.Challenge.Default.CaptchaCookieValidSecondsResolved(),
		PowDifficulty:         s.Challenge.Default.ResolvedPowDifficulty(),
		PowDifficultyHosts:    powDifficultyHosts(s),
		KnownBrowserAction:    resolveGlobalAction(s.Global.KnownBrowserAction),
		UnknownUAAction:       resolveGlobalAction(s.Global.UnknownUAAction),
		UpstreamAddr:          defStr(s.Nginx.UpstreamAddr, "127.0.0.1:9477"),
		UpstreamServer:        buildUpstreamServer(s),
		BypassIPs:             mergeBypassIPs(s),
		StatsExcludeIPs:       sanitizeIPs(statsExcludeList(s.Nginx)),
		BanFilePath:           trimSpaceAndQuotes(s.Nginx.Honeypot.BanFilePath),
		NginxLogSocket:        s.NginxLog.SocketPath,
		NginxLogEnabled:       s.NginxLog.Enabled && s.NginxLog.SocketPath != "",
		AIServices:            aiagents.Services,
		LBIPRanges:            effectiveLBs(s.Nginx.TrustedLBPresets, s.Nginx.TrustedLBExtra),
		TrustedLBRealIP:       realIPEmission(s),
		WebBotAuthEnabled:     s.Nginx.WebBotAuthActive() && DetoursReadable(),
		PrivacyPassEnabled:    s.Nginx.PrivacyPassActive() && DetoursReadable(),
	}
	d.RealIPFrom, d.RealIPHeader = realIPTrust(d.LBIPRanges)
	d.PowValidHosts, d.CaptchaValidHosts = passWindowHosts(s)

	// The published lists that pass, and the crawlers stopped at an address
	// they let through all the same (bypass_lists.go).
	lists := bypassListsOf(s.Nginx)
	d.PassingLists = lists.on
	d.StoppedCrawlers = stoppedCrawlerRender(lists, passingRows(s.Nginx))

	// search bots: operator-added extras + the upstream auto-rescue below.
	// The old hand-maintained whitelist presets (Googlebot / Bingbot / ... )
	// were removed: every operator they covered is already rescued via the
	// crawler-user-agents.json upstream path (see classify), and keeping a
	// second, UI-hidden source meant turning a category off in the UI did not
	// actually stop the rescue.
	d.OwnPassUAPatterns = enabledPatterns(s.Nginx.SearchBots.Extra, s.Nginx.SearchBots.ExtraDisabled)
	d.OwnStopUAPatterns = enabledPatterns(s.Nginx.ChallengeTargets.Extra, s.Nginx.ChallengeTargets.ExtraDisabled)
	d.SearchBotPatterns = append(d.SearchBotPatterns, d.OwnPassUAPatterns...)

	// Upstream rescue groups (= crawler-user-agents.json categories).  Each
	// crawler resolves to "white" / "black" / "none" -- its group's mode, or
	// its own where the operator set it one by one
	// (classify.ResolvePatternMode) -- and lands in the corresponding nginx
	// map.
	//
	// Range-backed patterns the standing policy verifies by address are
	// dropped from the UA whitelist here: the rescue rides geo $is_bypass_ip
	// instead, so a spoofed UA from outside the published ranges gets the
	// normal challenge flow.  See uarange.go.
	rangeVerified := RangeVerifiedUA(s.Nginx)
	upstreamGroupWhitePatterns, upstreamGroupBlackPatterns, notifPreviewPatterns, rangeVerifiedWhite := collectUpstreamPatternsByMode(
		s.Nginx.SearchBots, rangeVerified)
	// A name held to its vendor's addresses leaves the plain list as well:
	// the gate's own maps pass it, from those addresses (uagate.go).
	d.RangeGate, upstreamGroupWhitePatterns = rangeGate(s.Nginx, upstreamGroupWhitePatterns)
	d.SearchBotPatterns = append(d.SearchBotPatterns, upstreamGroupWhitePatterns...)
	d.NotifPreviewPatterns = notifPreviewPatterns
	d.NotifPreviewJA4Regex = classify.AppleCFNetworkJA4B
	d.RangeVerifiedUACount = rangeVerifiedWhite

	// Stale-browser tier: only wire it when enabled AND the generated pattern
	// is non-empty (a lag so large that no positive major qualifies yields no
	// pattern -> leave the tier off rather than emit a map that matches
	// nothing).
	if s.Global.StaleBrowserEnabled() {
		if pat := staleBrowserPattern(s.Global.CurrentChromeMajorResolved(), s.Global.CurrentFirefoxMajorResolved(),
			s.Global.FirefoxESRMajors(), s.Global.StaleBrowserLagN(), s.Global.FirefoxStaleLagN()); pat != "" {
			d.StaleBrowserEnabled = true
			d.StaleBrowserPattern = pat
		}
	}
	d.HeaderIntegrityEnabled = s.Global.HeaderIntegrity
	d.HeaderIntegrityLBFronted = len(d.LBIPRanges) > 0
	d.UATLSEnabled = UATLSActive(s)
	d.UATLSReverse = d.UATLSEnabled && s.Global.UATLSReverseCheck
	// The grade each tier's screen demands, from the same resolvers the serve
	// picks the screen with (ServeChallenge), so the two cannot disagree.
	d.StaleBrowserCaptchaGrade = actionEndsInCaptcha(s.Global.StaleBrowserResolvedAction())
	d.HeaderIntegrityCaptchaGrade = actionEndsInCaptcha(s.Global.HeaderIntegrityResolvedAction())
	d.UATLSCaptchaGrade = actionEndsInCaptcha(s.Global.UATLSResolvedAction())
	d.TierAsksCaptcha = d.StaleBrowserEnabled && d.StaleBrowserCaptchaGrade ||
		d.HeaderIntegrityEnabled && d.HeaderIntegrityCaptchaGrade ||
		d.UATLSEnabled && d.UATLSCaptchaGrade
	d.ChromiumJA4C = strings.Join(ChromiumJA4C, "|")

	// Monitor mode: rendered only while some site is in it, so the usual
	// template is untouched otherwise.  The per-site rows carry only the
	// sites whose answer differs from the default's (a disabled override
	// resolves to the default and is skipped with it); sorted, so the render
	// is stable.
	d.ObserveDefault = s.Challenge.Default.IsObserveOnly()
	d.MonitorMode = d.ObserveDefault
	obsHosts := make([]string, 0, len(s.Challenge.Sites))
	for host := range s.Challenge.Sites {
		obsHosts = append(obsHosts, host)
	}
	sort.Strings(obsHosts)
	for _, host := range obsHosts {
		on := s.Challenge.Resolve(host).IsObserveOnly()
		if on == d.ObserveDefault {
			continue
		}
		row := ObserveHostRow{Host: host}
		if on {
			row.Value = 1
		}
		d.ObservePerHost = append(d.ObservePerHost, row)
		d.MonitorMode = true
	}

	d.HTTPSRedirect = s.Nginx.HTTPSRedirect
	if d.HTTPSRedirect {
		d.HTTPSRedirectExempt = httpsRedirectExempt(s.Nginx)
	}

	// challenge target UA: enabled presets + extras.  Whether a request nothing
	// here matches is challenged anyway is the Global axis's call
	// (known_browser_action / unknown_ua_action), not this list's.
	{
		disabledTgt := toSet(s.Nginx.ChallengeTargets.DisabledPresets)
		seen := map[string]bool{}
		for _, g := range ChallengeTargetGroups {
			if disabledTgt[g.ID] || EnforcementHeld(s.Nginx, g.AddedIn) {
				continue
			}
			for _, p := range g.Patterns {
				if !seen[p] {
					seen[p] = true
					d.ChallengeTargetPatterns = append(d.ChallengeTargetPatterns, p)
				}
			}
		}
		for _, p := range d.OwnStopUAPatterns {
			if !seen[p] {
				seen[p] = true
				d.ChallengeTargetPatterns = append(d.ChallengeTargetPatterns, p)
			}
		}
		// upstream rescue groups resolved to "black" mode.
		for _, p := range upstreamGroupBlackPatterns {
			if !seen[p] {
				seen[p] = true
				d.ChallengeTargetPatterns = append(d.ChallengeTargetPatterns, p)
			}
		}
		// ...and the subset of all that whose action is "deny", which nginx
		// needs to name on its own: a deny is dispatched from server.inc ahead
		// of the pass cookie (see $unmask_deny_now), so it cannot wait for the
		// daemon to resolve the chain the way an ordinary challenge does.
		d.HardDenyUAPatterns = hardDenyUAPatterns(s, upstreamGroupBlackPatterns)
		d.CaptchaGradeUAPatterns = captchaGradeUAPatterns(s, upstreamGroupBlackPatterns)
	}

	// JA4 verdicts: enabled presets + extras.
	d.JA4Verdicts = ja4VerdictsInForce(s.Nginx)
	// Which of those verdicts the operator set to deny.  Resolved per verdict
	// name with the same precedence the daemon uses (tab default -> preset ->
	// row), so both wires agree on which fingerprints are denied outright.
	// Not one inherited from the rate limit's default (EffectiveJA4BotChain),
	// which was picked for whoever goes over a limit: from here it would refuse
	// the fingerprint everywhere, an API's clients and a crawler that passes on
	// its name included.  It takes the challenge's place where there is one
	// (serveChain).
	for _, r := range d.JA4Verdicts {
		if r.Action != JA4ActionBot {
			continue // only a bot verdict can escalate to deny
		}
		if ResolveJA4VerdictAction(r.Verdict, s.Nginx) == settings.RateChallengeDeny {
			d.HardDenyJA4Patterns = append(d.HardDenyJA4Patterns, r.Pattern)
		}
	}

	// The CAPTCHA-grade sibling of the deny walk above: a bot-verdict row
	// whose EFFECTIVE chain (EffectiveJA4BotChain -- configured, else the
	// operating default chain) ends in a CAPTCHA makes a proof-of-work cookie
	// insufficient for that fingerprint ($unmask_ja4_captcha ->
	// $unmask_needs_captcha_grade).  Without this, such a rule stopped only
	// addresses arriving bare -- every pow-cookie holder sailed past it for
	// the cookie's remaining lifetime, exactly the geo/ASN hole this axis
	// still had.  A pow_only effective chain opts out (it mints exactly the
	// cookie it accepts).
	for _, r := range d.JA4Verdicts {
		if r.Action != JA4ActionBot {
			continue
		}
		if ChainEndsInCaptcha(EffectiveJA4BotChain(r.Verdict, s)) {
			d.CaptchaGradeJA4Patterns = append(d.CaptchaGradeJA4Patterns, r.Pattern)
		}
	}

	// honeypot: enabled preset groups + custom URLs (= skip Disabled rows).
	// Custom URLs carry a per-row Site (= empty = global, non-empty = only
	// fires when $host matches).  Preset rules are always global.
	hpRules := []HoneypotPathRule{}
	hpSeen := map[string]int{} // dedup key = "site|pattern" -> its place in hpRules
	hpAdd := func(r HoneypotPathRule) {
		key := r.Site + "|" + r.Pattern
		if i, ok := hpSeen[key]; ok {
			// The same pattern twice, of which one denies, or ends in a
			// CAPTCHA: that one decides.
			hpRules[i].Deny = hpRules[i].Deny || r.Deny
			hpRules[i].Captcha = hpRules[i].Captcha || r.Captcha
			return
		}
		hpSeen[key] = len(hpRules)
		hpRules = append(hpRules, r)
	}
	// A deny that refuses at the gate: not while it waits for the review.
	refuses := func(chain string) bool { return chain == settings.RateChallengeDeny && !DenyWaits(s.Nginx) }
	hpRule := func(pattern, site, raw string) HoneypotPathRule {
		chain := EffectiveHoneypotChain(raw, s)
		return HoneypotPathRule{Pattern: pattern, Site: site, Deny: refuses(chain), Captcha: actionEndsInCaptcha(chain)}
	}
	disabledHP := toSet(s.Nginx.Honeypot.DisabledPresets)
	enabledHP := toSet(s.Nginx.Honeypot.EnabledPresets)
	for _, g := range HoneypotPresetGroups {
		// OptIn presets stay inactive unless the operator names them in
		// EnabledPresets; the historical on-by-default groups (OptIn=false)
		// keep using DisabledPresets for opt-out.
		if g.OptIn {
			if !enabledHP[g.ID] {
				continue
			}
		} else if disabledHP[g.ID] {
			continue
		}
		if HoneypotGroupHeld(s.Nginx, g) {
			continue
		}
		for _, p := range g.Patterns {
			hpAdd(hpRule(p, "", s.Nginx.Honeypot.PresetAction[g.ID]))
		}
	}
	for _, u := range s.Nginx.Honeypot.URLs {
		if u.Disabled {
			continue
		}
		p := trimPattern(u.Path)
		if p == "" {
			continue
		}
		// The Site as written: one that cannot key a host map is left out
		// with a warning (dropUnkeyableSites), never widened to every host --
		// trimSpaceAndQuotes turned a quoted one into "" (global).
		site := strings.TrimSpace(u.Site)
		hpAdd(hpRule(p, site, u.Action))
	}
	sort.Slice(hpRules, func(i, j int) bool {
		if hpRules[i].Site != hpRules[j].Site {
			return hpRules[i].Site < hpRules[j].Site
		}
		return hpRules[i].Pattern < hpRules[j].Pattern
	})
	// Flat list kept for callers that haven't moved over to the per-site split.
	hp := make([]string, 0, len(hpRules))
	for _, r := range hpRules {
		hp = append(hp, r.Pattern)
	}
	d.HoneypotPatterns = hp
	d.HoneypotPatternsGlobal, d.HoneypotPatternsPerHost = splitHoneypotPathsForRender(hpRules)

	// What refuses at the gate (GateDenyActive), and what asks for a CAPTCHA
	// pass (GradeCheckedPass).
	d.HoneypotDenyAll, d.HoneypotCaptchaAll = len(hpRules) > 0, len(hpRules) > 0
	for _, r := range hpRules {
		d.HoneypotDenyActive = d.HoneypotDenyActive || r.Deny
		d.HoneypotDenyAll = d.HoneypotDenyAll && r.Deny
		d.HoneypotCaptchaActive = d.HoneypotCaptchaActive || r.Captcha
		d.HoneypotCaptchaAll = d.HoneypotCaptchaAll && (r.Captcha || r.Deny)
	}
	if d.HoneypotDenyActive && !d.HoneypotDenyAll {
		denies := func(r HoneypotPathRule) bool { return r.Deny }
		d.HoneypotDenyPatterns = honeypotPatternsOf(hpRules, "", denies)
		for i := range d.HoneypotPatternsPerHost {
			h := &d.HoneypotPatternsPerHost[i]
			h.DenyPatterns = honeypotPatternsOf(hpRules, h.Host, denies)
			d.HoneypotDenyPerHost = d.HoneypotDenyPerHost || h.DenyPatterns != nil
		}
	}
	if d.HoneypotCaptchaActive && !d.HoneypotCaptchaAll {
		captcha := func(r HoneypotPathRule) bool { return r.Captcha }
		d.HoneypotCaptchaPatterns = honeypotPatternsOf(hpRules, "", captcha)
		for i := range d.HoneypotPatternsPerHost {
			h := &d.HoneypotPatternsPerHost[i]
			h.CaptchaPatterns = honeypotPatternsOf(hpRules, h.Host, captcha)
			d.HoneypotCaptchaPerHost = d.HoneypotCaptchaPerHost || h.CaptchaPatterns != nil
		}
	}
	d.PostureDeny = refuses(d.KnownBrowserAction) || refuses(d.UnknownUAAction)
	d.StaleBrowserDeny = d.StaleBrowserEnabled && refuses(s.Global.StaleBrowserResolvedAction())
	d.GateDenyActive = d.HoneypotDenyActive || d.PostureDeny || d.StaleBrowserDeny

	pp := EffectiveProtectedPathRules(s)
	d.ProtectedPaths = pp
	d.ProtectedPathsGlobal, d.ProtectedPathsPerHost = splitProtectedPathsForRender(pp)
	// A captcha-ending protected mode puts a CAPTCHA-grade requirement on some
	// request -> emit the grade maps even if no UA sits on a captcha chain.
	d.ProtectedNeedsCaptchaGrade = false
	for _, r := range pp {
		if ModeEndsInCaptcha(r.Mode) {
			d.ProtectedNeedsCaptchaGrade = true
			break
		}
	}

	// Whitelist paths: enabled presets + extras (= skip ExtraDisabled[i]=true).
	//
	// Patterns are stored as path-anchored PCRE (e.g., `^/api/`) and are
	// evaluated against the path alone in the rendered nginx map -- no host
	// concatenation, so `^` keeps its natural "start of path" meaning.  Per-host
	// rules are split off into separate maps below; the host is selected by a
	// dispatcher map, never embedded in the path pattern.
	//
	// Preset resolution: each preset's DefaultOn + the operator's recorded
	// deviations (enabled_presets / disabled_presets), via the shared
	// EffectiveBypassPathPresets so this render agrees with the settings UI.
	//
	// A SafeMethodsOnly preset's rules, and an operator's row set to those
	// methods, are marked SafeOnly and rendered into maps of their own, which
	// pass GET / HEAD / OPTIONS only.  Where two rules name the same pattern
	// for the same site, the wider one stands: an operator's every-method row
	// lifts a preset's mark -- the row is the operator saying the path
	// passes, whatever the method.
	bp := []BypassPathRule{}
	bpSeen := map[string]int{} // Site|Pattern -> index in bp
	enabledBPath := EffectiveBypassPathPresets(s.Nginx.BypassPaths.EnabledPresets, s.Nginx.BypassPaths.DisabledPresets)
	for _, g := range BypassPathPresetGroups {
		if !enabledBPath[g.ID] {
			continue
		}
		for _, r := range g.Rules {
			key := r.Site + "|" + r.Pattern
			if i, ok := bpSeen[key]; ok {
				// Two presets sharing a pattern: the wider one wins.
				bp[i].SafeOnly = bp[i].SafeOnly && g.SafeMethodsOnly
				continue
			}
			bpSeen[key] = len(bp)
			bp = append(bp, BypassPathRule{Pattern: r.Pattern, Site: r.Site, SafeOnly: g.SafeMethodsOnly})
		}
	}
	// Custom rows: per-row Site filter is already part of BypassPath, so
	// splitBypassPathsForRender keeps emitting per-host maps for non-empty
	// sites.  TODO(phase 3): unify with the per-site protected/honeypot
	// map wire so all three lists share a single $host dispatcher.
	for _, r := range s.Nginx.BypassPaths.Paths {
		if r.Disabled {
			continue
		}
		p := trimPattern(r.Path)
		if p == "" {
			continue
		}
		// The Site as written: one that cannot key a host map is left out
		// with a warning (dropUnkeyableSites), never widened to every host --
		// trimSpaceAndQuotes turned a quoted one into "" (global).
		site := strings.TrimSpace(r.Site)
		key := site + "|" + p
		if i, ok := bpSeen[key]; ok {
			bp[i].SafeOnly = bp[i].SafeOnly && r.SafeMethodsOnly
			continue
		}
		bpSeen[key] = len(bp)
		bp = append(bp, BypassPathRule{Pattern: p, Site: site, SafeOnly: r.SafeMethodsOnly})
	}
	sort.Slice(bp, func(i, j int) bool {
		if bp[i].Site != bp[j].Site {
			return bp[i].Site < bp[j].Site
		}
		return bp[i].Pattern < bp[j].Pattern
	})
	d.BypassPaths = bp

	// Split into the render-friendly form used by http.conf.tmpl: a single
	// global map keyed on the path + one path-only map per unique host + a host
	// dispatcher map.  Keeping the path patterns alone in each map means
	// `^/api/` is honored literally with no double-anchor wart.  The
	// safe-method rules go to maps of their own, split the same way.
	bpAny := make([]BypassPathRule, 0, len(bp))
	bpSafe := make([]BypassPathRule, 0, len(bp))
	for _, r := range bp {
		if r.SafeOnly {
			bpSafe = append(bpSafe, r)
			continue
		}
		bpAny = append(bpAny, r)
	}
	d.BypassPathsGlobal, d.BypassPathsPerHost = splitBypassPathsForRender(bpAny)
	d.BypassPathsGlobalSafe, d.BypassPathsPerHostSafe = splitBypassPathsForRender(bpSafe)

	// Per-axis exempt paths: same render machinery (global + per-host maps) as
	// bypass paths, but no presets.  Each feeds its own signal so a matched
	// feed drops only that axis inside $is_net_challenge.
	exemptPathRules := func(rows []settings.BypassPath) []BypassPathRule {
		out := []BypassPathRule{}
		seen := map[string]bool{}
		for _, r := range rows {
			if r.Disabled {
				continue
			}
			p := trimPattern(r.Path)
			if p == "" {
				continue
			}
			// The Site as written: one that cannot key a host map is left out
			// with a warning (dropUnkeyableSites), never widened to every host --
			// trimSpaceAndQuotes turned a quoted one into "" (global).
			site := strings.TrimSpace(r.Site)
			key := site + "|" + p
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, BypassPathRule{Pattern: p, Site: site})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Site != out[j].Site {
				return out[i].Site < out[j].Site
			}
			return out[i].Pattern < out[j].Pattern
		})
		return out
	}
	d.GeoExemptPathsGlobal, d.GeoExemptPathsPerHost = splitBypassPathsForRender(exemptPathRules(s.Nginx.Geo.ExemptPaths))
	d.AsnExemptPathsGlobal, d.AsnExemptPathsPerHost = splitBypassPathsForRender(exemptPathRules(s.Nginx.Asn.ExemptPaths))

	// RateLimit zones: default goes first, followed by named zones in order.
	// If Default.Name is empty, fall back to "unmask_rate" (= matches
	// protect.inc and existing install examples).  RequestsPerMin/Burst
	// should be filled in by settings.defaults() to 100/50 when 0, but
	// we apply a safe fallback here too.
	defaultName := strings.TrimSpace(s.RateLimit.Default.Name)
	if defaultName == "" {
		defaultName = "unmask_rate"
	}
	// Values come from the PRIMARY axis row -- normally identical to Default
	// (the save path keeps them in sync), but a hand-edited config where a
	// per-axis struct overrides the Key axis resolves through the row.
	defaultRPM := s.RateLimit.Default.RequestsPerMin
	defaultBurst := 0
	for _, row := range s.RateLimit.DefaultAxisRows() {
		if row.Primary {
			defaultRPM = row.RequestsPerMin
			defaultBurst = row.BurstInForce()
		}
	}
	if defaultRPM <= 0 {
		defaultRPM = 100
	}
	d.RateZones = append(d.RateZones, RateZoneRender{
		Name:           defaultName,
		RequestsPerMin: defaultRPM,
		Burst:          defaultBurst,
		KeyVar:         "$rate_limit_key",
		Size:           rateZoneSize,
	})
	d.DefaultRateZoneName = defaultName
	d.DefaultRateZoneBurst = defaultBurst
	// Compose vs classic is decided by the host nginx's limit_req_dry_run support
	// (>= 1.17.6), NOT by whether a deny zone exists.  Compose is the unified flow
	// (the plugin's ACCESS handler composes rate + challenge, so a deny zone wins
	// over a protected-path challenge that the classic REWRITE-phase gate would
	// pre-empt), but its `limit_req_dry_run` fails `nginx -t` on older nginx --
	// so older nginx always renders classic.  A deny zone on classic still
	// hard-blocks un-challenged traffic; it just can't preempt a challenge (that
	// gap is surfaced as a startup / doctor warning, HasDenyRateZone && !capable).
	d.ComposeMode = ComposeCapable(s)
	d.ProxyCache = !nginxpath.WithoutHTTPCache()
	d.AccessModule = !nginxpath.WithoutModule("http_access_module")
	d.AuthBasicModule = !nginxpath.WithoutModule("http_auth_basic_module")
	d.LimitConnModule = !nginxpath.WithoutModule("http_limit_conn_module")
	d.CookieFlags = nginxCode.Load() >= cookieFlagsNginxCode
	d.AuthRequest = withAuthRequest()
	d.DaemonDownTest = DaemonDownTest(s)
	axisRows := s.RateLimit.DefaultAxisRows()
	globalKind := s.RateLimit.ResolvedKey()
	for _, row := range axisRows {
		if row.Primary {
			// Normally identical to ResolvedKey(); diverges only on a
			// hand-edited config whose Key axis was switched off -- the
			// primary row is what the default zone actually counts.
			globalKind = row.Kind
		}
	}
	d.RateLimitKeyExpr = rateKeyExpr(globalKind)
	// Per-zone key kinds: a zone may count against a different key than the
	// install-wide one (the canonical pairing: per-IP default + a parallel
	// high-threshold JA4 flood zone).  Each non-global kind in use gets its
	// own $rate_limit_key_<suffix> map (and a _deny twin when a deny zone
	// needs it); zones on the global kind keep the plain maps, so a config
	// with no overrides renders byte-identically.
	variantSeen := map[string]bool{}
	addKeyVariant := func(kind string, deny bool) string {
		sfx := rateKeySuffix(kind)
		mapName := "$rate_limit_key_" + sfx
		if deny {
			mapName = "$rate_limit_key_deny_" + sfx
		}
		vk := sfx
		if deny {
			vk = "deny_" + sfx
		}
		if !variantSeen[vk] {
			variantSeen[vk] = true
			d.RateKeyVariants = append(d.RateKeyVariants, RateKeyVariantRender{
				Suffix: sfx,
				Expr:   rateKeyExpr(kind),
				Deny:   deny,
			})
		}
		return mapName
	}
	// Zone naming: per-site zones get a "<site-fragment>__" prefix on the
	// rendered nginx zone name so an identical "shop_api" zone configured for
	// two different vhosts emits as two distinct limit_req_zone declarations
	// (= nginx requires globally unique zone names).  Operators reference the
	// rendered name in their vhost server block; the global default zone
	// keeps its plain name so the canonical protect.inc snippet stays valid
	// without any vhost-side override.
	zoneNamesSeen := map[string]bool{defaultName: true}
	names := zoneNames(s.RateLimit.Zones, defaultName)
	for i, z := range s.RateLimit.Zones {
		rendered := names[i]
		if rendered == "" {
			continue // switched off in the UI, no name, or a row twice
		}
		zoneNamesSeen[rendered] = true
		rpm := z.RequestsPerMin
		if rpm <= 0 {
			rpm = defaultRPM
		}
		burst := s.RateLimit.ZoneBurst(z)
		// PathPatterns wiring: instead of a dedicated nginx location (which
		// would shadow protect.inc and strip the challenge / honeypot / ban /
		// geo protections for that path), the zone is applied with a
		// path-conditional key.  The key var is "" for non-matching URIs so
		// nginx skips the limit there, and the limit_req lives in protect.inc
		// next to the default zone -- so rate-limit and protection compose in
		// the same location.  A zone with a site counts that site's requests
		// only (ZoneSite), with paths and without.
		// Patterns are case-insensitive regexes, emitted with "~*" exactly like
		// the protected-path and honeypot maps -- one grammar for every path
		// field in the product.  RateZone.MatchPath compiles the same string
		// with "(?i)", and the settings form rejects one that does not compile,
		// so a pattern that reaches here cannot fail `nginx -t`.
		patterns := make([]string, 0, len(z.PathPatterns))
		for _, p := range z.PathPatterns {
			if p = strings.TrimSpace(p); p != "" {
				patterns = append(patterns, p)
			}
		}
		zoneKind := s.RateLimit.ZoneKeyResolved(z)
		zoneVar := "$rl_" + zoneVarName(rendered)
		keyVar := zoneVar + "_key" // one for good: RateZoneRender
		if len(patterns) > 0 {
			// A "deny" zone is a hard cap: on a URI match it feeds in
			// $rate_limit_key_deny (counts _bv holders) rather than
			// $rate_limit_key (which exempts them).  Trusted sources (search
			// bot / bypass IP / bypass path) stay exempt in either map.
			baseKey := "$rate_limit_key"
			if s.RateLimit.ZoneMode(z) == settings.RateChallengeDeny {
				// Deny zones count _bv holders too (a hard cap ignores the pass
				// cookie).  ComposeMode itself is decided once above by nginx
				// capability, not per-zone.
				baseKey = "$rate_limit_key_deny"
				if zoneKind != globalKind {
					baseKey = addKeyVariant(zoneKind, true)
				}
			} else if zoneKind != globalKind {
				baseKey = addKeyVariant(zoneKind, false)
			}
			d.RatePathZones = append(d.RatePathZones, RatePathZoneRender{
				ZoneName: rendered,
				Burst:    burst,
				MatchVar: zoneVar + "_match",
				KeyVar:   keyVar,
				BaseKey:  baseKey,
				Patterns: patterns,
				ZoneSite: zoneSite(z),
			})
		}
		if len(patterns) == 0 {
			baseKey := "$rate_limit_key"
			if zoneKind != globalKind {
				baseKey = addKeyVariant(zoneKind, false)
			}
			d.RatePlainZones = append(d.RatePlainZones, RatePlainZoneRender{
				ZoneName: rendered,
				Burst:    burst,
				Label:    "zone",
				KeyVar:   keyVar,
				BaseKey:  baseKey,
				ZoneSite: zoneSite(z),
			})
		}
		d.RateZones = append(d.RateZones, RateZoneRender{
			Name:           rendered,
			RequestsPerMin: rpm,
			Burst:          burst,
			KeyVar:         keyVar,
			Size:           namedZoneSize,
		})
	}
	// Non-primary axis rows of the default card (the JA4 / IP+JA4 / IP
	// parallel limits): declared like any zone, applied by protect.inc,
	// counting against their kind's key-variant map.
	for _, row := range axisRows {
		if !row.On || row.Primary {
			continue
		}
		name := settings.AxisZoneName(row.Kind)
		if zoneNamesSeen[name] {
			continue
		}
		zoneNamesSeen[name] = true
		axisKey := "$rate_limit_key"
		if row.Kind != globalKind {
			axisKey = addKeyVariant(row.Kind, false)
		}
		rpm := row.RequestsPerMin
		if rpm <= 0 {
			rpm = settings.AxisSeedRPM(row.Kind)
		}
		// A burst left at 0 takes the axis's seed, as the rate does and as
		// the primary row and the named zones take theirs: nginx refuses
		// `burst=0` ("invalid burst value"), and this row rendered it.
		burst := row.BurstInForce()
		d.RateZones = append(d.RateZones, RateZoneRender{
			Name:           name,
			RequestsPerMin: rpm,
			Burst:          burst,
			KeyVar:         axisKey,
			Size:           rateZoneSize,
		})
		d.RatePlainZones = append(d.RatePlainZones, RatePlainZoneRender{
			ZoneName: name,
			Burst:    burst,
			Label:    "default-axis",
		})
	}
	// The name-only crawler budget: a request passed on a crawler's name alone
	// counts per client address (the same address key the reuse cap uses),
	// and over the budget takes the rate route like any zone.
	if rpm := s.Nginx.SearchBots.NameOnlyRatePerMinResolved(); rpm > 0 {
		d.NamedRescueZone = &NamedRescueZoneRender{
			Name:           settings.NamedRescueZoneName,
			RequestsPerMin: rpm,
			KeyExpr:        "$unmask_client_net",
		}
		d.RatePlainZones = append(d.RatePlainZones, RatePlainZoneRender{
			ZoneName: settings.NamedRescueZoneName,
			Burst:    rpm,
			Label:    "name-only crawler budget",
		})
	}
	if ru := s.RateLimit.Reuse; ReuseCapActive(s) {
		// Per client address whatever the install-wide key: a pass is bound to
		// the address it was issued on, and the cap is about how much one
		// holder takes.
		d.ReuseZone = &ReuseZoneRender{
			Name:                  settings.ReuseZoneName,
			RequestsPerMin:        ru.RatePerMin(),
			Burst:                 ru.ResolvedBurst(),
			KeyExpr:               "$unmask_client_net",
			CaptchaRequestsPerMin: reuseCaptchaRatePerMin(ru),
			CaptchaBurst:          ru.ResolvedBurst() * reuseCaptchaFactor,
			PassCap:               ReusePassActive(s),
			PassRequestsPerMin:    ru.PassRatePerMin(),
			PassBurst:             ru.ResolvedPassRequests(),
		}
	}

	// Geo (native mode): walk the mmdb once at render time to materialise a
	// `geo $binary_remote_addr $unmask_country { ... }` block listing only
	// the CIDRs of countries the operator has rules for.  The plugin can
	// then route on $unmask_country without needing libmaxminddb.
	//
	// Without a database that places an address the filter rests, whole: no
	// address has a country then, and the default action, which an allow list
	// is made of ("deny, but for these"), was applied to every visitor.
	geo, resting := s.Nginx.Geo, RestingAxes(s)
	restGeo := func(why error) {
		d.restWarnings = append(d.restWarnings, fmt.Sprintf("the country filter is at rest, its rules and default action apply to nobody: %v", why))
		d.AtRest = append(d.AtRest, restNote(restCountry, why))
		geo, d.GeoRules, d.GeoDefaultAction = settings.GeoConfig{}, nil, settings.GeoActionSkip
	}
	d.GeoDefaultAction = geo.ResolvedDefaultAction()
	if resting.Country != nil {
		restGeo(resting.Country)
	}
	// The custom rules' own: a condition on the country, or on the network,
	// holds for nobody without the database it goes by.
	restRules := func(axis, by string, why error) {
		d.restWarnings = append(d.restWarnings, fmt.Sprintf("the custom rules with a condition on %s hold for nobody: %v", by, why))
		d.AtRest = append(d.AtRest, restNote(axis, why))
	}
	if resting.RulesCountry != nil {
		restRules(restRulesCountry, "the country", resting.RulesCountry)
	}
	if resting.RulesASN != nil {
		restRules(restRulesASN, "the network", resting.RulesASN)
	}
	geoCountrySet := map[string]bool{}
	var geoCIDRCodes []string
	// The operator's custom rules (settings.Nginx.CustomRules): laid out for
	// the templates here, and the countries / networks they name join the
	// address walks below so their conditions can resolve.
	crRules, crZones, crCountries, crASNs, crHosting := customRulesRender(s)
	d.CustomRules, d.CustomRuleRateZones = crRules, crZones
	d.CustomRuleFirstPick, d.CustomRuleFirstBypassed = `""`, firstBypassedRule(crRules)
	if len(crRules) > 0 {
		d.CustomRuleFirstPick = "$unmask_cr_1_pick"
	}
	for _, r := range geo.Rules {
		if !r.Enabled {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(r.Country))
		if cc == "" || geoCountrySet[cc] {
			continue
		}
		geoCountrySet[cc] = true
		// Every enabled country -- immediate-action AND rate-mode -- joins the
		// CIDR walk so $unmask_country resolves it; rate-mode countries then
		// skip the action map (they render as a rate zone instead, mirroring
		// the ASN split between the geo block and AsnRateZones).
		geoCIDRCodes = append(geoCIDRCodes, cc)
		if geo.EffectiveRatePerMin(r.Action, r.RatePerMin) > 0 {
			// A throttled country acts on the overage only, through its rate
			// zone, and lets the requests under its cap through: skip.  Left
			// out of the map it took the map's default -- the action for the
			// countries no rule names, a CAPTCHA, say -- on every request.
			d.GeoRules = append(d.GeoRules, GeoRuleRender{Country: cc, Action: settings.GeoActionSkip})
			continue
		}
		// A registered country's blank action inherits DefaultRuleAction, not
		// the unmatched-country default (geoDecideForCountry reads it so too).
		d.GeoRules = append(d.GeoRules, GeoRuleRender{Country: cc, Action: geo.RuleAction(r.Action)})
	}
	sort.Slice(d.GeoRules, func(i, j int) bool { return d.GeoRules[i].Country < d.GeoRules[j].Country })
	for _, cc := range crCountries {
		if !geoCountrySet[cc] {
			geoCountrySet[cc] = true
			geoCIDRCodes = append(geoCIDRCodes, cc)
		}
	}
	if len(geoCIDRCodes) > 0 && resting.Country == nil && resting.RulesCountry == nil && strings.TrimSpace(s.IPGeo.MMDBPath) != "" {
		cidrs, err := ipgeo.GeoCIDRsForCountries(s.IPGeo.MMDBPath, geoCIDRCodes)
		if err == nil {
			d.GeoCIDRs = cidrs
		} else { // it opens and names countries, and breaks off
			if geo.InUse() {
				restGeo(err)
			}
			if len(crCountries) > 0 {
				restRules(restRulesCountry, "the country", err)
			}
		}
	}
	// Relay egress ranges -> the $unmask_bind_key geo block, one line per
	// published prefix valued with the prefix itself -- or with the relay's
	// id for a relay bound as a whole -- so the key is the same text on both
	// sides of the cookie (the plugin reads the variable, the daemon receives
	// it as X-Unmask-Bind-Key).
	if t := relay.Active(); t != nil {
		var sb strings.Builder
		t.Each(func(p netip.Prefix, h relay.Hit) {
			m := p.Masked().String()
			v := h.Key
			if v == "" {
				v = m
			}
			fmt.Fprintf(&sb, "    %s \"%s\";\n", m, v)
		})
		d.BindKeyCIDRs = sb.String()
	}
	// Country rate zones: one limit_req zone per rate-mode rule, keyed on
	// $unmask_country -- so they only work when the CIDR walk resolved (no
	// mmdb -> $unmask_country is always "" and a zone would never count).
	if d.GeoCIDRs != "" {
		for i, rr := range geo.RateRules() {
			name := fmt.Sprintf("georate_%d", i)
			d.GeoRateZones = append(d.GeoRateZones, GeoRateZoneRender{
				ZoneName:       name,
				RequestsPerMin: rr.RatePerMin,
				// Same leaky-bucket-vs-window reasoning as the ASN zones:
				// burst of one window's worth, and nginx rejects burst=0.
				Burst:   rr.RatePerMin,
				KeyVar:  "$" + name + "_key",
				Country: rr.Country,
			})
		}
	}

	// ASN (native mode): the by-network sibling of the geo block above.  Walk
	// the ASN mmdb once, materialising a `geo $remote_addr $unmask_asn { ... }`
	// block listing only the CIDRs the operator's rules/providers target, plus
	// a $unmask_asn -> $unmask_asn_action map.  Each target's map key is a
	// stable token: "AS<n>" for exact rules, "org:<pattern>" for org / provider
	// matches.  Without an ASN mmdb (MMDBASNPath) the filter rests, whole, as
	// the country filter does without its own; neither asks for the other's.
	asn := s.Nginx.Asn
	restASN := func(why error) {
		d.restWarnings = append(d.restWarnings, fmt.Sprintf("the ASN filter is at rest, its rules and default action apply to nobody: %v", why))
		d.AtRest = append(d.AtRest, restNote(restASN, why))
		asn, d.AsnRules, d.AsnDefaultAction = settings.AsnConfig{}, nil, settings.GeoActionSkip
	}
	d.AsnDefaultAction = asn.ResolvedDefaultAction()
	if resting.ASN != nil {
		restASN(resting.ASN)
	}
	var targets []ipgeo.ASNTarget
	var throttled []asnThrottle
	if asn.HasEnabled() {
		seenKey := map[string]bool{}
		addRule := func(key string, e settings.AsnWalkEntry, t ipgeo.ASNTarget) {
			if seenKey[key] {
				return
			}
			seenKey[key] = true
			t.Value = key
			targets = append(targets, t)
			d.AsnRules = append(d.AsnRules, AsnRuleRender{Key: key, Action: e.Action}) // resolved by WalkEntries
			if e.RatePerMin > 0 {
				throttled = append(throttled, asnThrottle{key: key, perMin: e.RatePerMin})
			}
		}
		// Exact-ASN rules first (more specific), then org rules, then the
		// providers' own AS numbers, where a provider ranks: under the custom
		// rules.  Throttled entries walk too, with skip (WalkEntries): left
		// out, their networks took the default for networks no rule names.
		for _, e := range asn.WalkEntries() {
			if e.OrgPattern != "" {
				addRule("org:"+strings.ToLower(e.OrgPattern), e, ipgeo.ASNTarget{OrgPattern: e.OrgPattern})
				continue
			}
			addRule("AS"+strconv.FormatUint(uint64(e.ASN), 10), e, ipgeo.ASNTarget{ASN: e.ASN, InOrder: e.Provider})
		}
		if len(targets) > 0 {
			cidrs, err := ipgeo.CIDRsForASNTargets(s.IPGeo.MMDBASNPath, targets)
			if err == nil {
				d.AsnCIDRs = cidrs
			} else {
				restASN(err)
				throttled = nil
			}
		}
	}
	// The networks of the AS numbers and of the hosting companies the custom
	// rules name (customRulesRender says why they have variables of their own).
	// Without a database these are there and empty, and the conditions that read
	// them hold for nobody.
	d.CustomRulesReadASN = customRulesRead(crRules, "$unmask_cr_asn")
	d.CustomRulesReadHosting = customRulesRead(crRules, "$unmask_cr_hosting")
	if (d.CustomRulesReadASN || d.CustomRulesReadHosting) && resting.RulesASN == nil {
		var byNumber, byCompany []ipgeo.ASNTarget
		for _, n := range crASNs {
			byNumber = append(byNumber, ipgeo.ASNTarget{ASN: uint(n), Value: "AS" + strconv.FormatUint(uint64(n), 10)})
		}
		for _, hp := range settings.HostingProvidersIn(crHosting) {
			for _, p := range hp.OrgPatterns {
				byCompany = append(byCompany, ipgeo.ASNTarget{OrgPattern: p, Value: hp.ID})
			}
			for _, n := range hp.ASNs {
				byCompany = append(byCompany, ipgeo.ASNTarget{ASN: n, InOrder: true, Value: hp.ID})
			}
		}
		numbers, err := ipgeo.CIDRsForASNTargets(s.IPGeo.MMDBASNPath, byNumber)
		var companies string
		if err == nil {
			companies, err = ipgeo.CIDRsForASNTargets(s.IPGeo.MMDBASNPath, byCompany)
		}
		if err == nil {
			d.CustomRuleASNCIDRs, d.CustomRuleHostingCIDRs = numbers, companies
		} else {
			restRules(restRulesASN, "the network", err)
		}
	}

	// Verified link-preview fetchers (previewverify.go): the pair of the
	// fetcher's name and the vendor's network clears the country and ASN
	// axes.  After both axes, which decide whether the walk is worth paying.
	d.PreviewVerify = previewVerify(s, &d)

	// Can anything on this install deny?  Seeded here, where the geo / ASN rules
	// have just been resolved; the community-feed term is added at the end of
	// this function, after its action is resolved.  When the answer is no, the
	// whole deny block is left out of both files -- see HardDenyActive for why
	// that is a cost decision rather than a cosmetic one.
	d.HardDenyActive = len(d.HardDenyUAPatterns) > 0 ||
		len(d.HardDenyJA4Patterns) > 0 ||
		d.GeoDefaultAction == settings.RateChallengeDeny ||
		d.AsnDefaultAction == settings.RateChallengeDeny
	for _, r := range d.GeoRules {
		d.HardDenyActive = d.HardDenyActive || r.Action == settings.RateChallengeDeny
	}
	for _, r := range d.AsnRules {
		d.HardDenyActive = d.HardDenyActive || r.Action == settings.RateChallengeDeny
	}
	for _, r := range d.CustomRules {
		d.HardDenyActive = d.HardDenyActive || r.Action == settings.RateChallengeDeny
	}

	// ASN rate zones: one limit_req zone per throttled entry of the walk above.
	// Each walks the mmdb again for the networks that are the entry's in that
	// walk, emitting a per-CIDR ASN value, so the counter is per AS number.  A
	// filter at rest has no entry, and one whose networks the database does not
	// have needs no zone.
	for i, th := range throttled {
		body, err := ipgeo.ASNRateCIDRs(s.IPGeo.MMDBASNPath, targets, th.key)
		if err != nil || strings.TrimSpace(body) == "" {
			continue
		}
		name := fmt.Sprintf("asnrate_%d", i)
		d.AsnRateZones = append(d.AsnRateZones, AsnRateZoneRender{
			ZoneName:       name,
			RequestsPerMin: th.perMin,
			// nginx limit_req is a leaky bucket (rate=Nr/m -> 1 per 60/N s),
			// far stricter than a sliding N-per-window counter.  A burst
			// of one window's worth (=RatePerMin) lets a normal minute's
			// traffic through, then throttles the sustained overage -- and
			// nginx rejects an explicit burst=0, so this also keeps it valid.
			Burst:   th.perMin,
			RawVar:  "$" + name + "_raw",
			KeyVar:  "$" + name + "_key",
			GeoBody: body,
		})
	}

	// CommunityBans: render the 3 map includes only in fetch_apply mode.
	// "fetch" pulls for the browse list but never enforces, so it gets no
	// nginx include; "off" likewise.  MapDir priority:
	// CommunityBans.MapDir > Nginx.OutputDir > the package's own.
	// OutputDir is already the nginx-specific dir, so the maps land right
	// next to http.inc / banned.txt -- no extra sub-directory.
	if s.CommunityBans.ApplyActive() {
		d.CommunityBansSubscribe = true
		md := strings.TrimSpace(s.CommunityBans.MapDir)
		if md == "" {
			md = strings.TrimSpace(s.Nginx.OutputDir)
		}
		if md == "" {
			md = settings.DefaultOutputDir
		}
		d.CommunityBansMapDir = sanitizeConfPath(md)

		// Size the map hash for the community-bans maps -- emit only the directives
		// the host nginx.conf lacks (a duplicate map_hash_* is a fatal nginx -t
		// error); warn when a host value is present but too small.
		d.CommunityBansMapHashBucket, d.CommunityBansMapHashMax, d.mapHashWarning = resolveMapHash(s)

		// What a hit costs, from the same resolver the daemon reads live
		// (communityBansDecide, ServeChallenge's chain).  Baked
		// in here because nginx cannot ask the daemon per request -- but both
		// sides derive it from CommunityBans.Action, so a render is the only
		// thing that can put them out of step, and every action change goes
		// through one.
		switch act := s.CommunityBans.ResolvedAction(); act {
		case settings.RateChallengeDeny:
			d.CommunityBansDeny = true
		default:
			d.CommunityBansNeedsCaptchaGrade = act == settings.RateChallengeCaptchaOnly ||
				act == settings.RateChallengePoWThenCaptcha
		}
	}

	// Size the variables hash: unmask's maps push the variable count past
	// nginx's 1024 default, so it warns "could not build optimal variables_hash"
	// on every reload.  Emit ours unless the host nginx.conf already declares
	// one (a duplicate is fatal); an unreadable conf falls through to emitting
	// and letting any duplicate surface as a clear nginx -t error.
	d.EmitVariablesHash = !hostHasVariablesHash(s)

	// Grade-checked pass: fold every source of a CAPTCHA-grade requirement into
	// the single flag the template consults.  Computed here, after all three
	// have been resolved, so adding a fourth source is one line in one place
	// instead of two or-chains that must be kept identical.
	// The global posture is a source too: the chain each Operating-mode
	// bucket serves, resolved above the way the serve picks it
	// (resolveGlobalAction), so the demand and the screen cannot disagree.
	d.GlobalNeedsCaptchaGrade = actionEndsInCaptcha(d.KnownBrowserAction) || actionEndsInCaptcha(d.UnknownUAAction)
	d.GradeCheckedPass = len(d.CaptchaGradeUAPatterns) > 0 ||
		len(d.CaptchaGradeJA4Patterns) > 0 ||
		d.ProtectedNeedsCaptchaGrade || d.CommunityBansNeedsCaptchaGrade || d.GlobalNeedsCaptchaGrade || d.HoneypotCaptchaActive ||
		actionEndsInCaptcha(d.GeoDefaultAction) || actionEndsInCaptcha(d.AsnDefaultAction)
	for _, r := range d.GeoRules {
		d.GradeCheckedPass = d.GradeCheckedPass || actionEndsInCaptcha(r.Action)
	}
	for _, r := range d.AsnRules {
		d.GradeCheckedPass = d.GradeCheckedPass || actionEndsInCaptcha(r.Action)
	}

	// The community feed is the one deny source resolved after the seed above,
	// so it is folded in here.  Missing this would emit $unmask_cb_deny into a
	// key nginx never consults: the feed action would read "deny" in the UI and
	// block nothing.
	d.HardDenyActive = d.HardDenyActive || d.CommunityBansDeny

	// A Site that cannot key a host map -- a quote, a backslash, a word the
	// map reserves -- broke nginx's configuration (settings.ValidSiteHost).
	// The admin refuses one; a hand-edited config.yml can still carry it,
	// and its rows are left out here rather than in nginx's hands.
	d.siteWarning = dropUnkeyableSites(&d)
	d.RateSites = rateSites(&d, s.Sites.DefinedSet())

	// Without the community-bans maps the bucket still matters: a host name
	// or an exact path over 46 bytes in any of unmask's maps overflows nginx's
	// default bucket and nginx refuses the whole configuration.  Size it when
	// that is known to be safe -- the host conf was read, and neither it nor a
	// file it includes sets map_hash_bucket_size or opens a map before http.inc
	// (an unreadable conf might set it, and a duplicate is fatal).
	hostHash := readHostMapHash(s)
	if !d.CommunityBansMapHashBucket && hostHash.settable() && hostHash.bucket == 0 {
		d.CommunityBansMapHashBucket = true
	}
	if d.mapHashWarning == "" {
		d.mapHashWarning = hostHash.lateWarning(nginxpath.ConfPath(s.Nginx.ConfPath))
	}
	// A host-keyed map with a key the bucket in force cannot hold: the key is
	// written as a regular expression, which nginx keeps outside the hash
	// (regexHostKeys).  It used to be written as it was, with a warning that
	// nginx would refuse the configuration -- and nginx did, at its next
	// reload or start, with "could not build map_hash", an error that names
	// no file: the plugin's fail-safe took it for a fault of the host's own
	// configuration and left it standing.
	regexHostKeys(&d, hostKeyLimit(d, hostHash))

	if d.Inert {
		var err error
		if d.InertVars, d.InertKeep, err = inertDefinitions(d); err != nil {
			return d, err
		}
	}
	return d, nil
}

// hostKeyLimit: the longest host name nginx takes as a plain key of a
// per-site map under the configuration this render writes -- 256-byte
// buckets when http.inc sizes them, the host configuration's own size when
// it declares one, else nginx's default (64).  Unlike hostMapKeyMax it goes
// by what http.inc was decided to emit: a host configuration that could not
// be read is sized by http.inc only where the community-bans maps are on.
func hostKeyLimit(d renderData, h hostMapHash) int {
	if d.CommunityBansMapHashBucket {
		return bucketKeyMax(256)
	}
	if h.bucket > 0 {
		return bucketKeyMax(h.bucket)
	}
	return bucketKeyMax(64)
}

// regexHostKey is host as a map key nginx matches outside its hash: the
// name, anchored at both ends, without regard to case as a plain key is.
func regexHostKey(host string) string {
	return "~*^" + regexp.QuoteMeta(host) + "$"
}

// regexHostKeys rewrites, in every per-site map, each host name longer than
// limit bytes as a regular expression (regexHostKey).  A map tries its plain
// keys first and its expressions after, and a site has one key in each map,
// so the map answers as it would have.
func regexHostKeys(d *renderData, limit int) {
	fit := func(h *string) {
		if len(*h) > limit && !strings.HasPrefix(*h, "~") {
			*h = regexHostKey(*h)
		}
	}
	for i := range d.PowDifficultyHosts {
		fit(&d.PowDifficultyHosts[i].Host)
	}
	for _, list := range [][]ValidSecondsHost{d.PowValidHosts, d.CaptchaValidHosts} {
		for i := range list {
			fit(&list[i].Host)
		}
	}
	for i := range d.ObservePerHost {
		fit(&d.ObservePerHost[i].Host)
	}
	for i := range d.HoneypotPatternsPerHost {
		fit(&d.HoneypotPatternsPerHost[i].Host)
	}
	for i := range d.ProtectedPathsPerHost {
		fit(&d.ProtectedPathsPerHost[i].Host)
	}
	for _, list := range [][]BypassPathHostMaps{d.BypassPathsPerHost, d.BypassPathsPerHostSafe, d.GeoExemptPathsPerHost, d.AsnExemptPathsPerHost} {
		for i := range list {
			fit(&list[i].Host)
		}
	}
	for _, z := range zoneSites(d) {
		fit(&z.SiteKey)
	}
	for i := range d.RateSites {
		fit(&d.RateSites[i])
	}
}

// zoneSites: the zones that have a site.
func zoneSites(d *renderData) (sites []*ZoneSite) {
	for i := range d.RatePlainZones {
		if z := &d.RatePlainZones[i].ZoneSite; z.Site != "" {
			sites = append(sites, z)
		}
	}
	for i := range d.RatePathZones {
		if z := &d.RatePathZones[i].ZoneSite; z.Site != "" {
			sites = append(sites, z)
		}
	}
	return sites
}

// hostHasVariablesHash reports whether the host nginx config already declares a
// variables_hash_max_size / variables_hash_bucket_size at top level, so unmask
// does not emit a duplicate (a fatal nginx -t error that the plugin fail-safe
// then reacts to by stripping ALL unmask wiring -- silent unprotect).  Unlike
// map_hash these are not constrained to precede a map block, so the scan only
// checks for the directive's presence.  Scans nginx.conf AND its `include`d
// files (one level) so a host directive in the ubiquitous conf.d/*.conf is seen
// -- a literal nginx.conf-only scan missed it.  Unmask's own rendered files are
// excluded (see hostConfContents) so it never self-detects + under-emits.
func hostHasVariablesHash(s settings.Settings) bool {
	for _, content := range hostConfContents(s) {
		for _, line := range strings.Split(content, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || strings.HasPrefix(f[0], "#") {
				continue
			}
			if f[0] == "variables_hash_max_size" || f[0] == "variables_hash_bucket_size" {
				return true
			}
		}
	}
	return false
}

// hostConfContents returns the content of the host nginx.conf plus the files it
// pulls in via top-level `include <glob>;` (one level, globs resolved relative to
// the conf's dir), EXCLUDING unmask's own rendered output (files that resolve
// under Nginx.OutputDir -- e.g. http.inc reached via the conf.d/00-unmask.conf
// symlink).  The exclusion matters: without it the probe would see unmask's OWN
// emitted variables_hash and conclude "the host already has it", skip emitting,
// and under-emit on every re-render.  Best-effort: unreadable files are skipped;
// one level deep covers the conf.d/*.conf case without shelling out to nginx -T.
func hostConfContents(s settings.Settings) []string {
	confPath := nginxpath.ConfPath(s.Nginx.ConfPath)
	b, err := os.ReadFile(confPath)
	if err != nil {
		return nil
	}
	out := []string{string(b)}

	var realOut string
	if outDir := strings.TrimSpace(s.Nginx.OutputDir); outDir != "" {
		realOut, _ = filepath.EvalSymlinks(outDir) // resolved so symlinked includes match
	}
	base := filepath.Dir(confPath)
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "include ") {
			continue
		}
		arg := strings.Trim(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(t, "include")), ";"), "\"'")
		if arg == "" {
			continue
		}
		if !filepath.IsAbs(arg) {
			arg = filepath.Join(base, arg)
		}
		matches, _ := filepath.Glob(arg)
		for _, m := range matches {
			if realOut != "" {
				if rm, e := filepath.EvalSymlinks(m); e == nil && strings.HasPrefix(rm, realOut) {
					continue // unmask's own rendered file -- do not self-detect
				}
			}
			if mb, e := os.ReadFile(m); e == nil {
				out = append(out, string(mb))
			}
		}
	}
	return out
}

// realIPEmission: whether http.inc carries the real_ip block for the
// trusted LB / CDN set.  The operator asked for it (Nginx.TrustedLBRealIP),
// the set is not empty, and nothing else in http{} declares real_ip_header:
// that directive may appear there once.  The gateway declares it for itself,
// in gateway-proxies.inc, from the same set and without being asked: with
// the switch on as well, nginx refused the pair, went on with the
// configuration before it, and did not come up again after a restart.  And
// an operator whose nginx.conf (with its one-level includes, excluding
// unmask's own output) sets it keeps theirs -- said in the log, since nginx
// would otherwise refuse the config.
func realIPEmission(s settings.Settings) bool {
	if !s.Nginx.TrustedLBRealIP || s.Gateway.Active() || len(effectiveLBs(s.Nginx.TrustedLBPresets, s.Nginx.TrustedLBExtra)) == 0 {
		return false
	}
	if HostDeclaresRealIPHeader(s) {
		log.Printf("render: trusted_lb_realip is on, but the host nginx configuration already sets real_ip_header; " +
			"unmask leaves its own real_ip block out (keep yours, with set_real_ip_from for the trusted LB / CDN ranges)")
		return false
	}
	return true
}

// HostDeclaresRealIPHeader reports whether the host nginx.conf, or a file it
// includes one level down, sets real_ip_header outside a comment.  For the
// render and the settings page.
func HostDeclaresRealIPHeader(s settings.Settings) bool {
	for _, body := range hostConfContents(s) {
		for _, line := range strings.Split(body, "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			f := strings.Fields(line)
			if len(f) > 0 && f[0] == "real_ip_header" {
				return true
			}
		}
	}
	return false
}

// resolveMapHash decides which map_hash_* directives http.inc sets for the
// community-bans maps: only those the host's configuration has not settled by
// the time nginx reads http.inc (hostMapHash), because each may be set once,
// before the first map.  warning is non-empty when nginx will refuse the
// configuration over one, when the size in force is smaller than the
// community-bans keys need (76 bytes / 256), or when nginx.conf could not be
// read.  Callers gate on community-bans enforcement being active.
func resolveMapHash(s settings.Settings) (emitBucket, emitMax bool, warning string) {
	const wantBucket = 256
	confPath := nginxpath.ConfPath(s.Nginx.ConfPath)
	h := readHostMapHash(s)
	tooSmall := func() string {
		return fmt.Sprintf("the host's nginx configuration sets map_hash_bucket_size %d (keys up to %d bytes), but community-bans ip:ja4 keys "+
			"reach 76 bytes (IPv6) and need >= %d.  Raise it to %d (or remove it so unmask manages it); entries that do "+
			"not fit are left out of the map files until then.", h.bucket, bucketKeyMax(h.bucket), wantBucket, wantBucket)
	}
	switch {
	case !h.readable:
		// Missing or unreadable (e.g. 0600-hardened) host config: emit ours and
		// note it -- any duplicate surfaces as a clear `nginx -t` error.
		return true, true, fmt.Sprintf("could not read %s to check for an existing map_hash_bucket_size; "+
			"emitting map_hash_bucket_size %d + map_hash_max_size 4096 in http.inc. If you set them in nginx.conf "+
			"yourself, ensure map_hash_bucket_size >= %d and remove the duplicate.", confPath, wantBucket, wantBucket)
	case h.late != "":
		return false, false, h.lateWarning(confPath)
	case h.mapIn != "" && h.bucket == 0:
		// A map of the host's own is read before http.inc -- in nginx.conf
		// (Alpine 3.23's stock `map $http_upgrade $connection_upgrade {}` for
		// websocket proxying) or in a file whose name sorts ahead of the link.
		// The maps keep nginx's default bucket (64 bytes, keys up to 46), which
		// no ip:ja4 key fits (44-76 bytes), so the map writer leaves the
		// entries that do not fit out of the files (CommunityBansMapKeyMax)
		// and this warning says how to apply them.
		return false, false, fmt.Sprintf("%s opens a map block that nginx reads before unmask's http.inc; "+
			"nginx forbids map_hash_bucket_size after a map block, so unmask cannot size its maps from http.inc "+
			"(they keep nginx's default bucket, 64 bytes: keys up to 46).  Community-bans ip:ja4 keys are 44-76 bytes, "+
			"so most such entries are left out of the map files.  Add `map_hash_bucket_size %d;` + `map_hash_max_size 4096;` "+
			"to the TOP of your nginx.conf http{} block (before the first map) to apply them.", h.mapIn, wantBucket)
	case h.mapIn != "":
		// Both sizes are settled, the one the host left out included.
		if h.bucket < wantBucket {
			warning = tooSmall()
		}
		return false, false, warning
	}
	if h.bucket > 0 && h.bucket < wantBucket {
		warning = tooSmall()
	}
	return h.bucket == 0, h.max == 0, warning
}

// MapHashAdvice returns the operator warning about the map hash that `unmask
// doctor` shows and Render logs: always when nginx will refuse the host's
// configuration over it, and with community-bans enforcement active when the
// size in force is inadequate (too small, or unreadable so unmask can't verify
// it).  Empty otherwise.
func MapHashAdvice(s settings.Settings) string {
	if !s.CommunityBans.ApplyActive() {
		return readHostMapHash(s).lateWarning(nginxpath.ConfPath(s.Nginx.ConfPath))
	}
	_, _, w := resolveMapHash(s)
	return w
}

// bucketKeyMax: the longest key a map_hash bucket of the given size holds.
// An element takes a pointer plus the key and its 2-byte length rounded up to
// a pointer, and a bucket keeps room for its terminating pointer: with 8-byte
// pointers, bucket - 18 (46 for the default 64).
func bucketKeyMax(bucket int) int {
	return bucket - 18
}

// hostMapKeyMax: the longest map key nginx loads under the configuration in
// force -- 256-byte buckets when http.inc sizes them (or the host conf could
// not be read and http.inc emits them), the host's own size when it declares
// one, else nginx's default (64).
func hostMapKeyMax(s settings.Settings) int {
	h := readHostMapHash(s)
	switch {
	case !h.readable:
		return bucketKeyMax(256)
	case h.bucket > 0:
		return bucketKeyMax(h.bucket)
	case h.settable():
		return bucketKeyMax(256)
	}
	return bucketKeyMax(64)
}

// CommunityBansMapKeyMax: the longest key the community-bans map files may
// carry under the configuration in force (communitybans.Client.MapKeyMax).
func CommunityBansMapKeyMax(s settings.Settings) int {
	return hostMapKeyMax(s)
}

// dropUnkeyableSites removes the per-site rows whose host cannot key a host
// map and says which (settings.ValidSiteHost).
func dropUnkeyableSites(d *renderData) string {
	var bad []string
	seen := map[string]bool{}
	keep := func(h string) bool {
		if settings.ValidSiteHost(h) {
			return true
		}
		if !seen[h] {
			seen[h] = true
			bad = append(bad, fmt.Sprintf("%q", h))
		}
		return false
	}
	d.PowDifficultyHosts = filterHosts(d.PowDifficultyHosts, func(r PowDifficultyHost) string { return r.Host }, keep)
	windowHost := func(r ValidSecondsHost) string { return r.Host }
	d.PowValidHosts = filterHosts(d.PowValidHosts, windowHost, keep)
	d.CaptchaValidHosts = filterHosts(d.CaptchaValidHosts, windowHost, keep)
	d.ObservePerHost = filterHosts(d.ObservePerHost, func(r ObserveHostRow) string { return r.Host }, keep)
	d.HoneypotPatternsPerHost = filterHosts(d.HoneypotPatternsPerHost, func(r HoneypotHostMaps) string { return r.Host }, keep)
	d.ProtectedPathsPerHost = filterHosts(d.ProtectedPathsPerHost, func(r ProtectedPathHostMaps) string { return r.Host }, keep)
	hostOf := func(r BypassPathHostMaps) string { return r.Host }
	d.BypassPathsPerHost = filterHosts(d.BypassPathsPerHost, hostOf, keep)
	d.BypassPathsPerHostSafe = filterHosts(d.BypassPathsPerHostSafe, hostOf, keep)
	d.GeoExemptPathsPerHost = filterHosts(d.GeoExemptPathsPerHost, hostOf, keep)
	d.AsnExemptPathsPerHost = filterHosts(d.AsnExemptPathsPerHost, hostOf, keep)
	for _, z := range zoneSites(d) {
		if !keep(z.Site) {
			z.SiteKey = ""
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return fmt.Sprintf("per-site rules for %s left out of nginx's configuration: a site there has to be a host name "+
		"(letters, digits, '.', '-', '_'; not default / include / hostnames / volatile).  Fix the Site column in config.yml or the admin.",
		strings.Join(bad, ", "))
}

func filterHosts[T any](rows []T, host func(T) string, keep func(string) bool) []T {
	out := rows[:0]
	for _, r := range rows {
		if keep(host(r)) {
			out = append(out, r)
		}
	}
	return out
}

// longestHostKey: the longest host name rendered as a key of a per-site map.
func longestHostKey(d renderData) string {
	longest := ""
	keep := func(h string) {
		if len(h) > len(longest) {
			longest = h
		}
	}
	for _, r := range d.PowDifficultyHosts {
		keep(r.Host)
	}
	for _, list := range [][]ValidSecondsHost{d.PowValidHosts, d.CaptchaValidHosts} {
		for _, r := range list {
			keep(r.Host)
		}
	}
	for _, r := range d.ObservePerHost {
		keep(r.Host)
	}
	for _, r := range d.HoneypotPatternsPerHost {
		keep(r.Host)
	}
	for _, r := range d.ProtectedPathsPerHost {
		keep(r.Host)
	}
	for _, list := range [][]BypassPathHostMaps{d.BypassPathsPerHost, d.BypassPathsPerHostSafe, d.GeoExemptPathsPerHost, d.AsnExemptPathsPerHost} {
		for _, r := range list {
			keep(r.Host)
		}
	}
	for _, h := range d.RateSites {
		keep(h)
	}
	return longest
}

// hostMapHash: what the host's own configuration does to the map hash around
// http.inc.  nginx settles both sizes at the first map it reads and takes each
// directive once, before that map; http.inc is full of maps.
type hostMapHash struct {
	readable    bool   // nginx.conf could be read
	bucket, max int    // set before http.inc is read; 0 = not set there
	mapIn       string // the file that opens a map before http.inc is read; "" = none
	late        string // a map_hash_* directive read after http.inc: nginx refuses it
	lateAt      string // <file>:<line> of that one
}

// settable: http.inc may still set the sizes.
func (h hostMapHash) settable() bool {
	return h.readable && h.mapIn == "" && h.late == ""
}

// lateWarning: what the operator has to do about a directive nginx refuses,
// "" when there is none.
func (h hostMapHash) lateWarning(confPath string) string {
	if h.late == "" {
		return ""
	}
	return fmt.Sprintf("nginx refuses this configuration (\"%s\" directive is duplicate): %s sets %s, and nginx reads that file after "+
		"unmask's http.inc.  nginx takes the directive only before the first map block, and http.inc has many.  Move the line to the "+
		"top of the http {} block in %s, above its include lines.", h.late, h.lateAt, h.late, confPath)
}

func readHostMapHash(s settings.Settings) hostMapHash {
	list, readable := hostHTTPStatements(s)
	h := hostMapHash{readable: readable}
	after := false
	for _, st := range list {
		if st.ours {
			after = true
			continue
		}
		switch name := st.words[0]; {
		case name == "map" && !after && h.mapIn == "":
			h.mapIn = st.file
		case name != "map_hash_bucket_size" && name != "map_hash_max_size":
		case after:
			if h.late == "" {
				h.late, h.lateAt = name, fmt.Sprintf("%s:%d", st.file, st.line)
			}
		case len(st.words) == 2:
			if n, err := strconv.Atoi(st.words[1]); err == nil && name == "map_hash_bucket_size" {
				h.bucket = n
			} else if err == nil {
				h.max = n
			}
		}
	}
	return h
}

func toSet(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// enabledPatterns: the operator's own rows of one list, without the ones
// switched off (off[i], "temporarily OFF") and the empty ones.
func enabledPatterns(rows []string, off []bool) []string {
	var out []string
	for i, p := range rows {
		if i < len(off) && off[i] {
			continue
		}
		if p = trimPattern(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// hardDenyUAPatterns: the UA black-list patterns whose resolved action is
// "deny".  The precedence mirrors ServeChallenge's chain for this axis -- list
// default, then the operator's own row, then the upstream group, then the
// preset, each overriding the one before -- because the two have to agree on
// which UAs get denied ahead of the cookie and which merely get challenged.
// TestHardDenyRenderMatchesTheDaemon holds them together.
//
// A pattern reachable through more than one source is emitted when ANY of them
// says deny.  That is deliberate: the alternative is a request nginx lets past
// on a technicality that the daemon would then have denied, and this axis
// exists precisely because "let past on a technicality" is the bug.
func hardDenyUAPatterns(s settings.Settings, upstreamBlack []string) []string {
	return uaPatternsWhereAction(s, upstreamBlack, func(act string) bool {
		return act == settings.RateChallengeDeny
	})
}

// captchaGradeUAPatterns: the listed UAs whose resolved chain ends in a
// CAPTCHA.  Rendered into $unmask_ua_needs_captcha, which narrows the pass
// cookie's exemption for exactly those UAs -- see the map in http.inc.
//
// A blank action resolves to the install's default chain, which out of the box
// is pow_then_captcha, so a plain "list this UA" row lands here.  That is the
// operator's own statement that the UA must clear a CAPTCHA, and completing
// such a chain issues a CAPTCHA-grade cookie (the proof-of-work leg issues
// none), so an ordinary visitor on the rule is unaffected.
func captchaGradeUAPatterns(s settings.Settings, upstreamBlack []string) []string {
	return uaPatternsWhereAction(s, upstreamBlack, func(act string) bool {
		return act == settings.RateChallengeCaptchaOnly || act == settings.RateChallengePoWThenCaptcha
	})
}

// uaPatternsWhereAction walks every source of challenge-target UA patterns
// (presets, the operator's own rows, upstream rescue groups turned black) and
// returns those whose RESOLVED action satisfies want.  One walk shared by the
// callers above: two copies of this traversal would drift the moment a fourth
// pattern source appears, and each caller would be wrong in its own way.
func uaPatternsWhereAction(s settings.Settings, upstreamBlack []string, want func(act string) bool) []string {
	ct := s.Nginx.ChallengeTargets
	def := s.UABlacklistChain()
	denies := func(act string) bool {
		act = strings.TrimSpace(act)
		if act == "" {
			act = def
		}
		return want(act)
	}
	out := []string{}
	seen := map[string]bool{}
	add := func(p string) {
		if p = trimPattern(p); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	disabled := toSet(ct.DisabledPresets)
	for _, g := range ChallengeTargetGroups {
		if disabled[g.ID] || EnforcementHeld(s.Nginx, g.AddedIn) {
			continue
		}
		if denies(ct.PresetAction[g.ID]) {
			for _, p := range g.Patterns {
				add(p)
			}
		}
	}
	for i, p := range ct.Extra {
		if i < len(ct.ExtraDisabled) && ct.ExtraDisabled[i] {
			continue
		}
		act := ""
		if i < len(ct.ExtraAction) {
			act = ct.ExtraAction[i]
		}
		if denies(act) {
			add(p)
		}
	}
	// Upstream crawlers resolved to "black" -- a whole group, or a crawler
	// set on its own -- take their group's action, or the list default when
	// the group pinned none.  upstreamBlack is already the deduped pattern
	// set, so walk the catalogue only to find which group each pattern came
	// from.
	sb := s.Nginx.SearchBots
	inBlack := toSet(upstreamBlack)
	groups := classify.UpstreamRescueList()
	cats := make([]string, 0, len(groups))
	for cat := range groups {
		cats = append(cats, cat)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		if !denies(sb.UpstreamGroupAction[cat]) {
			continue
		}
		for _, e := range groups[cat] {
			if inBlack[e.Pattern] && classify.ResolvePatternMode(cat, e.Pattern, sb.UpstreamGroupMode, sb.UpstreamPatternMode) == classify.GroupModeBlack {
				add(e.Pattern)
			}
		}
	}
	return out
}

// collectUpstreamPatternsByMode walks the upstream rescue groups and returns
// the patterns that should land in the white map and the black map
// respectively, plus the guarded notification-preview patterns.  Each crawler
// resolves through classify.ResolvePatternMode: the mode the operator set for
// it on its own, else its group's.  Patterns in rangeVerified are skipped on
// the white side only: their rescue is carried by the vendor's IP-range
// presets (geo $is_bypass_ip), not by the UA string; rangeVerifiedWhite counts
// them for the conf comment that explains the missing lines.
func collectUpstreamPatternsByMode(sb settings.SearchBotsConfig, rangeVerified map[string]bool) (white, black, guarded []string, rangeVerifiedWhite int) {
	groups := classify.UpstreamRescueList()
	// Iterate categories in sorted order: groups is a map, and Go map
	// iteration is randomized, so ranging it directly makes the rendered
	// pattern list non-deterministic (= the same settings produce different
	// conf bytes each render).  Sorting the keys makes render deterministic,
	// which the settings-save conf-diff relies on.
	cats := make([]string, 0, len(groups))
	for cat := range groups {
		cats = append(cats, cat)
	}
	sort.Strings(cats)
	whiteSeen := map[string]bool{}
	blackSeen := map[string]bool{}
	verifiedSeen := map[string]bool{}
	for _, cat := range cats {
		for _, e := range groups[cat] {
			if e.Pattern == "" {
				continue
			}
			switch classify.ResolvePatternMode(cat, e.Pattern, sb.UpstreamGroupMode, sb.UpstreamPatternMode) {
			case classify.GroupModeWhite:
				// Guarded tags never join the plain UA whitelist: their rescue
				// requires the TLS-stack condition too (see the template's
				// $unmask_notif_preview_ua composite), because these clients
				// call from residential device IPs with no vendor ranges and
				// the UA alone is the whole spoof surface.
				if cat == classify.NotificationPreviewTag {
					guarded = append(guarded, e.Pattern)
					continue
				}
				if rangeVerified[e.Pattern] {
					if !verifiedSeen[e.Pattern] {
						verifiedSeen[e.Pattern] = true
						rangeVerifiedWhite++
					}
					continue
				}
				if !whiteSeen[e.Pattern] {
					whiteSeen[e.Pattern] = true
					white = append(white, e.Pattern)
				}
			case classify.GroupModeBlack:
				if !blackSeen[e.Pattern] {
					blackSeen[e.Pattern] = true
					black = append(black, e.Pattern)
				}
			}
		}
	}
	return white, black, guarded, rangeVerifiedWhite
}

func defStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// mergeBypassIPs: merge the official presets (= enabled) + user row-UI
// entries (= disabled[i]=false).  Order is preset -> user.  Deduplicated.
func mergeBypassIPs(s settings.Settings) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, p := range FlattenBypassPresets(EffectiveBypassIPPresets(s.Nginx)) {
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range ownBypassRows(s.Nginx) {
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// ownBypassRows: the bypass addresses the operator wrote, without the rows
// switched off.
func ownBypassRows(n settings.Nginx) []string {
	return sanitizeBypassIPs(n.BypassIPs, n.BypassIPsDisabled)
}

// sanitizeBypassIPs: validate BypassIPs while skipping rows where
// Disabled[i]=true (= don't emit temporarily-OFF rows into rendered conf).
func sanitizeBypassIPs(ips []string, disabled []bool) []string {
	out := make([]string, 0, len(ips))
	seen := map[string]bool{}
	for i, x := range ips {
		x = strings.TrimSpace(x)
		if x == "" || seen[x] {
			continue
		}
		if i < len(disabled) && disabled[i] {
			continue
		}
		if _, _, err := net.ParseCIDR(x); err != nil {
			if ip := net.ParseIP(x); ip == nil {
				continue
			}
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}

// sanitizeIPs: validate each bypass_ips element as IP or CIDR and keep
// it.  Invalid values are sunk into a black hole (= prevent nginx
// startup failure).  Input order is preserved (= the order the
// operator wrote them in yml = the order shown in the web textarea).
// statsExcludeList returns the operator's StatsExcludeIPs plus the private-
// network CIDRs when the preset is on (appended, not stored — the config keeps
// only the toggle + the custom list).
func statsExcludeList(n settings.Nginx) []string {
	if !n.StatsExcludePrivateNetworks && !n.StatsExcludeGCPLBHC {
		return n.StatsExcludeIPs
	}
	out := append([]string{}, n.StatsExcludeIPs...)
	if n.StatsExcludePrivateNetworks {
		out = append(out, PrivateNetworkCIDRs...)
	}
	if n.StatsExcludeGCPLBHC {
		out = append(out, GCPLBHealthCheckCIDRs...)
	}
	return out
}

func sanitizeIPs(xs []string) []string {
	out := make([]string, 0, len(xs))
	seen := map[string]bool{}
	for _, x := range xs {
		x = strings.TrimSpace(x)
		if x == "" || seen[x] {
			continue
		}
		if _, _, err := net.ParseCIDR(x); err != nil {
			if ip := net.ParseIP(x); ip == nil {
				continue
			}
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}

// Reject values containing quoting / control characters.  Prevents
// putting newlines or `"` into config.yml from breaking an nginx
// directive.  Regex metacharacters (= including backslashes) are
// allowed so that legitimate regexes like /wp-login\.php /
// ^/admin\.php aren't rejected.
// resolveGlobalAction: per-axis setting → "pow_only" strict default.
// Returned verbatim into http.inc so nginx can decide whether to challenge
// ($action != "pass") without duplicating the resolution table.
func resolveGlobalAction(axis string) string {
	if axis != "" {
		return axis
	}
	return "pow_only"
}

// staleBrowserPattern builds the nginx regex the $unmask_stale_browser map
// tests $http_user_agent against.  A UA is stale when its Chromium-family or
// Firefox major is at least lag behind that family's current stable, i.e.
// major <= current-lag.  The pattern matches a `Chrome/<major>.` /
// `Firefox/<major>.` token for every stale major (skipping the exempt
// Firefox ESR major), so it mirrors classify.IsStaleBrowser exactly (the
// daemon side) while running as a pure nginx map (the native gate needs no
// plugin call).  Safari carries neither token and is out of scope by design
// (see classify.IsStaleBrowser).
//
// An explicit alternation (not a hand-rolled numeric-range regex) is used on
// purpose: it is obviously correct, unit-tested against the same threshold the
// daemon uses, and compiled once by nginx.  The trailing `\.` anchors the
// major so Chrome/50. never matches the "5" alternative and Chrome/1400. never
// matches "140".  Returns "" when no positive major qualifies in either
// family, signalling the caller to leave the tier off.
func staleBrowserPattern(curChrome, curFirefox int, ffESRExempt []int, lagChrome, lagFirefox int) string {
	var fams []string
	if alt := staleMajorAlternation(curChrome-lagChrome, nil); alt != "" {
		fams = append(fams, "Chrome/(?:"+alt+")")
	}
	if alt := staleMajorAlternation(curFirefox-lagFirefox, ffESRExempt); alt != "" {
		fams = append(fams, "Firefox/(?:"+alt+")")
	}
	if len(fams) == 0 {
		return ""
	}
	return `(?:` + strings.Join(fams, "|") + `)\.`
}

// staleMajorAlternation lists every major from threshold down to 1 as a regex
// alternation, skipping the exempt majors; "" when threshold < 1.
func staleMajorAlternation(threshold int, exempt []int) string {
	if threshold < 1 {
		return ""
	}
	skip := map[int]bool{}
	for _, e := range exempt {
		skip[e] = true
	}
	majors := make([]string, 0, threshold)
	for m := threshold; m >= 1; m-- {
		if skip[m] {
			continue
		}
		majors = append(majors, strconv.Itoa(m))
	}
	return strings.Join(majors, "|")
}

var controlChars = regexp.MustCompile(`[\x00-\x1f"]`)

// patternControlChars: what still drops a pattern (trimPattern).
var patternControlChars = regexp.MustCompile(`[\x00-\x1f]`)

// trimPattern is trimSpaceAndQuotes for a pattern the template renders
// through rx: the quote stays, as the key it is written in is quoted for it
// (nginxQuote), so a pattern with one in it renders instead of vanishing
// here under a green "saved" -- which is what happened to a literal UA with
// a quote.  A control character, which no key has a use for, still drops
// the pattern whole rather than rendering a different one.
func trimPattern(s string) string {
	s = strings.TrimRight(strings.TrimLeft(s, " \t"), " \t\r")
	if patternControlChars.MatchString(s) {
		return ""
	}
	return s
}

func trimSpaceAndQuotes(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	if controlChars.MatchString(s) {
		return ""
	}
	return s
}

// HardDenyUAPatternsForTest exposes hardDenyUAPatterns to the handlers package,
// which owns the daemon-side answer to the same question.  The two are held
// together by TestHardDenyRenderMatchesTheDaemon; without a way to call this
// one from there, the only thing pinning them would be that the same person
// happened to edit both.
func HardDenyUAPatternsForTest(s settings.Settings) []string {
	_, black, _, _ := collectUpstreamPatternsByMode(s.Nginx.SearchBots, map[string]bool{})
	return hardDenyUAPatterns(s, black)
}
