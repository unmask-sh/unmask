package main

import (
	"context"
	"fmt"
	iofs "io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// forwardAuthRemovedIn is the release that removed forward-auth.  Its
// endpoint stays only for the module's credential detours and answers pass
// to everything else: a web server still wired the old way lets every
// request through.
const forwardAuthRemovedIn = "0.1.62"

// forwardAuthFilesRemovedIn is the release that stopped shipping what
// forward-auth was wired with: unmask-web-nginx's two include files and the
// whole of unmask-web-apache.  Where the upgrade took them away, an nginx
// that includes them no longer loads its configuration, and an Apache hook
// that names the Lua file fails its site's requests.
const forwardAuthFilesRemovedIn = "0.1.63"

// pathGone reports a path that is not on this host.  A variable, for tests.
var pathGone = func(p string) bool {
	_, err := os.Stat(p)
	return os.IsNotExist(err)
}

// forwardAuthFiles lists the files of an `nginx -T` dump that wire
// forward-auth: an `auth_request /_unmask/check;`, or an include of the
// packaged forward-auth files (/etc/unmask/forward-auth/) or of a
// forward-auth snippet the main package shipped under
// /usr/share/unmask/snippets/, outside a comment.  The include counts on its
// own because the file it names may be gone with the package, and the line
// is then all that is left to find.  The module's own detours for Web Bot
// Auth and Privacy Pass are auth_requests too, to /_unmask/_signed_verify
// and /_unmask/_pat_verify: they are not forward-auth, and do not match.
func forwardAuthFiles(dump string) []string {
	names, bodies := dumpFiles(dump)
	var out []string
	for i, body := range bodies {
		if fileCallsForwardAuth(body) {
			out = append(out, names[i])
		}
	}
	return out
}

func fileCallsForwardAuth(body string) bool {
	for _, ln := range strings.Split(body, "\n") {
		f := strings.Fields(ln)
		for i, w := range f {
			if strings.HasPrefix(w, "#") {
				break // the rest of the line is a comment
			}
			if i+1 >= len(f) {
				break
			}
			arg := strings.Trim(strings.TrimSuffix(f[i+1], ";"), `"'`)
			switch {
			case w == "auth_request" && arg == "/_unmask/check":
				return true
			case w == "include" && isForwardAuthInclude(arg):
				return true
			}
		}
	}
	return false
}

// forwardAuthIncludesGone lists the forward-auth files the dump's includes
// name (outside a comment) that are not on this host, each once.  nginx
// refuses a configuration whose include names a missing file; a pattern
// that matches nothing it accepts, so a glob is not listed.
func forwardAuthIncludesGone(dump string) []string {
	_, bodies := dumpFiles(dump)
	seen := map[string]bool{}
	var out []string
	for _, body := range bodies {
		for _, ln := range strings.Split(body, "\n") {
			f := strings.Fields(ln)
			for i, w := range f {
				if strings.HasPrefix(w, "#") || i+1 >= len(f) {
					break
				}
				arg := strings.Trim(strings.TrimSuffix(f[i+1], ";"), `"'`)
				if w != "include" || !isForwardAuthInclude(arg) || strings.ContainsAny(arg, "*?[") || seen[arg] {
					continue
				}
				seen[arg] = true
				if pathGone(arg) {
					out = append(out, arg)
				}
			}
		}
	}
	return out
}

// isForwardAuthInclude: an include of what the packages installed for
// forward-auth.
func isForwardAuthInclude(p string) bool {
	if strings.HasPrefix(p, "/etc/unmask/forward-auth/") {
		return true
	}
	dir, file := path.Split(p)
	return dir == "/usr/share/unmask/snippets/" && strings.Contains(file, "forward-auth")
}

// apacheConfRoots are the httpd configuration trees doctor reads for the
// Apache hook: RHEL-family, then Debian-family and Alpine.
var apacheConfRoots = []string{"/etc/httpd", "/etc/apache2"}

// apacheWebConfs are where unmask-web-apache put its snippet: RHEL, Debian
// (conf-available, enabled through conf-enabled) and Alpine.
var apacheWebConfs = []string{
	"/etc/httpd/conf.d/unmask-web.conf",
	"/etc/apache2/conf-available/unmask-web.conf",
	"/etc/apache2/conf-enabled/unmask-web.conf",
	"/etc/apache2/conf.d/unmask-web.conf",
}

// apacheHookFiles lists the httpd configuration files with an active
// LuaHookAccessChecker that names unmask: the line that hands each request
// to the daemon the forward-auth way.  A best-effort line scan of the .conf
// files (doctor cannot parse vhost blocks); comment lines are skipped, so the
// snippet's commented example does not count.  gone lists the Lua files those
// lines name that are not on this host, each once: the link
// unmask-web-apache installed goes with the package.
func apacheHookFiles() (out, gone []string) {
	seen := map[string]bool{}
	for _, root := range apacheConfRoots {
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d iofs.DirEntry, err error) error {
			if err != nil {
				return nil // best-effort: skip what cannot be read
			}
			if d.IsDir() {
				// Debian loads only what *-enabled links to: a hook in a
				// file nothing enables is not wired, and an enabled one is
				// found, once, through its link.
				if p != root && strings.HasSuffix(d.Name(), "-available") {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.ToLower(filepath.Ext(p)) != ".conf" {
				return nil
			}
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return nil
			}
			for _, line := range strings.Split(string(b), "\n") {
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "#") {
					continue
				}
				if strings.Contains(t, "LuaHookAccessChecker") && strings.Contains(t, "unmask") {
					out = append(out, p)
					if f := strings.Fields(t); len(f) > 1 && f[0] == "LuaHookAccessChecker" {
						lua := strings.Trim(f[1], `"'`)
						if !seen[lua] && pathGone(lua) {
							gone = append(gone, lua)
						}
						seen[lua] = true
					}
					break
				}
			}
			return nil
		})
	}
	return out, gone
}

// apachePackageInstalled names the package manager that reports
// unmask-web-apache installed, "" when none does (or none can be asked).
var apachePackageInstalled = func() string {
	const pkg = "unmask-web-apache"
	run := func(name string, args ...string) (string, bool) {
		bin, err := exec.LookPath(name)
		if err != nil {
			return "", false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, bin, args...).Output()
		return string(out), err == nil
	}
	if _, ok := run("rpm", "-q", pkg); ok {
		return "rpm"
	}
	// dpkg -s also answers for a package removed with its configuration
	// kept; only "install ok installed" is installed.
	if out, ok := run("dpkg", "-s", pkg); ok && strings.Contains(out, "Status: install ok installed") {
		return "dpkg"
	}
	if _, ok := run("apk", "info", "-e", pkg); ok {
		return "apk"
	}
	return ""
}

// checkForwardAuthRemoved tells an install whose web server still hands
// requests to the daemon the forward-auth way that it is not protected: an
// error naming the file that does it, nginx by what forwardAuthFiles finds in
// the configuration, Apache by its LuaHookAccessChecker.  What is left of the
// Apache package without the hook protects nothing either, and is a warning.
// An install of the module hears nothing.
func checkForwardAuthRemoved(conf nginxConfig, s settings.Settings, addWarn, addErr func(t, m string)) {
	dump := conf.text
	nginxFiles := forwardAuthFiles(dump)
	apacheFiles, luaGone := apacheHookFiles()
	if len(nginxFiles)+len(apacheFiles) > 0 {
		var where, broken, fix []string
		if gone := forwardAuthIncludesGone(dump); len(nginxFiles) > 0 && len(gone) > 0 {
			broken = append(broken, fmt.Sprintf("nginx no longer loads that configuration: it includes %s, which went with unmask %s, so nginx -t fails, and with it the next reload or restart of nginx.",
				strings.Join(gone, ", "), forwardAuthFilesRemovedIn))
		}
		if len(apacheFiles) > 0 && len(luaGone) > 0 {
			broken = append(broken, fmt.Sprintf("Apache fails every request of a site whose hook names %s, which went with the unmask-web-apache package in unmask %s.",
				strings.Join(luaGone, ", "), forwardAuthFilesRemovedIn))
		}
		if len(nginxFiles) > 0 {
			dir := strings.TrimSpace(s.Nginx.OutputDir)
			if dir == "" {
				dir = nginxconf.DefaultOutputDir
			}
			where = append(where, "nginx: "+strings.Join(nginxFiles, ", "))
			fix = append(fix, fmt.Sprintf("Move nginx to the module -- install unmask-plugin-nginx, then include %s/server.inc and %s/protect.inc in place of the forward-auth ones -- or put the gateway container in front of it (https://unmask.sh/install/#gateway).", dir, dir))
		}
		if len(apacheFiles) > 0 {
			where = append(where, "Apache: LuaHookAccessChecker in "+strings.Join(apacheFiles, ", "))
			fix = append(fix, "Put the gateway container in front of Apache (https://unmask.sh/install/#gateway), or serve the site from an nginx with the unmask module, then remove the LuaHookAccessChecker lines.")
		}
		msg := fmt.Sprintf("forward-auth was removed in unmask %s, and this host still sends requests to it (%s): the daemon now answers pass to every one, so nothing that configuration guards is checked.",
			forwardAuthRemovedIn, strings.Join(where, "; "))
		if len(broken) > 0 {
			msg += " " + strings.Join(broken, " ")
		}
		addErr("forward-auth", msg+" "+strings.Join(fix, " ")+" UPGRADING.md has the steps.")
		return
	}
	var left []string
	if by := apachePackageInstalled(); by != "" {
		left = append(left, "the unmask-web-apache package ("+by+")")
	}
	for _, p := range apacheWebConfs {
		if _, err := os.Lstat(p); err == nil {
			left = append(left, p)
		}
	}
	if len(left) > 0 {
		addWarn("forward-auth", fmt.Sprintf(
			"left over from forward-auth for Apache, which unmask %s removed: %s. None of it protects anything now. Once nothing reaches /unmask/ through Apache (the snippet proxies the admin and the challenge pages too), remove it; to protect a site Apache serves, put the gateway container in front of it (https://unmask.sh/install/#gateway). UPGRADING.md has the steps.",
			forwardAuthRemovedIn, strings.Join(left, ", ")))
	}
}
