package main

import (
	"fmt"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// forwardAuthLastRelease is the last release that carries forward-auth: the
// one after it removes the decision endpoint, the packaged
// /etc/unmask/forward-auth/ files and the Apache integration.
const forwardAuthLastRelease = "0.1.61"

// forwardAuthFiles lists the files of an `nginx -T` dump that hand the
// decision to the daemon the forward-auth way: an `auth_request
// /_unmask/check;` outside a comment, the line the packaged protect.inc and
// the snippet in the source tree both wire.  The module's own detours for Web
// Bot Auth and Privacy Pass are auth_requests too, to /_unmask/_signed_verify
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
			if w == "auth_request" && i+1 < len(f) && strings.TrimSuffix(f[i+1], ";") == "/_unmask/check" {
				return true
			}
		}
	}
	return false
}

// checkForwardAuthDeprecated tells an install that still decides through
// forward-auth that this is the last release to carry it.  It speaks only
// where forward-auth is wired -- nginx, by what forwardAuthFiles finds in the
// configuration; Apache, by the LuaHookAccessChecker checkApacheConnPeer
// found -- and says nothing on an install of the module, which is every
// other one.  An operator who never reads the upgrade notes meets the
// removal here first, a release ahead of it.
func checkForwardAuthDeprecated(s settings.Settings, apache bool, addWarn func(t, m string)) {
	var where []string
	if files := forwardAuthFiles(nginxDumpRealIP(s)); len(files) > 0 {
		where = append(where, "nginx: auth_request /_unmask/check in "+strings.Join(files, ", "))
	}
	if apache {
		where = append(where, "Apache: LuaHookAccessChecker")
	}
	if len(where) == 0 {
		return
	}
	dir := strings.TrimSpace(s.Nginx.OutputDir)
	if dir == "" {
		dir = nginxconf.DefaultOutputDir
	}
	addWarn("forward-auth", fmt.Sprintf(
		"this install decides through forward-auth (%s), which is deprecated: unmask %s is the last release that carries it, and the release after it removes the decision endpoint, the packaged /etc/unmask/forward-auth/ files and the Apache integration. Move to the nginx module -- install unmask-plugin-nginx, then include %s/server.inc and %s/protect.inc in place of the forward-auth ones -- or put the gateway container in front of this server (https://unmask.sh/install/#gateway). UPGRADING.md has the steps.",
		strings.Join(where, "; "), forwardAuthLastRelease, dir, dir))
}
