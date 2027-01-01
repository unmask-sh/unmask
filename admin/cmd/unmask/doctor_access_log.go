package main

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// A site's own access log, and server.inc.
//
// server.inc has an access_log line, the one the daemon counts by, and nginx
// gives a server those of the http block only while it has none itself.  Many a
// site is written that way: nginx.conf as every package ships it has the one
// line `access_log /var/log/nginx/access.log main;`, and the server blocks have
// none.  Such a site writes nothing there from the day it includes server.inc.
// The file just stops growing, and what reads it (a log analyser, a program that
// bans by it) sees no visits any more.  A line cannot be added to those of the
// block above, so the way out is the operator's: the same line in the server.

// lostAccessLogs lists the servers of an `nginx -T` dump that include
// server.inc and write no log of their own, in no location either, where the
// http block has one, and the lines of the http block.
func lostAccessLogs(dump string) (servers, lines []string) {
	f := readConfFiles(dump)
	if len(f.names) == 0 {
		return nil, nil
	}
	logs := func(own []nginxconf.ConfNode) (site []string, unmask, off bool) {
		for _, n := range own {
			switch {
			case n.Words[0] != "access_log":
			case slices.Contains(n.Words, "unmask_minimal"):
				unmask = true
			case slices.Contains(n.Words, "off"):
				off = true
			default:
				site = append(site, confLine(n.Words))
			}
		}
		return site, unmask, off
	}
	// within: a location among inner, or one written in it, has a log.
	var within func(inner []placedNode) bool
	within = func(inner []placedNode) bool {
		return slices.ContainsFunc(inner, func(n placedNode) bool {
			own, nested, _ := f.block(n.Children, n.file)
			site, _, _ := logs(own)
			return len(site) > 0 || within(nested)
		})
	}
	for _, n := range f.trees[f.names[0]] {
		if !n.Block || len(n.Words) == 0 || n.Words[0] != "http" {
			continue // a stream block has logs and servers too
		}
		top, inner, _ := f.block(n.Children, f.names[0])
		site, _, off := logs(top)
		if off || len(site) == 0 {
			continue
		}
		lines = site
		for _, srv := range inner {
			// The gateway container's servers are unmask's own: they never wrote
			// such a log, and a line added there is gone at the next start.
			if b := path.Base(srv.file); b == "unmask-gateway.conf" || b == "gateway-vhosts.inc" {
				continue
			}
			own, places, _ := f.block(srv.Children, srv.file)
			if mine, unmask, off := logs(own); !unmask || off || len(mine) > 0 || within(places) {
				continue
			}
			at := fmt.Sprintf("%s:%d", srv.file, srv.Line)
			if i := slices.IndexFunc(own, func(n nginxconf.ConfNode) bool { return n.Words[0] == "server_name" }); i >= 0 {
				at += fmt.Sprintf(" (%s)", truncLine(strings.Join(own[i].Words, " ")))
			}
			servers = append(servers, at)
		}
	}
	return servers, lines
}

// confLine: a statement as it can be written into nginx's configuration.
func confLine(words []string) string {
	var b strings.Builder
	for i, w := range words {
		if i > 0 {
			b.WriteByte(' ')
		}
		if w == "" || strings.ContainsAny(w, " \t;{}#'\"") {
			w = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(w) + `"`
		}
		b.WriteString(w)
	}
	return b.String() + ";"
}

// warnAccessLogs: the doctor's line for lostAccessLogs.
func warnAccessLogs(dump string, addWarn func(t, m string)) {
	servers, lines := lostAccessLogs(dump)
	if len(servers) == 0 {
		return
	}
	shown, more := servers, ""
	const show = 5
	if len(servers) > show {
		shown, more = servers[:show], fmt.Sprintf("; and %d more", len(servers)-show)
	}
	addWarn("nginx access log", fmt.Sprintf("%d %s nothing into an access log of the site's own: %s%s.  "+
		"nginx uses the access_log of the http block only for a server that has none itself, and server.inc has one, the lines the daemon counts by.  "+
		"To have the site's log back, write `%s` into the server block, then `sudo nginx -t && sudo nginx -s reload`.",
		len(servers), plural(len(servers), "server writes", "servers write"), strings.Join(shown, "; "), more, strings.Join(lines, " ")))
}
