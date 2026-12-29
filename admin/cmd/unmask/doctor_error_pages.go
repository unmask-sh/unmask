package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// A site's error pages, with Web Bot Auth or Privacy Pass on.
//
// A request whose signature or token the daemon has verified starts over at the
// address it came in by (server.inc, @unmask_vouched_*).  nginx takes that for
// a redirect of its own, and an `internal` location is open to one.  So
// server.inc sends the request there by way of an error page: nginx follows
// one for each request, and gives a bare 403 to one that has had the site's.
//
// Two ways of writing a site do not go with that.  Both have an error page that
// ends at a location with a name, behind the challenge.
//
//	recursive_error_pages on;
//	error_page 404 = @app;
//	location /files/ { internal; }
//
// A visitor's own request is refused /files/ and goes on to @app.  Here nginx
// follows any number of error pages, and serves the verified one the file.
//
//	location / { root /srv/www; error_page 404 = @app; }
//	location @app { include protect.inc; }
//
// The challenge is met after the site's error page, and every verified request
// that comes to it ends in the 403.

// errorPagesMet lists the locations of an `nginx -T` dump that are written in
// the first way (opened) and in the second (refused), in servers that let a
// verified request through.
func errorPagesMet(dump string) (opened, refused []string) {
	f := readConfFiles(dump)
	if len(f.names) == 0 {
		return nil, nil
	}
	add := func(list *[]string, n placedNode) {
		at := fmt.Sprintf("%s:%d `%s`", n.file, n.Line, truncLine(strings.Join(n.Words, " ")))
		if !slices.Contains(*list, at) { // a snippet of two servers is one place to edit
			*list = append(*list, at)
		}
	}
	top, servers, _ := f.block(f.trees[f.names[0]], f.names[0])
	for _, srv := range servers {
		own, inner, _ := f.block(srv.Children, srv.file)
		if !slices.ContainsFunc(inner, func(n placedNode) bool {
			return strings.HasPrefix(locationPath(n.Words), "@unmask_vouched_")
		}) {
			continue
		}
		whole := slices.ContainsFunc(own, isProtectInclude)
		locs := f.locations(inner, siteLocation{})
		// judged: a location with a name whose requests meet the challenge.
		judged := func(name string) bool {
			return slices.ContainsFunc(locs, func(l siteLocation) bool {
				return locationPath(l.Words) == name && (whole || l.covered)
			})
		}
		// walk: around holds what is said in the blocks around, innermost first.
		var walk func(inner []placedNode, around [][]nginxconf.ConfNode)
		walk = func(inner []placedNode, around [][]nginxconf.ConfNode) {
			for _, n := range inner {
				if unmaskLocation.MatchString(locationPath(n.Words)) {
					continue
				}
				own, nested, _ := f.block(n.Children, n.file)
				blocks := append([][]nginxconf.ConfNode{own}, around...)
				walk(nested, blocks)
				internal := len(inForce("internal", blocks)) > 0
				recursive := slices.ContainsFunc(inForce("recursive_error_pages", blocks), func(l nginxconf.ConfNode) bool {
					return slices.Contains(l.Words, "on")
				})
				if internal != recursive || !internal && (whole || slices.ContainsFunc(own, isProtectInclude)) {
					continue
				}
				if slices.ContainsFunc(inForce("error_page", blocks), func(l nginxconf.ConfNode) bool {
					return judged(l.Words[len(l.Words)-1]) && (!internal || slices.Contains(l.Words, "404"))
				}) {
					if internal {
						add(&opened, n)
					} else {
						add(&refused, n)
					}
				}
			}
		}
		walk(inner, [][]nginxconf.ConfNode{own, top})
	}
	return opened, refused
}

// inForce: the lines for word that hold in a block, its own or, where it has
// none, those of the nearest block around it that has.
func inForce(word string, blocks [][]nginxconf.ConfNode) []nginxconf.ConfNode {
	for _, block := range blocks {
		var lines []nginxconf.ConfNode
		for _, n := range block {
			if n.Words[0] == word {
				lines = append(lines, n)
			}
		}
		if len(lines) > 0 {
			return lines
		}
	}
	return nil
}

// warnErrorPages: the doctor's lines for errorPagesMet.
func warnErrorPages(dump string, addWarn func(t, m string)) {
	opened, refused := errorPagesMet(dump)
	const title, apply = "nginx error pages", ", then `sudo nginx -t && sudo nginx -s reload`."
	if len(opened) > 0 {
		addWarn(title, "an `internal` location is open to a visitor whose signature (Web Bot Auth) or token (Privacy Pass) verifies: "+strings.Join(opened, "; ")+".  "+
			"Its 404 goes on by error_page to a location behind the challenge, and with recursive_error_pages on nginx takes the visitor's request, once verified, for one of its own.  "+
			"Write `recursive_error_pages off;` in that location"+apply)
	}
	if len(refused) > 0 {
		addWarn(title, "a visitor whose signature (Web Bot Auth) or token (Privacy Pass) verifies gets nginx's 403: "+strings.Join(refused, "; ")+".  "+
			"The challenge is in the location its error_page goes on to, and nginx follows one error page for each request.  "+
			"Write `recursive_error_pages on;` in that location"+apply)
	}
}
