package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// A single sign-on, or an address.
//
// unmask's own pages are outside a site's single sign-on: server.inc has
// `auth_request off` in them.  A server that asks for one of two things,
//
//	satisfy any;
//	allow 192.0.2.0/24;
//	deny all;
//	auth_request /sso;
//
// leaves those pages with the address list alone.  A visitor from anywhere
// else, whom the site lets in for being signed in, gets nginx's own 403 where
// the challenge would be, and has no way to a pass.  `nginx -t` finds nothing
// wrong with it, and the operator, whose address is on the list, sees nothing.

// signOnOrAddress lists the servers of an `nginx -T` dump that are written so,
// at server level or above it: `satisfy any`, auth_request, and an address
// list or a password.
func signOnOrAddress(dump string) []string {
	f := readConfFiles(dump)
	if len(f.names) == 0 {
		return nil
	}
	var out []string
	top, servers, _ := f.block(f.trees[f.names[0]], f.names[0])
	for _, srv := range servers {
		own, inner, _ := f.block(srv.Children, srv.file)
		// said: what a directive says in the server, handed down where the
		// server has no line of its own.
		said := func(word string) string {
			for _, block := range [][]nginxconf.ConfNode{own, top} {
				for _, n := range block {
					if n.Words[0] == word && len(n.Words) > 1 {
						return strings.Join(n.Words[1:], " ")
					}
				}
			}
			return ""
		}
		sso, password := said("auth_request"), said("auth_basic")
		if said("satisfy") != "any" || sso == "" || sso == "off" || said("deny") == "" && (password == "" || password == "off") {
			continue
		}
		if !slices.ContainsFunc(inner, func(n placedNode) bool {
			in, _, _ := f.block(n.Children, n.file)
			return locationPath(n.Words) == "/unmask/" && says(in, "auth_request", "off")
		}) {
			continue // not unmask's, or rendered before its pages were taken out
		}
		at := fmt.Sprintf("%s:%d", srv.file, srv.Line)
		if name := said("server_name"); name != "" {
			at += " (" + truncLine(name) + ")"
		}
		out = append(out, at)
	}
	return out
}

// warnSignOnOrAddress: the doctor's line for signOnOrAddress.
func warnSignOnOrAddress(dump string, addWarn func(t, m string)) {
	found := signOnOrAddress(dump)
	if len(found) == 0 {
		return
	}
	addWarn("nginx sign-on", fmt.Sprintf("`satisfy any` with auth_request and an address list (or a password) at server level: %s.  "+
		"unmask's own pages are outside the sign-on, so the address list (or the password) is all that is left there: a visitor it does not let in, signed in or not, gets nginx's 403 (or a password prompt) in place of the challenge and cannot get in.  "+
		"Take these lines out of the server block and write them in the site's own locations (in a file each of them includes).",
		strings.Join(found, "; ")))
}
