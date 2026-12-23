package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// What protect.inc covers.
//
// protect.inc decides with set, if and rewrite, and nginx runs those where
// they are written and nowhere else.  At server level that is once for every
// request of the server, before a location is picked.  In a location it is
// that location alone: one written inside it starts without them, and one
// beside it never had them.  With the include in `location / { }`,
// `location ~ \.php$ { }` answers every .php address unjudged, wherever it
// stands -- nginx prefers the regex -- while `nginx -t` passes and the page
// an operator opens to check is challenged.
//
// uncoveredLocations lists these from an `nginx -T` dump: in a server that
// includes protect.inc in a location of the site and not at server level,
// each location without it that
//   - hands its requests on: a *_pass directive, its own or that of the named
//     location its try_files or error_page ends at;
//   - serves files and is written inside one that includes protect.inc,
//     where it reads as covered.  Files beside that one are left out in
//     plain sight.
//
// Not listed: a location only nginx enters (internal), one closed with
// `deny all`, one whose address a bypass path lets through either way, and one
// that picks a page's images, scripts and style sheets by their extensions.
// Nor is one that includes a file the dump lacks: what that file says is not
// known.

// confFiles is the configuration of an `nginx -T` dump, file by file.
type confFiles struct {
	names []string // nginx.conf first
	trees map[string][]nginxconf.ConfNode
}

// placedNode: a statement and the file it is written in.
type placedNode struct {
	nginxconf.ConfNode
	file string
}

// siteLocation: a location of the site, with what uncoveredLocations asks.
type siteLocation struct {
	placedNode
	own     []nginxconf.ConfNode
	covered bool // includes protect.inc
	inside  bool // is written in one that does
	whole   bool // every file it includes is in the dump
	shut    bool // internal or `deny all`, which nginx hands down
}

// unmaskLocation: the locations server.inc brings along.
var unmaskLocation = regexp.MustCompile(`^(/_?unmask/|@unmask_)`)

// pageParts: the regex of a location for the files a page is made of.
var pageParts = regexp.MustCompile(`(?i)\b(css|js|png|jpe?\??g|gif|svg|ico|woff2?)\b`)

func readConfFiles(dump string) confFiles {
	f := confFiles{trees: map[string][]nginxconf.ConfNode{}}
	names, bodies := dumpFiles(dump)
	for i, name := range names {
		if name == "" {
			continue // what stands before the first file
		}
		f.names = append(f.names, name)
		f.trees[name] = nginxconf.ParseConf(bodies[i])
	}
	return f
}

// included: the files an include names.  known is false when the dump lacks
// the one it names; a pattern may match none.
func (f confFiles) included(arg string) (names []string, known bool) {
	if !filepath.IsAbs(arg) {
		arg = filepath.Join(filepath.Dir(f.names[0]), arg)
	}
	for _, name := range f.names {
		if ok, _ := filepath.Match(filepath.Clean(arg), filepath.Clean(name)); ok {
			names = append(names, name)
		}
	}
	return names, len(names) > 0 || strings.ContainsAny(arg, "*?[")
}

// block reads the statements of a block as nginx does: an include stands for
// what its files say, an `if` for what it holds.  own is what the block says
// itself, inner the locations written in it (the servers, for a whole
// configuration), each to be read by itself.  whole is false when a file it
// includes is not in the dump.  chain: the files being read, innermost last.
func (f confFiles) block(nodes []nginxconf.ConfNode, chain ...string) (own []nginxconf.ConfNode, inner []placedNode, whole bool) {
	whole = true
	read := func(nodes []nginxconf.ConfNode, chain ...string) {
		o, i, w := f.block(nodes, chain...)
		own, inner, whole = append(own, o...), append(inner, i...), whole && w
	}
	for _, n := range nodes {
		switch {
		case len(n.Words) == 0:
		case n.Block && (n.Words[0] == "location" || n.Words[0] == "server"):
			inner = append(inner, placedNode{n, chain[len(chain)-1]})
		case n.Block && n.Words[0] == "limit_except":
			// Its `deny all` is for the methods it does not name.
		case n.Block:
			read(n.Children, chain...)
		case n.Words[0] != "include" || len(n.Words) != 2 || isProtectInclude(n):
			own = append(own, n)
		default:
			names, known := f.included(n.Words[1])
			whole = whole && known
			for _, name := range names {
				if !slices.Contains(chain, name) { // a loop, which nginx refuses
					read(f.trees[name], append(slices.Clip(chain), name)...)
				}
			}
		}
	}
	return own, inner, whole
}

// locations: the site's locations among inner and those written in them.  in
// is the block around them.
func (f confFiles) locations(inner []placedNode, in siteLocation) []siteLocation {
	var out []siteLocation
	for _, n := range inner {
		if unmaskLocation.MatchString(locationPath(n.Words)) {
			continue
		}
		own, nested, whole := f.block(n.Children, n.file)
		l := siteLocation{
			placedNode: n,
			own:        own,
			covered:    slices.ContainsFunc(own, isProtectInclude),
			inside:     in.covered || in.inside,
			whole:      whole,
			shut:       says(own, "internal") || says(own, "deny", "all") || in.shut && !says(own, "allow"),
		}
		out = append(append(out, l), f.locations(nested, l)...)
	}
	return out
}

// says: one of the statements starts with these words.
func says(own []nginxconf.ConfNode, words ...string) bool {
	return slices.ContainsFunc(own, func(n nginxconf.ConfNode) bool {
		return len(n.Words) >= len(words) && slices.Equal(n.Words[:len(words)], words)
	})
}

// locationPath: the address, or the @name, a location is written for; "" for
// a regex.
func locationPath(words []string) string {
	if _, regex := locationRegex(words); regex || len(words) < 2 {
		return ""
	}
	return strings.TrimLeft(words[len(words)-1], "=^~")
}

// passDirective: the *_pass directive a block hands its requests on with.
func passDirective(own []nginxconf.ConfNode) string {
	for _, n := range own {
		if strings.HasSuffix(n.Words[0], "_pass") {
			return n.Words[0]
		}
	}
	return ""
}

// answers: what l answers with unjudged -- the directive that hands its
// requests on, or "files" -- and "" for nothing worth naming.  locs: the
// server's locations.
func (l siteLocation) answers(locs []siteLocation) string {
	if d := passDirective(l.own); d != "" {
		return d
	}
	re, _ := locationRegex(l.Words)
	files := l.inside && !pageParts.MatchString(re) && !says(l.own, "return") && !says(l.own, "rewrite")
	for _, n := range l.own {
		if n.Words[0] != "try_files" && n.Words[0] != "error_page" {
			continue
		}
		to := n.Words[len(n.Words)-1]
		if strings.HasPrefix(to, "@") && slices.ContainsFunc(locs, func(t siteLocation) bool {
			return locationPath(t.Words) == to && !t.covered && t.whole && passDirective(t.own) != ""
		}) {
			return n.Words[0] + " " + to
		}
		if n.Words[0] == "try_files" && (strings.HasPrefix(to, "@") || strings.HasPrefix(to, "/")) {
			files = false // what is no file is answered there, and judged there
		}
	}
	if files {
		return "files"
	}
	return ""
}

// letThrough: a bypass path passes what l answers, with the include or
// without.  A row for the prefix alone (`^/$`) is not one for all below it.
func (l siteLocation) letThrough(let *nginxconf.LetDetail) bool {
	path := locationPath(l.Words)
	if path == "" {
		return false
	}
	if !strings.HasPrefix(l.Words[1], "=") {
		path += "x"
	}
	return let.Path("", path) != ""
}

// uncoveredLocations: see the comment at the top of the file.  The ones that
// hand requests on come first.
func uncoveredLocations(dump string, n settings.Nginx) []string {
	f := readConfFiles(dump)
	if len(f.names) == 0 {
		return nil
	}
	let := nginxconf.NewLetDetail(n)
	var handing, serving []string
	_, servers, _ := f.block(f.trees[f.names[0]], f.names[0])
	for _, srv := range servers {
		own, inner, _ := f.block(srv.Children, srv.file)
		if slices.ContainsFunc(own, isProtectInclude) {
			continue // at server level: every location is covered
		}
		locs := f.locations(inner, siteLocation{shut: says(own, "deny", "all")})
		if !slices.ContainsFunc(locs, func(l siteLocation) bool { return l.covered }) {
			continue // unmask judges nothing here, and nobody is led to think so
		}
		for _, l := range locs {
			if l.covered || !l.whole || l.shut || strings.HasPrefix(locationPath(l.Words), "@") || l.letThrough(let) {
				continue
			}
			how := l.answers(locs)
			if how == "" {
				continue
			}
			list := &handing
			if how == "files" {
				list = &serving
			}
			found := fmt.Sprintf("%s:%d `%s` (%s)", l.file, l.Line, truncLine(strings.Join(l.Words, " ")), how)
			if !slices.Contains(*list, found) { // a snippet of two servers is one place to edit
				*list = append(*list, found)
			}
		}
	}
	return append(handing, serving...)
}

// tellUncoveredLocations: the doctor's line for uncoveredLocations.
func tellUncoveredLocations(dump string, n settings.Nginx, addOK func(t, m string)) {
	found := uncoveredLocations(dump, n)
	if len(found) == 0 {
		return
	}
	shown, more := found, ""
	const show = 8
	if len(found) > show {
		shown, more = found[:show], fmt.Sprintf("; and %d more", len(found)-show)
	}
	addOK("nginx protect.inc scope", fmt.Sprintf("%d %s without protect.inc, in a server that includes it in another location: %s%s.  "+
		"No request there is challenged (bans still apply): nginx runs the include for the location it is written in, not for one inside it or beside it.  "+
		"That is fine where it is meant, for an API or a health check; BAN > Let through counts what came that way (\"Location without protect.inc\").  "+
		"To cover the whole site, include protect.inc once at server level, right below server.inc and above the server's own rewrite and break lines; "+
		"to cover one of these, add the include to it.",
		len(found), plural(len(found), "location answers", "locations answer"), strings.Join(shown, "; "), more))
}

// linesAhead: the lines of a server's own that end nginx's rewrite step above
// its protect.inc.  nginx runs set, if and rewrite at server level from the
// top, and a `break`, or a `rewrite` with last or break, ends that for the
// request it matches: what stands below is not run for it, protect.inc like
// server.inc.  A return is none: it answers by itself.  reached is false
// where the server does not include protect.inc at its own level.
func (f confFiles) linesAhead(nodes []nginxconf.ConfNode, server *bool, chain ...string) (found []string, reached bool) {
	add := func(n nginxconf.ConfNode, what string) {
		line := fmt.Sprintf("%s:%d `%s`", chain[len(chain)-1], n.Line, truncLine(what))
		if !*server {
			line += " (above server.inc too: bans do not apply there either)"
		}
		found = append(found, line)
	}
	for _, n := range nodes {
		switch {
		case len(n.Words) == 0:
		case isProtectInclude(n):
			return found, true
		case endsRewrite(n):
			add(n, strings.Join(n.Words, " "))
		case n.Block && n.Words[0] == "if":
			own, _, _ := f.block(n.Children, chain...)
			if i := slices.IndexFunc(own, endsRewrite); i >= 0 {
				add(n, strings.Join(n.Words, " ")+" { "+strings.Join(own[i].Words, " ")+" }")
			}
		case n.Block || n.Words[0] != "include" || len(n.Words) != 2:
		case filepath.Base(n.Words[1]) == "server.inc":
			*server = true // and its own rewrites are unmask's
		default:
			names, _ := f.included(n.Words[1])
			for _, name := range names {
				if slices.Contains(chain, name) {
					continue
				}
				in, r := f.linesAhead(f.trees[name], server, append(slices.Clip(chain), name)...)
				if found = append(found, in...); r {
					return found, true
				}
			}
		}
	}
	return found, false
}

func endsRewrite(n nginxconf.ConfNode) bool {
	if n.Block || len(n.Words) == 0 {
		return false
	}
	last := n.Words[len(n.Words)-1]
	return n.Words[0] == "break" || n.Words[0] == "rewrite" && len(n.Words) == 4 && (last == "last" || last == "break")
}

// warnLinesAhead: the doctor's line for linesAhead.
func warnLinesAhead(dump string, addWarn func(t, m string)) {
	f := readConfFiles(dump)
	if len(f.names) == 0 {
		return
	}
	var found []string
	_, servers, _ := f.block(f.trees[f.names[0]], f.names[0])
	for _, srv := range servers {
		lines, reached := f.linesAhead(srv.Children, new(bool), srv.file)
		for _, l := range lines {
			if reached && !slices.Contains(found, l) { // a snippet of two servers is one place to edit
				found = append(found, l)
			}
		}
	}
	if len(found) == 0 {
		return
	}
	shown, more := found, ""
	const show = 5
	if len(found) > show {
		shown, more = found[:show], fmt.Sprintf("; and %d more", len(found)-show)
	}
	addWarn("nginx protect.inc order", fmt.Sprintf("%d %s nginx's rewrite step above protect.inc for the requests they match, so protect.inc is not run for those and nobody there is challenged: %s%s.  "+
		"Move the include of protect.inc above them, right below server.inc, then `sudo nginx -t && sudo nginx -s reload`.",
		len(found), plural(len(found), "line of the server's own ends", "lines of the servers' own end"), strings.Join(shown, "; "), more))
}

// pluginPlacer is on a host whose nginx is meant to run unmask: the plugin's
// package brings it.  A variable for the tests.
var pluginPlacer = "/usr/share/unmask/plugin/place-module.sh"

// checkSitesWired says when unmask is on none of nginx's sites.  The packages
// end at nginx's http block: the two lines in a site's server { } are the
// operator's, until a panel or a deployment writes that file anew without
// them.  nginx -t passes then and the daemon answers.  A host whose nginx has
// neither the plugin nor unmask's log format runs the daemon for an nginx
// elsewhere, and where a file could not be read, the lines may be in it.
func checkSitesWired(conf nginxConfig, s settings.Settings, addWarn, addErr func(t, m string)) {
	if conf.text == "" || len(conf.unread) > 0 {
		return
	}
	if _, err := os.Stat(pluginPlacer); err != nil && !strings.Contains(conf.text, "log_format unmask_minimal ") {
		return
	}
	f := readConfFiles(conf.text)
	server, protect := false, false
	for _, name := range f.names {
		if filepath.Base(name) == "server.inc" {
			server = true // its own protect.inc is for the admin's pages
			continue
		}
		server = server || includesFile(f.trees[name], "server.inc")
		protect = protect || includesFile(f.trees[name], "protect.inc")
	}
	dir := nginxconf.LiveOutputDir(s)
	const again = "then `sudo nginx -t && sudo nginx -s reload`.  Where they were there before, something wrote the site's file anew (a hosting panel, a deployment): put them where it keeps your own lines."
	switch {
	case !server && !protect:
		addErr("nginx sites", fmt.Sprintf("no server { } includes unmask's files, so unmask does nothing on this host's sites: nobody is challenged and no ban applies.  "+
			"Add `include %s/server.inc;` to a site's server { }, and right below it `include %s/protect.inc;`, %s", dir, dir, again))
	case !protect:
		addWarn("nginx sites", fmt.Sprintf("server.inc is included and protect.inc is not: bans apply and visits are counted, and nobody is challenged.  "+
			"To protect a site, add `include %s/protect.inc;` right below its server.inc, %s", dir, again))
	}
}

// includesFile: one of the statements, however deep, includes a file of this
// name.
func includesFile(nodes []nginxconf.ConfNode, name string) bool {
	return slices.ContainsFunc(nodes, func(n nginxconf.ConfNode) bool {
		if n.Block {
			return includesFile(n.Children, name)
		}
		return len(n.Words) == 2 && n.Words[0] == "include" && filepath.Base(n.Words[1]) == name
	})
}
