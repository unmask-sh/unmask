package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// Numbered captures under protect.inc.
//
// nginx keeps one set of numbered captures ($1..$9) per request, and every
// regex that matches replaces it -- a regex key of a map included.  unmask's
// maps decide with regex keys, and protect.inc evaluates them in the
// location's rewrite phase (the challenge gate) and its preaccess phase (the
// rate-limit keys, which a server-scope include hands to every location of
// the server).  A regex location that reads $1 after that reads the map's
// captures, not its own: `location ~ ^/api/(.+)$ { include protect.inc;
// proxy_pass http://b/backend/$1; }` sent every request to /backend/, and
// `nginx -t` has nothing to say about it.  A named capture is copied into
// its variable when the location matches and keeps its value.
//
// capturesAtRisk reads an `nginx -T` dump and lists the regex locations that
// read a numbered capture after unmask's maps ran.  In a location that
// includes protect.inc, that is a rewrite-phase directive (return, set) after
// the include and any directive of a later phase (proxy_pass, try_files,
// alias...).  In a location nested in one, and in every location of a server
// that includes it at server scope (a location in a file with no server
// block, as a snippet is, counts when any server-scope include is in the
// dump), the gate runs elsewhere and only the later phases come after the
// rate-limit keys.  The $N of a rewrite and of an `if` with a regex
// condition read their own captures and are left out.

// dumpFiles splits an `nginx -T` dump into its files: each starts with a
// "# configuration file <path>:" line.
func dumpFiles(dump string) (names, bodies []string) {
	const head = "# configuration file "
	cur, name := []string(nil), ""
	flush := func() {
		if name != "" || len(cur) > 0 {
			names = append(names, name)
			bodies = append(bodies, strings.Join(cur, "\n"))
		}
	}
	for _, ln := range strings.Split(dump, "\n") {
		if strings.HasPrefix(ln, head) {
			flush()
			name = strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(ln, head)), ":")
			cur = nil
			continue
		}
		cur = append(cur, ln)
	}
	flush()
	return names, bodies
}

func isProtectInclude(n nginxconf.ConfNode) bool {
	return !n.Block && len(n.Words) >= 2 && n.Words[0] == "include" && strings.Contains(n.Words[1], "protect.inc")
}

// includesProtect: n's block includes protect.inc, nested locations aside.
func includesProtect(children []nginxconf.ConfNode) bool {
	for _, c := range children {
		if isProtectInclude(c) {
			return true
		}
		if c.Block && (len(c.Words) == 0 || c.Words[0] != "location") && includesProtect(c.Children) {
			return true
		}
	}
	return false
}

// locationRegex: the regex of a `location ~ RE` / `~* RE` / `~RE` statement.
func locationRegex(words []string) (string, bool) {
	if len(words) < 2 || words[0] != "location" {
		return "", false
	}
	switch {
	case (words[1] == "~" || words[1] == "~*") && len(words) >= 3:
		return words[2], true
	case strings.HasPrefix(words[1], "~*") && len(words[1]) > 2:
		return words[1][2:], true
	case strings.HasPrefix(words[1], "~") && len(words[1]) > 1:
		return words[1][1:], true
	}
	return "", false
}

// numberedGroups: whether re has a capturing group nginx numbers -- an
// unescaped `(` outside a character class not followed by `?` (named and
// non-capturing groups start with `(?`).
func numberedGroups(re string) bool {
	inClass := false
	for i := 0; i < len(re); i++ {
		switch c := re[i]; {
		case c == '\\':
			i++
		case inClass:
			if c == ']' {
				inClass = false
			}
		case c == '[':
			inClass = true
			// `[]...]` and `[^]...]`: the first `]` is a literal.
			if i+1 < len(re) && re[i+1] == '^' {
				i++
			}
			if i+1 < len(re) && re[i+1] == ']' {
				i++
			}
		case c == '(':
			if i+1 >= len(re) || re[i+1] != '?' {
				return true
			}
		}
	}
	return false
}

var numberedCaptureRef = regexp.MustCompile(`\$\{?[1-9]`)

// rewritePhase: the directives the rewrite module runs, in order, in the
// location's rewrite phase.
var rewritePhase = map[string]bool{"return": true, "set": true, "break": true}

// readsNumbered: the first directive of a location's body that reads a
// numbered capture of the location after unmask's maps ran (see
// capturesAtRisk) -- not a rewrite's own, not one inside an `if` whose
// condition is a regex, not a nested location's.  gateHere: protect.inc is
// included in this location.
func readsNumbered(children []nginxconf.ConfNode, gateHere bool) (string, bool) {
	passed := false // the include of protect.inc, in the rewrite phase's order
	var scan func(nodes []nginxconf.ConfNode) (string, bool)
	scan = func(nodes []nginxconf.ConfNode) (string, bool) {
		for _, c := range nodes {
			if len(c.Words) == 0 {
				continue
			}
			if isProtectInclude(c) {
				passed = true
				continue
			}
			switch c.Words[0] {
			case "location", "rewrite":
				continue
			case "if":
				cond := strings.Join(c.Words[1:], " ")
				if strings.Contains(cond, " ~") || strings.Contains(cond, "~ ") || strings.Contains(cond, "!~") {
					continue
				}
			}
			if c.Block {
				if d, ok := scan(c.Children); ok {
					return d, true
				}
				continue
			}
			if rewritePhase[c.Words[0]] && !(gateHere && passed) {
				continue
			}
			for _, w := range c.Words[1:] {
				if numberedCaptureRef.MatchString(w) {
					return c.Words[0], true
				}
			}
		}
		return "", false
	}
	return scan(children)
}

// capturesAtRisk: see the comment at the top of the file.
func capturesAtRisk(dump string) []string {
	names, bodies := dumpFiles(dump)
	trees := make([][]nginxconf.ConfNode, len(bodies))
	serverScope := false
	var walkServers func(nodes []nginxconf.ConfNode)
	walkServers = func(nodes []nginxconf.ConfNode) {
		for _, n := range nodes {
			if n.Block && len(n.Words) > 0 && n.Words[0] == "server" {
				for _, c := range n.Children {
					if isProtectInclude(c) {
						serverScope = true
					}
				}
			}
			if n.Block {
				walkServers(n.Children)
			}
		}
	}
	for i, b := range bodies {
		trees[i] = nginxconf.ParseConf(b)
		walkServers(trees[i])
	}
	var out []string
	var walk func(file string, nodes []nginxconf.ConfNode, protected, inServer bool)
	walk = func(file string, nodes []nginxconf.ConfNode, protected, inServer bool) {
		for _, n := range nodes {
			if !n.Block || len(n.Words) == 0 {
				continue
			}
			switch n.Words[0] {
			case "server":
				p := false
				for _, c := range n.Children {
					if isProtectInclude(c) {
						p = true
					}
				}
				walk(file, n.Children, p, true)
			case "location":
				gateHere := includesProtect(n.Children)
				p := protected || gateHere || (!inServer && serverScope)
				if re, ok := locationRegex(n.Words); ok && p && numberedGroups(re) {
					if d, ok := readsNumbered(n.Children, gateHere); ok {
						out = append(out, fmt.Sprintf("%s:%d `location %s` (%s reads $1..$9)", file, n.Line, strings.Join(n.Words[1:], " "), d))
					}
				}
				walk(file, n.Children, p, inServer)
			default:
				walk(file, n.Children, protected, inServer)
			}
		}
	}
	for i := range trees {
		walk(names[i], trees[i], false, false)
	}
	return out
}

// warnNumberedCaptures: the doctor's warning for capturesAtRisk.
func warnNumberedCaptures(dump string, addWarn func(t, m string)) {
	risks := capturesAtRisk(dump)
	if len(risks) == 0 {
		return
	}
	addWarn("nginx numbered captures", fmt.Sprintf("%d regex location(s) read a numbered capture where unmask's maps run first: %s.  "+
		"nginx resets $1..$9 each time a regex key of a map matches, and protect.inc evaluates unmask's maps in these locations, "+
		"so $1 can be empty there (a proxy_pass then goes to the wrong path) while `nginx -t` passes.  Use a named capture, which keeps its value: "+
		"`location ~ ^/api/(?<rest>.+)$ { ... proxy_pass http://backend/$rest; }`.",
		len(risks), strings.Join(risks, "; ")))
}
