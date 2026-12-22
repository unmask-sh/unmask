package nginxconf

import (
	"fmt"
	"strings"
	"testing"
)

// flat writes a tree as one line, a block in braces.
func flat(nodes []ConfNode) string {
	var out []string
	for _, n := range nodes {
		s := strings.Join(n.Words, " ")
		if n.Block {
			s += " {" + flat(n.Children) + "}"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// The words and blocks of a configuration are nginx's: a word ends at a
// space, a semicolon or a brace that opens a block, and not at the brace of
// ${name}.  A file that stops half way, as an editor or a full disk leaves
// it, is read up to where it stops: nginx goes on with the configuration it
// has, and the daemon, which reads the host's files at every render, has to
// start all the same.
func TestParseConfReadsWordsAsNginxDoes(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{`return 301 https://${host}$request_uri;`, `return 301 https://${host}$request_uri`},
		{`server { listen 80; location / { root /srv/${host}/www; } }`, `server {listen 80; location / {root /srv/${host}/www}}`},
		{`log_format a "$host {x}" '#';`, `log_format a $host {x} #`},
		{`a \{ b;`, `a \{ b`},
		{`http { map $a $b { default 0; } # }` + "\n" + `include x; }`, `http {map $a $b {default 0}; include x}`},
		// Stopped half way.
		{`a ${b`, ``},
		{`http { a; b ${`, `http {a}`},
		{`http { a; return 301 https://${host`, `http {a}`},
		{`a \`, ``},
		{`a "b`, ``},
		{`http {`, `http {}`},
		{`$`, ``}, {`${`, ``}, {`}`, ``}, {``, ``},
	} {
		if got := flat(ParseConf(c.src)); got != c.want {
			t.Errorf("%q is read as\n  %s\nwant\n  %s", c.src, got, c.want)
		}
	}
}

// OpenResty's Lua blocks hold another language: `#` is an operator, an
// apostrophe stands in a comment, a brace in a string.  The block is passed
// over whole, and what comes after it is read.
func TestParseConfPassesOverLua(t *testing.T) {
	for _, lua := range []string{
		` x = 1 `,
		` n = #t `,
		`n=#t`,
		" -- don't load { twice\n x = 1\n",
		" --[[ it's { ]] x = 1 ",
		" --[==[ ]] { ]==] x = 1 ",
		` s = [[ it's { ]] `,
		` s = "}" .. '\'}' `,
		` t = { a = { 1 }, b = t[#t], c = t[ t[1] ] } `,
		` x = 1 - 2 --`,
	} {
		src := fmt.Sprintf("http {\n init_by_lua_block {%s\n}\n map_hash_bucket_size 128;\n}\n", lua)
		nodes := ParseConf(src)
		if got, want := flat(nodes), "http {init_by_lua_block {}; map_hash_bucket_size 128}"; got != want {
			t.Errorf("%q is read as\n  %s\nwant\n  %s", src, got, want)
			continue
		}
		if got, want := nodes[0].Children[1].Line, 1+strings.Count(src[:strings.Index(src, "map_hash")], "\n"); got != want {
			t.Errorf("%q: the statement after the block is on line %d, want %d", src, got, want)
		}
	}
	for _, half := range []string{"{", `"`, `"\`, "[", "[[", "[=", "--", "--[", "--[[", "-", "}"} {
		ParseConf("http { init_by_lua_block { x " + half) // no index past the end
	}
}
