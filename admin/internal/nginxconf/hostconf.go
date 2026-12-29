package nginxconf

import (
	"os"
	"path/filepath"

	"github.com/unmask-sh/unmask/admin/internal/nginxpath"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// httpIncLink is the name the packages give the link to http.inc in the
// host's http include directory.
const httpIncLink = "00-unmask.conf"

// acceptedDir, in the output directory, holds copies of the rendered files:
// the ones nginx in the container gateway took last, which it starts with
// while it refuses the rendered ones (docker/nginx/gateway-includes.sh).
const acceptedDir = "nginx-accepted"

// httpStatement is one statement standing directly inside http {} of the
// host's configuration, or the place where http.inc is read (ours).
type httpStatement struct {
	words []string
	file  string
	line  int
	ours  bool
}

// hostHTTPStatements lists what stands directly inside http {}, in the order
// nginx reads it: nginx.conf from the top, the files of an include in the
// include's place, their names in order.  unmask's own files are left out;
// one entry marks where http.inc is read.  A host whose link to it is not
// there yet -- the render of a first install runs before the link is made --
// gets the mark where the link will sort among the files of the include.
//
// readable is false when nginx.conf itself could not be read; an included
// file that could not be is skipped (the daemon's user is not root).
func hostHTTPStatements(s settings.Settings) (list []httpStatement, readable bool) {
	confPath := nginxpath.ConfPath(s.Nginx.ConfPath)
	body, err := os.ReadFile(confPath)
	if err != nil {
		return nil, false
	}
	ownDir, _ := filepath.EvalSymlinks(LiveOutputDir(s))
	linked := false // http.inc was met
	expected := -1  // where its link will sort, when it was not
	base := filepath.Dir(confPath)

	var walk func(nodes []ConfNode, file string, inHTTP bool, depth int)
	include := func(pattern string, inHTTP bool, depth int) {
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(base, pattern)
		}
		link := filepath.Join(filepath.Dir(pattern), httpIncLink)
		takesLink, _ := filepath.Match(pattern, link)
		takesLink = takesLink && pattern != link && inHTTP
		expect := func() {
			if takesLink && expected < 0 {
				expected = len(list)
			}
		}
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			if f > link {
				expect()
			}
			if ownDir != "" {
				real, err := filepath.EvalSymlinks(f)
				if dir := filepath.Dir(real); err == nil && (dir == ownDir || dir == filepath.Join(ownDir, acceptedDir)) {
					if filepath.Base(real) == "http.inc" && inHTTP {
						linked = true
						list = append(list, httpStatement{file: f, ours: true})
					}
					continue
				}
			}
			if b, err := os.ReadFile(f); err == nil {
				walk(ParseConf(string(b)), f, inHTTP, depth+1)
			}
		}
		expect()
	}
	walk = func(nodes []ConfNode, file string, inHTTP bool, depth int) {
		// An include that leads back to itself ends here.
		if depth > 8 {
			return
		}
		for _, n := range nodes {
			switch {
			case len(n.Words) == 0:
			case n.Words[0] == "include" && !n.Block:
				if len(n.Words) == 2 {
					include(n.Words[1], inHTTP, depth)
				}
			case inHTTP:
				list = append(list, httpStatement{words: n.Words, file: file, line: n.Line})
			case n.Words[0] == "http" && n.Block:
				walk(n.Children, file, true, depth)
			}
		}
	}
	walk(ParseConf(string(body)), confPath, false, 0)

	if !linked && expected >= 0 {
		list = append(list[:expected], append([]httpStatement{{ours: true}}, list[expected:]...)...)
	}
	return list, true
}
