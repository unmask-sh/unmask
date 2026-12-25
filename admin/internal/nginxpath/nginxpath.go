// Package nginxpath says where the nginx on this host keeps its main
// configuration file, and with that whose nginx it is.
//
// A distribution's nginx reads /etc/nginx/nginx.conf, and the packages wire
// unmask into the directories that file includes.  An nginx built from
// source -- by hand under /usr/local/nginx, by a hosting panel under a
// prefix of its own -- reads another file, and the packages leave that one
// alone: they keep directories of their own, which the operator includes
// once (OwnMainDir, OwnHTTPDir; rpm/scripts carries the same rule in its
// nginx-layout block).  The daemon has to read the right file for the same
// questions it asks of a distribution's: which user the workers run as, where
// the module is loaded from, whether map_hash sizes are already set.
package nginxpath

import (
	"cmp"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Packaged is the configuration file of a distribution's nginx.
const Packaged = "/etc/nginx/nginx.conf"

// The directories of unmask's own that a self-built nginx includes: the one
// that loads the module (main context) and the one that carries the rendered
// configuration (inside http {}).
const (
	OwnMainDir = "/usr/share/unmask/nginx/modules-enabled"
	OwnHTTPDir = "/usr/share/unmask/nginx/conf.d"
)

// defaultPrefix is where nginx installs itself when its configure line
// names no --prefix.
const defaultPrefix = "/usr/local/nginx"

// probeTTL is how long an answer of `nginx -V` is kept: the daemon asks on
// every render and every admin page that names the file, and the answer
// changes only when nginx is installed anew.
const probeTTL = time.Minute

var (
	mu        sync.Mutex
	probedAt  time.Time // zero: nginx was not asked yet
	probedBin string    // the nginx on PATH then
	probed    string    // what it printed, "" with no nginx to ask

	// versionOutput is `nginx -V`; a test puts its own in its place.
	versionOutput = func() (string, bool) {
		bin, err := exec.LookPath("nginx")
		if err != nil {
			return "", false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		// nginx -V writes to stderr and exits 0; what it printed is what counts.
		out, _ := exec.CommandContext(ctx, bin, "-V").CombinedOutput()
		return string(out), true
	}
)

// ConfPath is the main configuration file to read: the one the operator
// configured (nginx.conf_path) when there is one, else the file the nginx on
// PATH was built to read, else Packaged -- when there is no nginx to ask, or
// none that answers like one.
func ConfPath(configured string) string {
	if c := strings.TrimSpace(configured); c != "" {
		return c
	}
	return FromVersionOutput(versionText())
}

// versionText is what `nginx -V` printed, asked again after probeTTL, and when
// it is another nginx that PATH finds.
func versionText() string {
	mu.Lock()
	defer mu.Unlock()
	bin, _ := exec.LookPath("nginx")
	if probedAt.IsZero() || bin != probedBin || time.Since(probedAt) >= probeTTL {
		probed, _ = versionOutput()
		probedAt, probedBin = time.Now(), bin
	}
	return probed
}

// WithoutHTTPCache reports whether the nginx on PATH was built without the
// HTTP cache: it refuses a configuration that names proxy_cache, if only to
// turn it off.  The packaged ones have it, and so is an nginx taken that
// could not be asked.
func WithoutHTTPCache() bool {
	return strings.Contains(versionText(), "--without-http-cache")
}

// WithoutModule reports whether the nginx on PATH was built without the module
// name, one that nginx has unless it is told otherwise
// (--without-http_access_module): it refuses a configuration that names a
// directive of the module's.  The packaged ones have them all, and so is an
// nginx taken that could not be asked.
func WithoutModule(name string) bool {
	return strings.Contains(versionText(), "--without-"+name)
}

// WithAuthRequest reports whether the nginx on PATH was built with
// auth_request, a module that has to be asked for.  The packaged ones have it;
// one without it refuses a configuration that names it, if only to turn it
// off, and an nginx that could not be asked is taken for such a one.
func WithAuthRequest() bool {
	return strings.Contains(versionText(), "--with-http_auth_request_module")
}

// SelfBuilt reports whether the nginx on PATH is one built from source:
// its configuration file is not the distributions'.  configured is
// nginx.conf_path; an operator who points it at Packaged has said the nginx
// is laid out like a distribution's.
func SelfBuilt(configured string) bool {
	return ConfPath(configured) != Packaged
}

// FromVersionOutput reads the configuration file out of what `nginx -V`
// printed: --conf-path, or conf/nginx.conf under --prefix, or under nginx's
// own default prefix; a relative --conf-path is under the prefix.  Packaged
// when the text carries no configure line (not an nginx, or one that could
// not be run).
func FromVersionOutput(out string) string {
	if !strings.Contains(out, configureLine) {
		return Packaged
	}
	return underPrefix(out, cmp.Or(buildOption(out, "--conf-path"), "conf/nginx.conf"))
}

// ErrorLogFile is the file the nginx on PATH takes named, the first argument
// of an error_log directive, for; with named "", of a configuration that has
// no such directive, the one it was built with.  "" when that is no file
// (stderr, syslog:, memory:), and when there is no nginx to ask.
func ErrorLogFile(named string) string {
	out := versionText()
	if !strings.Contains(out, configureLine) {
		return ""
	}
	if named == "" {
		named = cmp.Or(buildOption(out, "--error-log-path"), "logs/error.log")
	}
	if named == "stderr" || strings.HasPrefix(named, "syslog:") || strings.HasPrefix(named, "memory:") {
		return ""
	}
	return underPrefix(out, named)
}

// configureLine starts the line of `nginx -V` that tells how it was built.
const configureLine = "configure arguments:"

// buildOption is the value of a configure option in what `nginx -V` printed,
// "" when the build does not name it.
func buildOption(out, opt string) string {
	_, args, _ := strings.Cut(out, configureLine)
	for _, f := range strings.Fields(args) {
		if v, ok := strings.CutPrefix(f, opt+"="); ok {
			return v
		}
	}
	return ""
}

// underPrefix is path as that nginx takes it: from its --prefix, or nginx's
// own default one, unless it is absolute.
func underPrefix(out, path string) string {
	if strings.HasPrefix(path, "/") {
		return path
	}
	return cmp.Or(buildOption(out, "--prefix"), defaultPrefix) + "/" + path
}

// includeRE: one `include <path>;`, wherever it stands on the line (comments
// are dropped before it is applied).
var includeRE = regexp.MustCompile("(?:^|[\\s;{}])include\\s+[\"']?([^\\s;\"']+)[\"']?\\s*;")

// MissingOwnIncludes reads the configuration of a self-built nginx --
// confPath and the files it includes, masks expanded and relative paths read
// against confPath's directory, as nginx reads them -- and reports which of
// unmask's two directories it does not include: the one that loads the
// module, the one inside http {}.  readable is false when confPath itself
// cannot be read, and nothing is then known about either.  unread lists the
// included files that could not be read (the daemon's user is not root, and
// a panel may keep its sites' files to itself): a line reported missing may
// be in one of those.
//
// Where the line stands is not checked (the first is for the main context,
// the second for http {}): `nginx -t` says so when one is misplaced.
func MissingOwnIncludes(confPath string) (noMain, noHTTP, readable bool, unread []string) {
	if _, err := os.ReadFile(confPath); err != nil {
		return true, true, false, nil
	}
	noMain, noHTTP = true, true
	base := filepath.Dir(confPath)
	seen := map[string]bool{}
	level := []string{confPath}
	// Six levels: an include that leads back to itself ends here.
	for depth := 0; depth < 6 && len(level) > 0 && (noMain || noHTTP); depth++ {
		var next []string
		for _, f := range level {
			if seen[f] {
				continue
			}
			seen[f] = true
			b, err := os.ReadFile(f)
			if err != nil {
				unread = append(unread, f)
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				if i := strings.IndexByte(line, '#'); i >= 0 {
					line = line[:i]
				}
				for _, m := range includeRE.FindAllStringSubmatch(line, -1) {
					switch m[1] {
					case OwnMainDir + "/*.conf":
						noMain = false
						continue
					case OwnHTTPDir + "/*.conf":
						noHTTP = false
						continue
					}
					pat := m[1]
					if !filepath.IsAbs(pat) {
						pat = filepath.Join(base, pat)
					}
					files, _ := filepath.Glob(pat)
					next = append(next, files...)
				}
			}
		}
		level = next
	}
	return noMain, noHTTP, true, unread
}

// IncludeNotePath is where unmask-plugin-nginx's placer notes what it found
// of the two include lines in a self-built nginx's configuration: "ok", or
// "missing: main http".  The placer runs as root, before every start of
// nginx's service; the daemon's user often cannot read that nginx.conf at all
// (a panel keeps it to root).  A variable so a test can point it elsewhere.
var IncludeNotePath = "/var/lib/unmask/plugin/.nginx-includes"

// IncludeNote reads that note: which of the two lines the placer found
// missing ("main", "http"; none when it found both), and when it looked.
// found is false when there is no note, or one that says neither.
func IncludeNote() (missing []string, at time.Time, found bool) {
	fi, err := os.Stat(IncludeNotePath)
	if err != nil {
		return nil, time.Time{}, false
	}
	b, err := os.ReadFile(IncludeNotePath)
	if err != nil {
		return nil, time.Time{}, false
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSpace(line)
	if line == "ok" {
		return nil, fi.ModTime(), true
	}
	rest, ok := strings.CutPrefix(line, "missing:")
	if !ok {
		return nil, time.Time{}, false
	}
	for _, w := range strings.Fields(rest) {
		if w == "main" || w == "http" {
			missing = append(missing, w)
		}
	}
	if len(missing) == 0 {
		return nil, time.Time{}, false
	}
	return missing, fi.ModTime(), true
}

// resetProbe forgets the cached answer (tests).
func resetProbe() {
	mu.Lock()
	probed, probedAt = "", time.Time{}
	mu.Unlock()
}
