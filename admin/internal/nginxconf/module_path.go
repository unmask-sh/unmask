package nginxconf

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxpath"
)

// ModuleFilePath: where the host nginx loads the unmask module from -- the
// path of the first load_module directive naming ngx_http_unmask_module, in
// nginx.conf (confPath; when "", the file the nginx on PATH was built to
// read) or in a file of a main-context include it names ahead of its http
// block, which is where place-module.sh wires the module (modules-enabled/,
// /usr/share/nginx/modules/; for an nginx built from source, unmask's own
// directory, which the operator's nginx.conf includes).
// "" when none is wired: the fail-safe that stripped the module, the gateway
// container whose nginx lives elsewhere, an install whose nginx does not load
// the module.  The daemon
// hashes the file there to tell, from the access log, whether the running
// nginx loaded it (renderwatch).
func ModuleFilePath(confPath string) string {
	confPath = nginxpath.ConfPath(confPath)
	b, err := os.ReadFile(confPath)
	if err != nil {
		return ""
	}
	var includes []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "http") && strings.Contains(line, "{") {
			break // main context ends; load_module is not valid below
		}
		if p := loadModulePath(line); p != "" {
			return p
		}
		if rest, ok := strings.CutPrefix(line, "include"); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			pat := strings.Trim(strings.TrimSuffix(strings.TrimSpace(rest), ";"), `"'`)
			if pat != "" && !filepath.IsAbs(pat) {
				pat = filepath.Join(filepath.Dir(confPath), pat)
			}
			if pat != "" {
				includes = append(includes, pat)
			}
		}
	}
	for _, pat := range includes {
		files, _ := filepath.Glob(pat)
		for _, f := range files {
			ib, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(ib), "\n") {
				if p := loadModulePath(strings.TrimSpace(line)); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

// loadModulePath: the path a `load_module <path>;` line names when it loads
// the unmask module, "" otherwise.  Quotes and a trailing comment (the one
// place-module.sh adds) are dropped.
func loadModulePath(line string) string {
	rest, ok := strings.CutPrefix(line, "load_module")
	if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return ""
	}
	if i := strings.Index(rest, "#"); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimSpace(rest)
	rest = strings.TrimSuffix(rest, ";")
	rest = strings.Trim(strings.TrimSpace(rest), `"'`)
	if !strings.Contains(filepath.Base(rest), "ngx_http_unmask_module") {
		return ""
	}
	return rest
}
