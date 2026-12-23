package main

import (
	"context"
	"errors"
	"fmt"
	iofs "io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxpath"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// nginxConfig is the configuration the host's nginx loads, as far as doctor
// can read it.
//
// Several checks look in it for what `nginx -t` accepts and unmask cannot
// work with.  They share one reading, in the form `nginx -T` prints: each
// file whole, under a "# configuration file <path>:" line.  nginx -T itself
// answers root alone, since it opens the log and the hosts' keys, and doctor
// has dropped to the daemon's user by then: as a rule the files are read one
// by one.  What that user may not open is a blind spot of all these checks,
// and tellUnread names it.
type nginxConfig struct {
	text   string
	unread []string // files, and directories an include takes files from
}

func readNginxConfig(s settings.Settings) nginxConfig {
	if nginxBin, err := exec.LookPath("nginx"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, _ := exec.CommandContext(ctx, nginxBin, "-T").Output()
		cancel()
		if strings.Contains(string(out), "# configuration file ") {
			return nginxConfig{text: string(out)}
		}
	}
	return walkNginxConfig(nginxpath.ConfPath(s.Nginx.ConfPath))
}

// walkNginxConfig reads nginx.conf and what it includes, four levels down.
// Include paths that use variables are left out.  A relative include is taken
// from nginx.conf's directory, nginx's default prefix for it.  A file that is
// not there is not reported: `nginx -t` refuses the configuration over it.
func walkNginxConfig(confPath string) nginxConfig {
	var b strings.Builder
	var unread []string
	seen := map[string]bool{}
	base := filepath.Dir(confPath)
	// opened notes what could not be opened, unless it is not there at all.
	opened := func(path string, err error) bool {
		if err != nil && !errors.Is(err, iofs.ErrNotExist) {
			unread = append(unread, path)
		}
		return err == nil
	}
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if depth > 4 || seen[path] {
			return
		}
		seen[path] = true
		data, err := os.ReadFile(path)
		if !opened(path, err) {
			return
		}
		b.WriteString("# configuration file " + path + ":\n")
		b.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			b.WriteByte('\n')
		}
		for _, ln := range strings.Split(string(data), "\n") {
			if i := strings.IndexByte(ln, '#'); i >= 0 {
				ln = ln[:i]
			}
			// Braces end a statement too: `location ~ \.php$ { include x; ... }`
			// on one line includes x like any other.
			for _, stmt := range strings.FieldsFunc(ln, func(r rune) bool { return strings.ContainsRune(";{}", r) }) {
				f := strings.Fields(stmt)
				if len(f) != 2 || f[0] != "include" {
					continue
				}
				arg := strings.Trim(f[1], `"'`)
				if !filepath.IsAbs(arg) {
					arg = filepath.Join(base, arg)
				}
				if !strings.ContainsAny(arg, "*?[") {
					walk(arg, depth+1)
					continue
				}
				// filepath.Glob finds nothing in a directory it may not
				// list, and does not say so.
				if dir := filepath.Dir(arg); !seen[dir] && !strings.ContainsAny(dir, "*?[") {
					seen[dir] = true
					_, err := os.ReadDir(dir)
					opened(dir, err)
				}
				matches, _ := filepath.Glob(arg)
				for _, m := range matches {
					walk(m, depth+1)
				}
			}
		}
	}
	walk(confPath, 0)
	return nginxConfig{text: b.String(), unread: unread}
}

// tellUnread names what the checks of nginx's configuration could not look
// into: their silence says nothing about it.
func (c nginxConfig) tellUnread(addSkip func(t, m string)) {
	if len(c.unread) == 0 {
		return
	}
	shown, more := c.unread, ""
	const show = 5
	if len(shown) > show {
		shown, more = shown[:show], fmt.Sprintf(", and %d more", len(c.unread)-show)
	}
	who := runsAs()
	addSkip("nginx configuration", fmt.Sprintf(
		"not read as %s: %s%s.  The checks of what nginx loads (sites and locations without unmask's lines, numbered captures, trusted proxy ranges, HTTP/3, leftovers of forward-auth) did not look there.  "+
			"Let that user read it (`sudo setfacl -m u:%s:rX PATH`), or look through `sudo nginx -T` yourself.",
		who, strings.Join(shown, ", "), more, who))
}
