package moduletrial

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// stubNginx is a program that says it is an nginx of that version, runs on the
// configuration without the module, and refuses the one with it: what is made
// of a trial is seen without an nginx.  In a file beside it (does) it can be
// told to do something else.
func stubNginx(t *testing.T, version string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "nginx")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = -V ]; then
    echo "nginx version: %s" >&2
    echo "configure arguments: --prefix=/www/server/nginx --with-compat --with-http_realip_module" >&2
    exit 0
fi
does=$(cat "$0.does" 2>/dev/null)
echo "$LUA_PATH" > "$0.lua"
echo "nginx: [alert] a library it was built with is too old" >&2
case "$4" in
*/alone.conf)
    if [ "$does" = "not run" ]; then
        echo "nginx: [alert] failed to load the library (reason: not found:" >&2
        exit 1
    fi
    export UNMASK_TEST_SERVE="$4" UNMASK_TEST_DOES="$does"
    exec '%s' ;;
esac
echo $$ >> "$0.starts"
[ "$does" != hang ] || exec sleep 60
echo "nginx: [emerg] it does not like the module in $4:1" >&2
exit 1
`, version, self)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { //nolint:gosec // a program
		t.Fatal(err)
	}
	return path
}

// does has a stubNginx do something else from now on.
func does(t *testing.T, nginx, what string) {
	t.Helper()
	if err := os.WriteFile(nginx+".does", []byte(what), 0o600); err != nil {
		t.Fatal(err)
	}
}

// starts is how often a stubNginx was started with the module.
func starts(nginx string) int { return len(started(nginx)) }

// started is the processes it was then.
func started(nginx string) []string {
	b, _ := os.ReadFile(nginx + ".starts")
	return strings.Fields(string(b))
}

// TestMain: the test program is what a stubNginx becomes, with the
// configuration to serve in the environment.
func TestMain(m *testing.M) {
	if conf := os.Getenv("UNMASK_TEST_SERVE"); conf != "" {
		fmt.Fprintln(os.Stderr, serve(conf))
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func serve(conf string) error {
	b, err := os.ReadFile(conf)
	if err != nil {
		return err
	}
	ended := make(chan error)
	dir := filepath.Dir(conf)
	for _, m := range regexp.MustCompile(`listen "unix:([^"]+)"( ssl)?`).FindAllStringSubmatch(string(b), -1) {
		l, err := net.Listen("unix", m[1])
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})} //nolint:gosec // of a test
		if os.Getenv("UNMASK_TEST_DOES") == "speak no HTTP/2" {
			srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		}
		go func() {
			if m[2] != "" {
				ended <- srv.ServeTLS(l, dir+"/certificate", dir+"/key")
			} else {
				ended <- srv.Serve(l)
			}
		}()
	}
	return <-ended
}
