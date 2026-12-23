package nginxconf

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestNginxLogsAFailOpenReplayAsLetThrough: a request replayed to the site
// while the daemon is down was let through, and the log says so -- wherever
// protect.inc stands.  At server level it does not run again on the replay,
// and the line kept what its first run had said: a challenge given (fc=1,
// bp=0), and let through on no ground (why=none).
func TestNginxLogsAFailOpenReplayAsLetThrough(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	vOut, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -v: %v\n%s", bin, err, vOut)
	}
	composeOK, version, ok := parseNginxDryRun(string(vOut))
	if !ok {
		t.Fatalf("no version in %q", vOut)
	}
	asNginx(t, version)
	modes := []string{"never"}
	if composeOK {
		modes = append(modes, "always")
	}
	said := regexp.MustCompile(` (fc=\S*) .*(bp=\S*) .*(why=\S*) `)
	for _, mode := range modes {
		for _, scope := range []struct{ where, server, page string }{
			{"location", "", "            include DIR/protect.inc;\n"},
			{"server", "        include DIR/protect.inc;\n", ""},
		} {
			t.Run(mode+", protect.inc in the "+scope.where, func(t *testing.T) {
				d := newScriptedDaemon(t)
				port, dir := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+mode+"\n",
					"        access_log DIR/access.log unmask_minimal;\n"+scope.server+
						"        location /page {\n"+scope.page+"            try_files /__no_such_file__ @site;\n        }\n", d.port)
				logFile := filepath.Join(dir, "access.log")
				lines := 0
				for _, c := range []struct {
					what, script, answer, line string
				}{
					{"the daemon answers", "answer", "403 CHALLENGE", "fc=1 bp=0 why="},
					{"the daemon is down", "", "200 SITE GET /page", "fc=0 bp=1 why=down"},
				} {
					d.reset(c.script, c.script)
					if got := getPage(t, port, "/page"); !strings.HasPrefix(got, c.answer) {
						t.Fatalf("%s: answered %q, want %q", c.what, got, c.answer)
					}
					lines++
					line := nthLine(t, logFile, lines)
					if m := said.FindStringSubmatch(line); m == nil || strings.Join(m[1:], " ") != c.line {
						t.Errorf("%s: the log says %q, want %q in\n%s", c.what, m, c.line, line)
					}
				}
			})
		}
	}
}

// getPage asks the nginx on port for path, with no pass, and gives back
// "<status> <body>".
func getPage(t *testing.T, port int, path string) string {
	t.Helper()
	out, err := exec.Command("curl", "-s", "--max-time", "15", "-o", "-", "-w", "\n%{http_code}", "-H", "Host: test.local",
		fmt.Sprintf("http://127.0.0.1:%d%s", port, path)).Output()
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	i := strings.LastIndexByte(string(out), '\n')
	return string(out[i+1:]) + " " + strings.TrimSpace(string(out[:i]))
}

// nthLine waits for the nth line of a log nginx writes once a request is over.
func nthLine(t *testing.T, file string, n int) string {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		b, _ := os.ReadFile(file)
		if l := strings.SplitAfter(string(b), "\n"); len(l) > n {
			return l[n-1]
		}
	}
	t.Fatalf("no line %d in %s", n, file)
	return ""
}
