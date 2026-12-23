package nginxconf

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestNginxLogsHowLongARequestTook: the line of a request comes when it is
// over, and says how long it took (rt=), next to the configuration it was
// answered in (rv=).  The daemon reads from the two when nginx had that
// configuration for a new request: a worker from before a reload logs the old
// one for as long as it holds a connection.
func TestNginxLogsHowLongARequestTook(t *testing.T) {
	const held = 1200 * time.Millisecond
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/held" {
			time.Sleep(held)
		}
		_, _ = io.WriteString(w, "SITE")
	}))
	t.Cleanup(site.Close)
	logFile := filepath.Join(t.TempDir(), "minimal.log")
	ask := startSite(t, "nginx:\n  honeypot:\n    ban_file_path: \"DIR/banned.txt\"\n", "",
		"        access_log "+logFile+" unmask_minimal;\n        location / { proxy_pass "+site.URL+"; }\n")
	took := func(path string) time.Duration {
		t.Helper()
		began := time.Now()
		if status, body := ask(siteVisitor, path); body != "SITE" {
			t.Fatalf("GET %s: %s %q", path, status, body)
		}
		for i := 0; i < 80; i++ {
			body, _ := os.ReadFile(logFile)
			for _, line := range strings.Split(string(body), "\n") {
				if !strings.Contains(line, " lp="+path+" ") {
					continue
				}
				m := regexp.MustCompile(`^([0-9]+\.[0-9]+) .* rv=[0-9a-f]{12} rt=([0-9]+\.[0-9]{3}) pv=`).FindStringSubmatch(line)
				if m == nil {
					t.Fatalf("GET %s: the line does not say how long it took: %.300s", path, line)
				}
				at, _ := strconv.ParseFloat(m[1], 64)
				rt, _ := strconv.ParseFloat(m[2], 64)
				if off := time.UnixMilli(int64((at - rt) * 1000)).Sub(began).Abs(); off > time.Second {
					t.Errorf("GET %s began %v away from what the line says", path, off)
				}
				return time.Duration(rt * float64(time.Second))
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("no line for %s in the log", path)
		return 0
	}
	if d := took("/held"); d < held-100*time.Millisecond {
		t.Errorf("a request held for %v is logged with %v", held, d)
	}
	if d := took("/plain"); d >= held-100*time.Millisecond {
		t.Errorf("a request answered at once is logged with %v", d)
	}
}
