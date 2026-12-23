package nginxconf

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// readerBuffer is the most the daemon reads of one line (nginxlog's
// recvLoop); it drops a longer one whole.
const readerBuffer = 64 * 1024

// loggedUserAgent is how much of a User-Agent http.inc puts into the line.
const loggedUserAgent = 8000

// TestNginxKeepsTheLogLineInsideTheReadersBuffer: a request that fell into a
// trap is counted by its log line alone, and so is what a pass was used for.
// Three User-Agent lines of quotes -- nginx 1.23 and later join them, and
// each quote is written as four characters -- made a line the daemon could
// not read, so the request was counted nowhere.  An ordinary User-Agent is
// logged as it is, and so is one that fills a header line: the daemon looks
// for a crawler's name in all of it.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxKeepsTheLogLineInsideTheReadersBuffer(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "minimal.log")
	ask := startSite(t, "nginx:\n  honeypot:\n    ban_file_path: \"DIR/banned.txt\"\n    urls: [{path: trap-zz}]\n", "",
		"        access_log "+logFile+" unmask_minimal;\n        location / { return 200 SITE; }\n")
	// lineFor asks for a trap of its own with the User-Agent lines given, and
	// is the line nginx wrote of it.
	lineFor := func(trap string, userAgents ...string) string {
		t.Helper()
		headers := []string{"User-Agent:"}
		if len(userAgents) > 0 {
			headers = headers[:0]
		}
		for _, ua := range userAgents {
			headers = append(headers, "User-Agent: "+ua)
		}
		ask(siteVisitor, "/"+trap, headers...)
		for i := 0; i < 80; i++ {
			body, _ := os.ReadFile(logFile)
			for _, line := range strings.Split(string(body), "\n") {
				if strings.Contains(line, " hpuri=/"+trap+" ") {
					return line
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("no line for /%s in the log", trap)
		return ""
	}
	uaOf := func(line string) string {
		_, ua, _ := strings.Cut(line, " ua=")
		return ua
	}

	browser := "Mozilla/5.0 (X11; Linux x86_64) \"quoted\" Firefox/158.0"
	if got, want := uaOf(lineFor("trap-zz-browser", browser)), strings.ReplaceAll(browser, `"`, `\x22`); got != want {
		t.Errorf("an ordinary User-Agent is logged as %q, want %q", got, want)
	}
	if got := uaOf(lineFor("trap-zz-none")); got != "-" {
		t.Errorf("a request without a User-Agent is logged with ua=%q, want -", got)
	}
	late := strings.Repeat("x", 7900) + " Googlebot"
	if got := uaOf(lineFor("trap-zz-late", late)); got != late {
		t.Errorf("a User-Agent that fills a header line is logged with %d of its %d bytes", len(got), len(late))
	}
	quotes := strings.Repeat(`"`, 7900)
	line := lineFor("trap-zz-quotes", quotes, quotes, quotes)
	if len(line) >= readerBuffer/2+readerBuffer/4 {
		t.Errorf("three long User-Agent lines make a log line of %d bytes; the daemon reads %d and drops a longer one", len(line), readerBuffer)
	}
	if !strings.Contains(line, " hp=1 ") {
		t.Errorf("the line does not say that the request fell into the trap: %.200s", line)
	}
	if got := len(strings.ReplaceAll(uaOf(line), `\x22`, `"`)); got < len(quotes) || got > loggedUserAgent {
		t.Errorf("%d bytes of the User-Agent are logged, want a header line's worth (%d) and at most %d", got, len(quotes), loggedUserAgent)
	}
}

// TestNoHeaderEntersTheLogLineUnbounded: what a client writes goes into the
// daemon's line through a map that says how much of it, never as the header
// itself.
func TestNoHeaderEntersTheLogLineUnbounded(t *testing.T) {
	s := settings.Settings{}
	s.Nginx.ConfPath = filepath.Join(t.TempDir(), "nginx.conf")
	s.NginxLog.SocketPath = "/run/unmask/log.sock"
	for _, monitor := range []bool{false, true} {
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(monitor)
		conf := renderHTTP(t, s)
		_, format, ok := strings.Cut(conf, "\nlog_format unmask_minimal ")
		if !ok {
			t.Fatal("no log_format unmask_minimal in http.inc")
		}
		format, _, _ = strings.Cut(format, "\n")
		for _, m := range regexp.MustCompile(`(\w+)=\$((?:http|cookie|arg|sent_http)_\w+|request\w*|args|uri|host)\b`).FindAllStringSubmatch(format, -1) {
			if m[2] == "request_time" {
				continue // nginx's own clock
			}
			t.Errorf("monitor mode %v: %s= carries $%s as the client sent it, at whatever length", monitor, m[1], m[2])
		}
		if !strings.HasSuffix(format, " ua=$unmask_ua_log';") {
			t.Errorf("monitor mode %v: the line does not end with the bounded User-Agent: %s", monitor, format)
		}
	}
}
