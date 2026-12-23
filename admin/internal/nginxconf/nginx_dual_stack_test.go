package nginxconf

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestNginxFindsASharedBanOnASocketOfBothFamilies: "listen [::]:443
// ipv6only=off" has an IPv4 visitor's address as ::ffff:198.51.100.7, and the
// maps of the shared bans compare text: on such a site no entry with an IPv4
// address ever matched.  The files have it in both spellings, and no pattern
// reads the address: server.inc asks the maps ahead of every location, and a
// pattern that matches takes $1 from the site, whose server_name put it there.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set.
func TestNginxFindsASharedBanOnASocketOfBothFamilies(t *testing.T) {
	if os.Getenv("UNMASK_TEST_NGINX") == "" || os.Getenv("UNMASK_TEST_NGINX_MODULE") == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	if l, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		t.Skipf("no IPv6 here: %v", err)
	} else {
		_ = l.Close()
	}
	maps := t.TempDir()
	for name, body := range map[string]string{
		"community-bans-ip.map":    "\"127.0.0.1\" 1;\n\"::ffff:127.0.0.1\" 1;\n", // as communitybans.WriteMapFiles has it
		"community-bans-ja4.map":   "",
		"community-bans-ipja4.map": "",
	} {
		if err := os.WriteFile(filepath.Join(maps, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	both := freePorts(t, 1)[0]
	ask := startSite(t, "community_bans:\n  subscribe_mode: fetch_apply\n  action: deny\n  map_dir: "+maps+"\n", "",
		fmt.Sprintf("        listen [::]:%d ipv6only=off;\n        server_name ~^(.+)\\.sites$;\n        location / { return 200 \"$remote_addr $1\"; }\n", both))
	if status, body := ask("127.0.0.1", "/"); status != "403" || body != "DAEMON" {
		t.Fatalf("on an IPv4 socket: %s %q, want the entry to hit; the test's premise is gone", status, body)
	}
	for _, c := range []struct{ from, to, want string }{
		{"127.0.0.1", "127.0.0.1", "403 DAEMON"},
		{"127.0.0.2", "127.0.0.1", "200 ::ffff:127.0.0.2 abc"},
		{"::1", "[::1]", "200 ::1 abc"},
	} {
		d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(c.from)}}
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: d.DialContext}}
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s:%d/", c.to, both), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "abc.sites"
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if got := fmt.Sprintf("%d %s", resp.StatusCode, body); got != c.want {
			t.Errorf("a visitor from %s on the socket of both families: %q, want %q", c.from, got, c.want)
		}
	}
}
