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
// address ever matched.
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
		"community-bans-ip.map":    "\"127.0.0.1\" 1;\n",
		"community-bans-ja4.map":   "",
		"community-bans-ipja4.map": "",
	} {
		if err := os.WriteFile(filepath.Join(maps, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	both := freePorts(t, 1)[0]
	ask := startSite(t, "community_bans:\n  subscribe_mode: fetch_apply\n  map_dir: "+maps+"\n", "",
		fmt.Sprintf("        listen [::]:%d ipv6only=off;\n        location / { return 200 \"$remote_addr $community_bans_hit\"; }\n", both))
	if _, body := ask("127.0.0.1", "/"); body != "127.0.0.1 1" {
		t.Fatalf("on an IPv4 socket: %q, want the entry to hit; the test's premise is gone", body)
	}
	if _, body := ask("127.0.0.2", "/"); body != "127.0.0.2 0" {
		t.Errorf("an address that is not on the list: %q", body)
	}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for host, want := range map[string]string{"127.0.0.1": "::ffff:127.0.0.1 1", "[::1]": "::1 0"} {
		resp, err := c.Get(fmt.Sprintf("http://%s:%d/", host, both))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != want {
			t.Errorf("a visitor to %s: %q, want %q", host, body, want)
		}
	}
}
