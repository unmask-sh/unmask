package nginxconf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestNginxTellsAPagesPartsAsTheDaemonDoes: the daemon records a refused part
// of a page -- an image, a fetch -- apart from the challenges it served, and
// the access log, which counts the same requests, has to tell them by rules of
// its own.  The list of requests is the one the daemon is held to
// (TestAPagesPartsByTheirHeaders in internal/handlers).
//
// The other half is which refusals are about the client itself and so stay
// among the challenges, whatever was asked for: here a bot's fingerprint and
// a shared ban.  TestNginxLogsWhatUnmaskStopped has the bans and the traps, and
// the log line that comes of it all.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set.
func TestNginxTellsAPagesPartsAsTheDaemonDoes(t *testing.T) {
	raw, err := os.ReadFile("testdata/page_parts.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []struct {
		Name    string
		Headers map[string]string
		Part    bool
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	maps := t.TempDir()
	for name, body := range map[string]string{
		"community-bans-ip.map":    "\"127.0.0.2\" 1;\n",
		"community-bans-ja4.map":   "",
		"community-bans-ipja4.map": "",
	} {
		if err := os.WriteFile(filepath.Join(maps, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const browser, bot = "t13d1516h2_8daaf6152771_02713d6af862", "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb"
	ask := startSite(t, "community_bans:\n  subscribe_mode: fetch_apply\n  action: captcha_only\n  map_dir: "+maps+"\n"+
		"nginx:\n  trusted_lb_extra:\n    - id: local\n      cidrs: [\"127.0.0.0/8\"]\n      header: \"$http_x_client_ja4\"\n"+
		"  ja4_verdicts:\n    extra:\n      - pattern: \""+bot+"\"\n        verdict: \"test_bot\"\n        action: bot\n", "",
		"        location / { return 200 \"$unmask_part_asked|$unmask_part_client\"; }\n")
	for _, c := range list {
		headers := []string{"X-Client-JA4: " + browser}
		for k, v := range c.Headers {
			headers = append(headers, k+": "+v)
		}
		want := "|"
		if c.Part {
			want = "1|"
		}
		if _, got := ask(siteVisitor, "/", headers...); got != want {
			t.Errorf("%s: nginx has it as %q, want %q (%v)", c.Name, got, want, c.Headers)
		}
	}
	for _, c := range []struct{ what, from, ja4 string }{
		{"a bot's fingerprint", siteVisitor, bot},
		{"an address on the shared list", "127.0.0.2", browser},
	} {
		if _, got := ask(c.from, "/", "X-Client-JA4: "+c.ja4, "Sec-Fetch-Mode: no-cors", "Sec-Fetch-Dest: image"); got != "1|1" {
			t.Errorf("%s: nginx has its image as %q, want a part refused over the client itself (1|1)", c.what, got)
		}
	}
}
