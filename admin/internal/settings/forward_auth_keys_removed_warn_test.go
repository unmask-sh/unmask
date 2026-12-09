package settings

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// The keys forward-auth alone read are named when a config still carries
// them, so the operator knows they changed nothing and can go.
func TestWarnRemovedForwardAuthKeys(t *testing.T) {
	capture := func(raw string) string {
		var buf bytes.Buffer
		old := log.Writer()
		log.SetOutput(&buf)
		defer log.SetOutput(old)
		warnRemovedForwardAuthKeys("/etc/unmask/config.yml", []byte(raw))
		return buf.String()
	}

	got := capture("nginx:\n  trust_forwarded_site: false\nrate_limit:\n  default:\n    requests_per_min: 100\n    window_sec: 60\n" +
		"  ja4_limit:\n    enabled: true\n    window_sec: 30\n  zones:\n    - name: api\n    - name: login\n      window_sec: 45\n    - name: feed\n      window_sec: 20\n")
	for _, want := range []string{
		"nginx.trust_forwarded_site", "rate_limit.default.window_sec", "rate_limit.ja4_limit.window_sec",
		"rate_limit.zones[].window_sec", "REMOVED in 0.1.62", "/etc/unmask/config.yml",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("the warning must mention %q, got: %s", want, got)
		}
	}
	for _, absent := range []string{"rate_limit.ip_limit.window_sec", "rate_limit.ipja4_limit.window_sec"} {
		if strings.Contains(got, absent) {
			t.Errorf("a key the file does not carry is named: %q in %s", absent, got)
		}
	}
	if n := strings.Count(got, "rate_limit.zones[].window_sec"); n != 1 {
		t.Errorf("the zones' key is named %d times, want once", n)
	}
	if n := strings.Count(got, "\n"); n != 1 {
		t.Errorf("one line for all of them, got %d:\n%s", n, got)
	}

	if got := capture("nginx:\n  trusted_lb_presets: [gcp]\nrate_limit:\n  default:\n    requests_per_min: 100\n    burst: 50\n"); got != "" {
		t.Fatalf("no leftover key -> no warning, got: %s", got)
	}
	if got := capture(":: not yaml ::"); got != "" {
		t.Fatalf("unparsable yaml must stay silent here (Load already errors), got: %s", got)
	}
}
