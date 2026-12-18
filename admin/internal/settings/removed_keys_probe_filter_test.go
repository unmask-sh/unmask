package settings

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestRemovedKeysWarnOnce: a key one of the warnRemoved* functions names is
// reported by that line alone.  The strict probe would add the generic
// "ignored, defaults used", which reads as though a setting had been thrown
// away next to the line that says its loss changes nothing.  Each case also
// checks that the dedicated line still comes, so the key is never silenced
// outright -- and a struct renamed under removedKeyRE fails here instead of
// quietly bringing the second line back.
func TestRemovedKeysWarnOnce(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		warn func(resolved string, raw []byte)
		want string // in the dedicated line
	}{
		{"challenge_targets.all", "nginx:\n  challenge_targets:\n    all: true\n", warnRemovedChallengeAll, "challenge_targets.all"},
		{"global.passthrough", "global:\n  passthrough: true\n", warnRemovedGlobalPassthrough, "passthrough"},
		{"search_bots upstream lists",
			"nginx:\n  search_bots:\n    upstream_disabled: [a]\n    upstream_ua_enabled: [b]\n    upstream_pattern_mode:\n      x: block\n",
			warnRemovedUpstreamLists, "upstream_"},
		{"audit_retention_days", "audit_retention_days: 30\n", warnRemovedAuditRetention, "audit_retention_days"},
		{"rate_limit.reuse.pass_per_hour", "rate_limit:\n  reuse:\n    pass_per_hour: 10\n", warnRemovedReusePassPerHour, "pass_per_hour"},
		{"forward-auth keys",
			"nginx:\n  trust_forwarded_site: false\nrate_limit:\n  default:\n    window_sec: 60\n  ip_limit:\n    window_sec: 60\n" +
				"  ja4_limit:\n    window_sec: 60\n  ipja4_limit:\n    window_sec: 60\n  zones:\n    - name: a\n      window_sec: 5\n",
			warnRemovedForwardAuthKeys, "REMOVED in 0.1.62"},
	}
	for _, c := range cases {
		dec := yaml.NewDecoder(strings.NewReader(c.raw))
		dec.KnownFields(true)
		var probe Settings
		err := dec.Decode(&probe)
		if err == nil {
			t.Errorf("%s: the strict probe found nothing, so this case no longer tests the filter", c.name)
			continue
		}
		if got := withoutKeysWarnedElsewhere(withoutRelocatedAppearanceKeys(err.Error())); got != "" {
			t.Errorf("%s: the generic line still reports the key:\n%s", c.name, got)
		}
		var buf bytes.Buffer
		old := log.Writer()
		log.SetOutput(&buf)
		c.warn("/etc/unmask/config.yml", []byte(c.raw))
		log.SetOutput(old)
		if !strings.Contains(buf.String(), c.want) {
			t.Errorf("%s: the dedicated warning is missing (want %q), got: %q", c.name, c.want, buf.String())
		}
	}
}

// A genuine typo beside a removed key still reaches the generic line, and so
// does a misspelling of a removed key itself.
func TestRemovedKeysFilterKeepsTypos(t *testing.T) {
	raw := "rate_limit:\n  default:\n    window_sec: 60\n    window_secs: 60\n    requets_per_min: 100\n"
	dec := yaml.NewDecoder(strings.NewReader(raw))
	dec.KnownFields(true)
	var probe Settings
	err := dec.Decode(&probe)
	if err == nil {
		t.Fatal("the strict probe found nothing")
	}
	got := withoutKeysWarnedElsewhere(err.Error())
	for _, want := range []string{"window_secs", "requets_per_min"} {
		if !strings.Contains(got, want) {
			t.Errorf("the typo %q was swallowed:\n%s", want, got)
		}
	}
	if strings.Contains(got, "field window_sec not found") {
		t.Errorf("the removed key survived the filter:\n%s", got)
	}
}
