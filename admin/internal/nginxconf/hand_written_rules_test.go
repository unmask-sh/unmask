package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestRulesWrittenByHandReachNginx: what a config.yml written by hand holds,
// as nginx gets it -- a word that is no action inherits, a rule without an id
// is there, and a rule that cannot be read is not there with less than it
// says.
func TestRulesWrittenByHandReachNginx(t *testing.T) {
	s, err := settings.LoadFromYAML(`nginx:
  geo: {rules: [{country: KP, action: block, enabled: true}, {country: CN, action: Deny, enabled: true}]}
  custom_rules:
    - {label: no id, enabled: true, action: deny, conditions: [{kind: path, values: ["^/secret-area", "^/other-area"]}]}
    - {id: cr2, enabled: true, action: deny, conditions: [{kind: path, values: ["^/whole-api/"]}, {kind: method, values: [DELETE]}]}
    - {id: cr3, enabled: true, action: deny, conditions: [{kind: ip, values: [203.0.113.0/99]}]}
    - {id: block-admin, enabled: true, action: deny, conditions: [{kind: path, values: ["^/office/(?!login)", "^/back-office/"]}]}
`)
	if err != nil {
		t.Fatal(err)
	}
	inc := renderHTTPInc(t, func(c *settings.Settings) {
		withDatabases(t, c)
		c.Nginx.Geo, c.Nginx.CustomRules = s.Nginx.Geo, s.Nginx.CustomRules
	})
	for _, want := range []string{`"KP" "pow_then_captcha";`, `"CN" "deny";`, `"~^/secret-area|^/other-area" 1;`,
		// A lookahead is nginx's to read, not Go's.
		`"~^/office/(?!login)" 1;`, `"~^/back-office/" 1;`, `"block-admin" "deny";`} {
		if !strings.Contains(inc, want) {
			t.Errorf("http.inc does not hold %s", want)
		}
	}
	for _, not := range []string{"whole-api", "203.0.113.0/99"} {
		if strings.Contains(inc, not) {
			t.Errorf("http.inc holds %q of a rule that cannot be read", not)
		}
	}
}
