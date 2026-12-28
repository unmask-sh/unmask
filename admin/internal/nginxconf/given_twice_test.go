package nginxconf

import (
	"os"
	"testing"
)

// The same key twice in one map, and nginx refuses the whole configuration: no
// reload and no start goes through.  Whatever a list of the settings has twice
// -- a row, a value of a rule's condition, a site's name in two cases -- is
// rendered once.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxStartsWithRowsGivenTwice(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const yaml = `challenge:
  sites:
    A.example: {pow_difficulty: 12, observe_only: true, pow_cookie_valid_seconds: 7200, captcha_cookie_valid_seconds: 7200}
    a.example: {pow_difficulty: 13, observe_only: true, pow_cookie_valid_seconds: 7300, captcha_cookie_valid_seconds: 7300}
rate_limit:
  zones:
    - {name: default, requests_per_min: 60, burst: 10}
    - {name: a, requests_per_min: 60, burst: 10, path_patterns: [^/x, ^/x], site: A.example}
    - {name: b, requests_per_min: 60, burst: 10, path_patterns: [^/x], site: a.example}
nginx:
  bypass_ips: [192.0.2.1, 192.0.2.1/32, 192.0.2.1]
  bypass_paths: {paths: [{path: ^/b, site: A.example}, {path: ^/b, site: a.example}, {path: ^/c, site: A.example, safe_methods_only: true}, {path: ^/c, site: a.example, safe_methods_only: true}, {path: ^/b}, {path: ^/b}]}
  protected_paths: {paths: [{path: ^/p, site: A.example, mode: pow}, {path: ^/p, site: a.example, mode: captcha}, {path: ^/p, mode: pow}, {path: ^/p, mode: captcha}]}
  honeypot: {urls: [{path: ^/h, site: A.example}, {path: ^/h, site: a.example, action: deny}, {path: ^/h}, {path: ^/h}]}
  ja4_verdicts: {extra: [{pattern: t13d1516h2_8daaf6152771_b0da82dd1658, verdict: a, action: bot, enabled: true}, {pattern: t13d1516h2_8daaf6152771_b0da82dd1658, verdict: b, action: bot, enabled: true}]}
  geo: {rules: [{country: JP, action: deny, enabled: true}, {country: jp, action: skip, enabled: true}], exempt_paths: [{path: ^/e, site: A.example}, {path: ^/e, site: a.example}]}
  asn: {rules: [{asn: 64500, action: deny, enabled: true}, {asn: 64500, action: skip, enabled: true}, {org: Example, action: deny, enabled: true}, {org: example, action: deny, enabled: true}], exempt_paths: [{path: ^/e, site: A.example}, {path: ^/e, site: a.example}]}
  custom_rules:
    - id: crtwice
      enabled: true
      action: captcha_only
      conditions:
        - {kind: host, values: [twice.example, Twice.Example]}
        - {kind: ip, values: [127.0.0.1, 127.0.0.1]}
        - {kind: ua, values: [reader, reader]}
    - id: crmaps
      enabled: true
      action: deny
      conditions:
        - {kind: asn, values: ['64500', AS64500]}
        - {kind: country, values: [JP, jp]}
        - {kind: ja4, values: [t13d1516h2_8daaf6152771_b0da82dd1658, T13D1516H2_8DAAF6152771_B0DA82DD1658, t13d*, t13d*]}
        - {kind: path, values: [^/x, ^/x]}
`
	ask, _ := startNginxWith(t, bin, mod, yaml, "$unmask_cr_id", "")
	for host, want := range map[string]string{"twice.example": "crtwice", "a.example": ""} {
		if got := ask(false, map[string]string{"Host": host, "User-Agent": "a reader"}); got != want {
			t.Errorf("a visitor of %s meets the rule %q, want %q", host, got, want)
		}
	}
}
