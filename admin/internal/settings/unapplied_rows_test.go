package settings

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fromYAML is a config.yml as an operator writes it by hand.
func fromYAML(t *testing.T, body string) Settings {
	t.Helper()
	s, err := LoadFromYAML(body)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestAWordThatIsNoActionInherits: "action: block", or "Deny" with a capital,
// on a country or network rule was rendered as skip.  The rule was listed as
// enabled, the page showed the word as its action, and nothing was done to
// the country.
func TestAWordThatIsNoActionInherits(t *testing.T) {
	s := fromYAML(t, `nginx:
  geo:
    default_rule_action: captcha_only
    rules: [{country: KP, action: block, enabled: true}, {country: CN, action: Deny, enabled: true}, {country: FR, action: skip, enabled: true}, {country: BR, action: refuse, enabled: true, rate_per_min: 9}]
  asn:
    default_rule_action: Block
    rules: [{asn: 64500, action: Deny, enabled: true}, {org: Example Net, action: stop, enabled: true}]
    providers: [{id: ovh, action: DENY, enabled: true}]
`)
	for cc, want := range map[string]string{"KP": "captcha_only", "CN": "deny", "FR": "skip"} {
		if got := s.Nginx.Geo.RuleAction(s.Nginx.Geo.LookupRule(cc).Action); got != want {
			t.Errorf("country %s: %q, want %q", cc, got, want)
		}
	}
	if rr := s.Nginx.Geo.RateRules(); len(rr) != 1 || rr[0].Action != "captcha_only" {
		t.Errorf("a throttled country's action over its rate: %+v", rr)
	}
	// The default for the rows is no action either: the built-in one stands.
	if got := s.Nginx.Asn.ResolvedDefaultRuleAction(); got != RateChallengePoWThenCaptcha {
		t.Errorf("the networks' default action: %q", got)
	}
	got := map[string]string{}
	for _, e := range s.Nginx.Asn.WalkEntries() {
		if e.OrgPattern != "" {
			got[e.OrgPattern] = e.Action
		} else if e.ASN == 64500 {
			got["AS64500"] = e.Action
		}
	}
	if got["AS64500"] != "deny" || got["Example Net"] != RateChallengePoWThenCaptcha {
		t.Errorf("the networks' actions: %v", got)
	}
	if act, _ := s.Nginx.Asn.ResolveAction(64500, ""); act != "deny" {
		t.Errorf("the daemon reads AS64500's action as %q", act)
	}
	// Nor is a default for the countries no rule names an order to challenge
	// them all.
	if got := fromYAML(t, "nginx: {geo: {default_action: pass}, asn: {default_action: none}}\n").Nginx; got.Geo.ResolvedDefaultAction() != "skip" || got.Asn.ResolvedDefaultAction() != "skip" {
		t.Errorf("a default action that is no action: %q, %q", got.Geo.ResolvedDefaultAction(), got.Asn.ResolvedDefaultAction())
	}
}

// TestACustomRuleWrittenByHandIsReadAsThePageSavesIt: a rule without an id was
// listed as enabled and never rendered, and one with two regexes on a line
// lost both the first time the tab was saved.
func TestACustomRuleWrittenByHandIsReadAsThePageSavesIt(t *testing.T) {
	const body = `nginx:
  custom_rules:
    - {label: no id, enabled: true, action: deny, conditions: [{kind: path, values: ["^/secret-area"]}]}
    - {id: cr1, enabled: true, action: deny, conditions: [{kind: path, values: ["^/wp-login", "(?i)^/xmlrpc"]}, {kind: Country, values: [cn, " fr "]}]}
    - {id: cr1, enabled: true, action: captcha_only, conditions: [{kind: asn, values: [AS64500]}]}
    - {id: My Rule, enabled: true, action: monitor, conditions: [{kind: ip, values: [203.0.113.0/24]}]}
`
	rules := fromYAML(t, body).Nginx.EnabledCustomRules()
	if len(rules) != 4 {
		t.Fatalf("%d of the 4 rules are applied: %+v", len(rules), rules)
	}
	ids := map[string]bool{}
	for _, r := range rules {
		if ids[r.ID] || !customRuleIDRE.MatchString(r.ID) {
			t.Errorf("the id %q of %+v", r.ID, r)
		}
		ids[r.ID] = true
	}
	if rules[1].ID != "cr1" {
		t.Errorf("the first rule with an id does not keep it: %q", rules[1].ID)
	}
	if got, want := rules[1].Conditions, []CustomCondition{
		{Kind: CustomCondPath, Values: []string{"^/wp-login|(?:(?i)^/xmlrpc)"}}, {Kind: CustomCondCountry, Values: []string{"CN", "FR"}},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("the conditions are read as %+v, want %+v", got, want)
	}
	if got := rules[2].Conditions[0].Values; !reflect.DeepEqual(got, []string{"64500"}) {
		t.Errorf("an AS number is read as %v", got)
	}
	// render-nginx and the daemon each load the file: the same ids.
	again := fromYAML(t, body).Nginx.EnabledCustomRules()
	for i := range rules {
		if again[i].ID != rules[i].ID {
			t.Errorf("rule %d is %q in one process and %q in the next", i, rules[i].ID, again[i].ID)
		}
	}
}

// TestACustomRuleThatCannotBeReadIsNotApplied: the conditions of a rule all
// have to hold.  One of a kind this version does not know, or with no value,
// was left out by itself, and the rule matched more than it says: "path
// ^/api/ and method DELETE" denied all of /api/.
func TestACustomRuleThatCannotBeReadIsNotApplied(t *testing.T) {
	s := fromYAML(t, `nginx:
  custom_rules:
    - {id: cr1, label: api, enabled: true, action: deny, conditions: [{kind: path, values: ["^/api/"]}, {kind: method, values: [DELETE]}]}
    - {id: cr2, enabled: true, action: deny, conditions: [{kind: path, values: ["^/api/"]}, {kind: country, values: []}]}
    - {id: cr3, enabled: true, action: deny, conditions: [{kind: ip, values: [203.0.113.0/99]}]}
    - {id: cr4, enabled: true, action: block, conditions: [{kind: ip, values: [203.0.113.0/24]}]}
    - {id: cr5, enabled: false, action: block, conditions: [{kind: ip, values: [203.0.113.0/24]}]}
    - {id: cr6, enabled: true, action: deny, conditions: [{kind: ip, values: [203.0.113.0/24, 203.0.113.0/99, 198.51.100.7]}]}
`)
	// One value of several is another matter: any of them is enough, so the
	// rule without it matches less, not more.
	got := s.Nginx.EnabledCustomRules()
	if len(got) != 1 || got[0].ID != "cr6" || !reflect.DeepEqual(got[0].Conditions[0].Values, []string{"203.0.113.0/24", "198.51.100.7"}) {
		t.Errorf("applied: %+v, want cr6 alone, without the address that is none", got)
	}
	// The rule stays as it is written, for the page to show, and each is named.
	if got := s.Nginx.CustomRules[0].Conditions; len(got) != 2 || got[1].Kind != "method" {
		t.Errorf("the rule that cannot be read was rewritten: %+v", got)
	}
	if got := s.Nginx.CustomRules[5].Conditions[0].Values; len(got) != 3 {
		t.Errorf("the rule with an address that is none was rewritten: %v", got)
	}
	var said []string
	for _, is := range s.PatternIssues() {
		said = append(said, is.String())
	}
	for i, want := range []string{
		`nginx.custom_rules[0] (api): condition 2 (method): kind "method" is not one of `,
		`nginx.custom_rules[1]: condition 2 (country) has no value; the rule is not applied`,
		`nginx.custom_rules[2]: condition 1 (ip): "203.0.113.0/99" is not an address or CIDR; the rule is not applied`,
		`nginx.custom_rules[3]: action "block" is not one of `,
		`nginx.custom_rules[5]: condition 1 (ip): "203.0.113.0/99" is not an address or CIDR; the rule is applied without that value`,
	} {
		if i >= len(said) || !strings.HasPrefix(said[i], want) {
			t.Errorf("line %d does not say %q: %q", i, want, said)
		}
	}
	if len(said) != 5 {
		t.Errorf("%d lines, want 5: %q", len(said), said)
	}
}

// TestALineWithAKeyNobodyKnowsIsNoCondition: "not: true" on a line of a rule
// was dropped with a line in the log, and the rule applied to the opposite of
// what it says: a deny for every country but Japan was one for Japan.  The key
// stays in the file, where a save of any page took it out.
func TestALineWithAKeyNobodyKnowsIsNoCondition(t *testing.T) {
	s := fromYAML(t, `nginx:
  custom_rules:
    - {id: cr1, label: abroad, enabled: true, action: deny, conditions: [{kind: path, values: ["^/api/"]}, {kind: country, values: [JP], not: true, also: [1]}]}
    - {id: cr2, enabled: true, action: deny, conditions: [{kind: country, values: [FR], memo: a note}], note: a rule's own key is no part of whom it is for}
    - {label: no id, enabled: true, action: deny, conditions: [{kind: path, values: ["^/secret-area"]}, {kind: country, values: [CN, FR], memo: abroad}]}
`)
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := Save(s, path); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]Settings{"as written": s, "after a save": fromYAML(t, string(saved))} {
		var ids, said []string
		for _, r := range s.Nginx.EnabledCustomRules() {
			ids = append(ids, r.ID)
		}
		// The last is the id 0.1.64 makes of the rule without one: the access
		// log names the rule by it, before and after an update.
		if want := []string{"cr2", "cr3dt2sk9v7re6n"}; !reflect.DeepEqual(ids, want) {
			t.Errorf("%s: applied are %v, want %v", name, ids, want)
		}
		for _, is := range s.PatternIssues() {
			said = append(said, is.String())
		}
		if want := []string{`nginx.custom_rules[0] (abroad): condition 2 (country): "also" is not one of kind, values, memo; the rule is not applied`}; !reflect.DeepEqual(said, want) {
			t.Errorf("%s: said is %q, want %q", name, said, want)
		}
		if got := s.Nginx.CustomRules[0].Conditions[1].Unknown; !reflect.DeepEqual(got, map[string]any{"not": true, "also": []any{1}}) {
			t.Errorf("%s: the line keeps %v", name, got)
		}
	}
}

// TestWhatThePageAloneRefusesIsStillApplied: a rule of a config.yml was given
// to nginx as it stood.  Read as the page saves one, a deny whose path began
// with a lookahead, or whose list was longer than the page's field takes, or
// whose name was a sentence, was not applied at all: what it refused got in.
func TestWhatThePageAloneRefusesIsStillApplied(t *testing.T) {
	var long []string
	for i := range 90 {
		long = append(long, fmt.Sprintf("^/retired-section-%02d/", i))
	}
	s := fromYAML(t, `nginx:
  custom_rules:
    - {id: cr1, enabled: true, action: deny, conditions: [{kind: path, values: ["^/admin/(?!login)", "^/old/"]}]}
    - {id: cr2, enabled: true, action: deny, conditions: [{kind: path, values: ["`+strings.Join(long, `", "`)+`"]}]}
    - {id: cr3, label: `+strings.Repeat("name ", 20)+`, enabled: true, action: deny, conditions: [{kind: ip, values: [203.0.113.7], memo: `+strings.Repeat("why ", 90)+`}]}
    - {id: cr4, enabled: true, action: monitor, rate_per_min: 5, rate_action: block, conditions: [{kind: ua, values: ["(a+)+$"]}]}
    - {id: cr5, enabled: true, action: deny, conditions: [{kind: host, values: [My_Shop.example.com, "[2001:db8::7]"]}]}
`)
	rules := s.Nginx.EnabledCustomRules()
	if len(rules) != 5 {
		t.Fatalf("%d of the 5 rules are applied: %+v", len(rules), rules)
	}
	// As they are written: a row for each, where one expression for all of
	// them is one the page's field would not take.
	if got := rules[0].Conditions[0].Values; !reflect.DeepEqual(got, []string{"^/admin/(?!login)", "^/old/"}) {
		t.Errorf("the patterns of the first rule: %q", got)
	}
	if got := rules[1].Conditions[0].Values; !reflect.DeepEqual(got, long) {
		t.Errorf("%d patterns of a long list, want its %d", len(got), len(long))
	}
	if got := rules[4].Conditions[0].Values; !reflect.DeepEqual(got, []string{"my_shop.example.com", "[2001:db8::7]"}) {
		t.Errorf("the hosts of the last rule: %q", got)
	}
	if rules[3].RatePerMin != 5 || rules[3].RateAction != "" {
		t.Errorf("an answer over the limit that is none: %+v", rules[3])
	}
	// Named where nginx may see it otherwise than it is meant.
	var said []string
	for _, is := range s.PatternIssues() {
		said = append(said, is.String())
	}
	for i, want := range []string{
		"nginx.custom_rules[0]: the pattern \"^/admin/(?!login)\" is refused: ",
		"nginx.custom_rules[3]: the pattern \"(a+)+$\" is refused: ",
		"nginx.custom_rules[3]: the answer over the rate limit \"block\" is not one of ",
	} {
		if i >= len(said) || !strings.HasPrefix(said[i], want) {
			t.Errorf("line %d does not say %s: %q", i, want, said)
		}
	}
	if len(said) != 3 {
		t.Errorf("%d lines, want 3: %q", len(said), said)
	}
	// The page still refuses the one and the other.
	for _, i := range []int{0, 2} {
		if r := rules[i]; NormalizeCustomRule(&r) == nil {
			t.Errorf("rule %d would be saved from the page", i)
		}
	}
}

// TestAnIDWrittenByHandStays: the access log and the events name a rule by its
// id.  One with a hyphen was exchanged for a made one, and one that cannot be
// an id for one made from the rule, a new one with every edit.
func TestAnIDWrittenByHandStays(t *testing.T) {
	ids := func(action string) []string {
		var out []string
		for _, r := range fromYAML(t, `nginx:
  custom_rules:
    - {id: Block-Admin_2, enabled: true, action: `+action+`, conditions: [{kind: path, values: [^/admin/]}]}
    - {id: "the shop, abroad", enabled: true, action: `+action+`, conditions: [{kind: path, values: [^/shop/]}]}
    - {id: "the shop, abroad", enabled: true, action: `+action+`, conditions: [{kind: path, values: [^/cart/]}]}
`).Nginx.EnabledCustomRules() {
			out = append(out, r.ID)
		}
		return out
	}
	was, is := ids("deny"), ids("captcha_only")
	if len(was) != 3 || was[0] != "block-admin_2" || was[1] != is[1] || was[1] == was[2] || !customRuleIDRE.MatchString(was[1]) {
		t.Errorf("the ids are %q, and %q with another action", was, is)
	}
}

// TestPassIsSkip: "pass" is the operating mode's word for what skip does, and
// "monitor" a custom rule's.  Read as no action, they had a country challenged
// that the operator let be.
func TestPassIsSkip(t *testing.T) {
	s := fromYAML(t, `nginx:
  geo: {default_rule_action: pass, rules: [{country: FR, action: Pass, enabled: true}, {country: DE, action: allow, enabled: true}, {country: BR, enabled: true},
    {country: IT, action: monitor, enabled: true}, {country: ES, action: none, enabled: true}, {country: PT, action: "off", enabled: true}]}
  asn: {rules: [{asn: 64500, action: pass, enabled: true}]}
`)
	for _, r := range s.Nginx.Geo.Rules {
		if got := s.Nginx.Geo.RuleAction(r.Action); got != GeoActionSkip {
			t.Errorf("%s (%q): %s", r.Country, r.Action, got)
		}
	}
	if got, _ := s.Nginx.Asn.ResolveAction(64500, ""); got != GeoActionSkip {
		t.Errorf("AS64500: %s", got)
	}
	if is := s.PatternIssues(); len(is) != 0 {
		t.Errorf("named as not applied: %v", is)
	}
}

// TestRowsNotAppliedAsWrittenAreNamed: one line for each, with what is done
// instead, and none for a file that says what it means.
func TestRowsNotAppliedAsWrittenAreNamed(t *testing.T) {
	s := fromYAML(t, `nginx:
  bypass_ips: [203.0.113.0/33, 198.51.100.7, 2001:db8::/32]
  stats_exclude_ips: [localhost]
  geo:
    default_action: stop
    rules: [{country: KP, action: block, enabled: true}, {country: CN, action: Deny, enabled: true}, {country: FR, action: block, enabled: false}]
  asn: {rules: [{asn: 64500, action: block, enabled: true}], providers: [{id: ovh, action: stop, enabled: true}]}
  honeypot: {default_action: Deny, urls: [{path: /trap, action: ban}, {path: /old, action: ban, disabled: true}]}
  challenge_targets: {extra: [badbot], extra_action: [Deny]}
  search_bots: {upstream_group_mode: {seo: Black, ai-training: black}}
  ja4_verdicts: {extra: [{pattern: t13d1516h2_*, verdict: mine, action: deny}]}
rate_limit:
  zones: [{requests_per_min: 5, burst: 5}, {name: login, requests_per_min: 5, burst: 5}, {name: login, requests_per_min: 9, burst: 5}, {name: login, site: shop.example.com, requests_per_min: 9, burst: 5}]
`)
	got := map[string]string{}
	for _, is := range s.PatternIssues() {
		if is.Instead == "" {
			t.Errorf("not one of these rows: %s", is)
		}
		got[is.Key+" "+is.Problem] = is.Instead
	}
	const net, chain = "is not one of skip, pow_only, captcha_only, pow_then_captcha, deny", "is not one of pow_only, captcha_only, pow_then_captcha, deny"
	want := map[string]string{
		`nginx.geo.default_action "stop" ` + net:                                              "skip is used",
		`nginx.geo.rules[KP].action "block" ` + net:                                           "the rule does what one without an action does (pow_then_captcha)",
		`nginx.asn.rules[AS64500].action "block" ` + net:                                      "the rule does what one without an action does (pow_then_captcha)",
		`nginx.asn.providers[ovh].action "stop" ` + net:                                       "the rule does what one without an action does (pow_then_captcha)",
		`nginx.honeypot.default_action "Deny" ` + chain:                                       "the default is used",
		`nginx.honeypot.urls[/trap].action "ban" ` + chain:                                    "the default is used",
		`nginx.challenge_targets.extra_action[badbot] "Deny" ` + chain:                        "the default is used",
		`nginx.search_bots.upstream_group_mode[seo] "Black" is not one of white, black, none`: "the group keeps its own default",
		`nginx.ja4_verdicts.extra[t13d1516h2_*].action "deny" is not one of bot, suspect, ok`: "the row counts as ok",
		`nginx.bypass_ips "203.0.113.0/33" is not an address or a range`:                      "the row is not applied",
		`nginx.stats_exclude_ips "localhost" is not an address or a range`:                    "the row is not applied",
		`rate_limit.zones[0] the zone has no name`:                                            "it is not applied",
		`rate_limit.zones[login] another zone has the same name`:                              "the first of them is applied",
	}
	if !reflect.DeepEqual(got, want) {
		for k, v := range want {
			if got[k] != v {
				t.Errorf("not said: %s; %s (got %q)", k, v, got[k])
			}
			delete(got, k)
		}
		for k, v := range got {
			t.Errorf("said, and not wanted: %s; %s", k, v)
		}
	}
	if is := defaults().PatternIssues(); len(is) != 0 {
		t.Errorf("a new install has rows that are not applied: %v", is)
	}
}
