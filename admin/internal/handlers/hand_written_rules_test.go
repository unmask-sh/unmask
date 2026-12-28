package handlers

import (
	"fmt"
	"html"
	"net/http"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestAnUntouchedSaveKeepsBothRegexes: a config.yml may give a path condition
// several regexes, and nginx looks for each.  The tab showed them in one
// field, "^/wp-login, ^/xmlrpc", and any save of it stored that as one regex
// that matches neither.
func TestAnUntouchedSaveKeepsBothRegexes(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Nginx.CustomRules = []settings.CustomRule{
			{ID: "cr1", Label: "probes", Enabled: true, Action: "deny", CreatedAt: 1700000000, Conditions: []settings.CustomCondition{{Kind: "path", Values: []string{"^/wp-login", "^/xmlrpc"}}}},
			{ID: "cr2", Label: "other", Enabled: true, Action: "deny", CreatedAt: 1700000000, Conditions: []settings.CustomCondition{{Kind: "ip", Values: []string{"192.0.2.1", "192.0.2.2"}}}},
		}
	})
	before := h.snapshotSettings().Nginx.EnabledCustomRules()
	_, s := saveTab(t, h, "custom-rules", "custom-rules", untouched)
	after := s.Nginx.EnabledCustomRules()
	if len(before) != 2 || len(after) != 2 {
		t.Fatalf("%d rules before the save and %d after", len(before), len(after))
	}
	re := compileCachedRe(after[0].Conditions[0].Values[0])
	for uri, want := range map[string]bool{"/wp-login.php": true, "/xmlrpc.php": true, "/": false} {
		if re == nil || re.MatchString(uri) != want {
			t.Errorf("after the save %q matches %s: want %v", after[0].Conditions[0].Values, uri, want)
		}
	}
	if !customRuleSame(before[0], after[0]) || !customRuleSame(before[1], after[1]) || after[0].UpdatedAt != 0 {
		t.Errorf("a save that changed nothing changed the rules:\n%+v\n%+v", before, after)
	}
}

// TestTheTabSaysThatARuleIsNotApplied: a rule of the config file that cannot
// be read is not given to nginx, and its card showed it as any other enabled
// rule.
func TestTheTabSaysThatARuleIsNotApplied(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Nginx.CustomRules = []settings.CustomRule{
			{ID: "cr1", Enabled: true, Action: "deny", CreatedAt: 1700000000, Conditions: []settings.CustomCondition{{Kind: "path", Values: []string{"^/api/"}}, {Kind: "method", Values: []string{"DELETE"}}}},
			{ID: "cr2", Enabled: true, Action: "deny", CreatedAt: 1700000000, Conditions: []settings.CustomCondition{{Kind: "ip", Values: []string{"192.0.2.1"}}}},
			{ID: "cr3", Enabled: true, Action: "deny", CreatedAt: 1700000000, Conditions: []settings.CustomCondition{{Kind: "ip", Values: []string{"192.0.2.1", "192.0.2.0/99"}}}},
		}
	})
	page := html.UnescapeString(draftPage(t, h, "custom-rules", nil))
	if n := strings.Count(page, `condition 2 (method): kind "method" is not one of`); n != 1 {
		t.Errorf("the page says %d times that the rule is not applied, want once", n)
	}
	if n := strings.Count(page, `condition 1 (ip): "192.0.2.0/99" is not an address or CIDR`); n != 1 {
		t.Errorf("the page says %d times that a rule is applied without one of its values, want once", n)
	}
	// A rule nginx does not have is not lost by a save of the tab either: the
	// save is refused, for the reason the card gives or for what the page made
	// of a kind it has no name for.
	code, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section=custom-rules", urlEncoded, tabForm(t, h, "custom-rules", "custom-rules", untouched).Encode())
	if to, _ := got["to"].(string); code == http.StatusOK && strings.Contains(to, "saved=1") {
		t.Errorf("the tab saved the rule it could not show: %v", got)
	}
}

// TestTheTabDoesNotSaveARuleWithoutAKeyOfTheFile: "not: true" on a line of a
// rule has no field on its card.  Posted without it by the next save of the
// tab, the rule was one that can be read, and applied to the opposite of what
// the file says.
func TestTheTabDoesNotSaveARuleWithoutAKeyOfTheFile(t *testing.T) {
	japan := []settings.CustomCondition{{Kind: "country", Values: []string{"JP"}}}
	notJapan := []settings.CustomCondition{{Kind: "country", Values: []string{"JP"}, Unknown: map[string]any{"not": true}}}
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Nginx.CustomRules = []settings.CustomRule{
			{ID: "cr1", Label: "abroad", Enabled: true, Action: "deny", CreatedAt: 1700000000, Conditions: notJapan},
			{ID: "cr2", Enabled: true, Action: "deny", CreatedAt: 1700000000, Conditions: []settings.CustomCondition{{Kind: "ip", Values: []string{"192.0.2.1"}}}},
		}
	})
	const why = `condition 1 (country): "not" is not one of kind, values, memo`
	if page := html.UnescapeString(draftPage(t, h, "custom-rules", nil)); strings.Count(page, why) != 1 {
		t.Errorf("the page says %d times why the rule is not applied, want once", strings.Count(page, why))
	}
	code, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section=custom-rules", urlEncoded, tabForm(t, h, "custom-rules", "custom-rules", untouched).Encode())
	if said := fmt.Sprint(got); code == http.StatusOK && strings.Contains(said, "saved=1") || !strings.Contains(said, "rule 1 (abroad)") || !strings.Contains(said, why) {
		t.Errorf("the save answers %d %v, want a refusal that names the rule and the key", code, got)
	}
	if rules := h.snapshotSettings().Nginx.CustomRules; len(rules) != 2 || rules[0].Conditions[0].Unknown["not"] != true {
		t.Errorf("the rules after the refused save: %+v", rules)
	}
	// Nor is it the same rule as one for Japan, which the ask page would call
	// on the list already.
	if dup := customRuleWithConditions(h.snapshotSettings().Nginx.CustomRules, japan); dup != "" {
		t.Errorf("a rule for Japan is said to be on the list as %q", dup)
	}
}

// TestACountryRowShowsTheActionItIsAppliedWith: a word that is no action shows
// as the one the row inherits, and a capital does not hide a known one.
func TestACountryRowShowsTheActionItIsAppliedWith(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Nginx.Geo.Rules = []settings.GeoRule{{Country: "KP", Action: "block", Enabled: true, CreatedAt: 1700000000}, {Country: "CN", Action: "Deny", Enabled: true, CreatedAt: 1700000000}}
		s.Nginx.Asn.Rules = []settings.AsnRule{{ASN: 64500, Action: "block", Enabled: true, CreatedAt: 1700000000}}
	})
	for _, tab := range []string{"geo", "asn"} {
		if page := draftPage(t, h, tab, nil); strings.Contains(page, ">block<") || strings.Contains(page, ">Deny<") {
			t.Errorf("the %s tab shows a word that is no action as one", tab)
		}
	}
	_, s := saveTab(t, h, "geo", "geo", untouched)
	if r := s.Nginx.Geo.Rules; len(r) != 2 || s.Nginx.Geo.RuleAction(r[0].Action) != settings.RateChallengePoWThenCaptcha || s.Nginx.Geo.RuleAction(r[1].Action) != settings.GeoActionDeny {
		t.Errorf("after a save that changed nothing: %+v", r)
	}
}
