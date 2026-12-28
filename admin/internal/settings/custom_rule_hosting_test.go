package settings

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestAHostingCompanyIsNamedByAnyOfItsNames: a condition on the hosting company
// is kept by the catalog's id, whichever name it was written by, on the page
// and in a config.yml alike.
func TestAHostingCompanyIsNamedByAnyOfItsNames(t *testing.T) {
	for _, c := range []struct {
		values, want []string
		refused      string // the word the error names; "" for none
	}{
		{[]string{"sakura", "xserver"}, []string{"sakura", "xserver"}, ""},
		{[]string{"AWS", " Google Cloud ", "conoha"}, []string{"amazon", "google", "gmo"}, ""},
		{[]string{"amazon", "AWS", "Amazon AWS", "EC2"}, []string{"amazon"}, ""},
		{[]string{"Any"}, []string{"any"}, ""},
		{[]string{"sakura", "Example Cloud"}, []string{"sakura"}, "Example Cloud"},
		// The number is the business of a condition on the ASN.
		{[]string{"16509"}, nil, "16509"},
	} {
		rule := func() CustomRule {
			return CustomRule{ID: "cr1", Enabled: true, Action: GeoActionDeny, Conditions: []CustomCondition{{Kind: "Hosting", Values: slices.Clone(c.values)}}}
		}
		saved := rule()
		err := NormalizeCustomRule(&saved)
		if c.refused == "" && (err != nil || !reflect.DeepEqual(saved.Conditions[0].Values, c.want)) {
			t.Errorf("%q saves as %v (%v), want %v", c.values, saved.Conditions, err, c.want)
		}
		if c.refused != "" && (err == nil || !strings.Contains(err.Error(), `"`+c.refused+`" is not a hosting company on the list: amazon, microsoft, `) || !strings.HasSuffix(err.Error(), ", kagoya, or any for all of them")) {
			t.Errorf("%q: the save says %v", c.values, err)
		}
		read, left, err := rule().Readable()
		if c.want == nil {
			if err == nil {
				t.Errorf("%q in a config.yml is applied: %+v", c.values, read)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(read.Conditions[0].Values, c.want) || (len(left) > 0) != (c.refused != "") {
			t.Errorf("%q in a config.yml is read as %v, without %q (%v); want %v", c.values, read.Conditions, left, err, c.want)
		}
	}
}

// Every name finds its own company, and no name is the word for all of them.
func TestTheCatalogsNamesAreEachOnesOwn(t *testing.T) {
	owner := map[string]string{CustomHostingAny: "(all)"}
	for _, hp := range HostingProviders {
		names := map[string]bool{}
		for _, n := range append([]string{hp.ID, hp.Label}, hp.Aliases...) {
			names[strings.ToLower(n)] = true
		}
		for n := range names {
			if was := owner[n]; was != "" {
				t.Errorf("%q names both %s and %s", n, was, hp.ID)
			}
			owner[n] = hp.ID
			if got := HostingProviderNamed(strings.ToUpper(n)); got == nil || got.ID != hp.ID {
				t.Errorf("%q finds %v, want %s", n, got, hp.ID)
			}
		}
		// The page's field takes a list apart at its commas.
		if strings.ContainsAny(hp.ID+hp.Label+strings.Join(hp.Aliases, ""), ",、|") {
			t.Errorf("a name of %s has a separator in it", hp.ID)
		}
	}
	if got := HostingProvidersIn([]string{CustomHostingAny}); len(got) != len(HostingProviders) {
		t.Errorf("%s stands for %d companies of %d", CustomHostingAny, len(got), len(HostingProviders))
	}
	if got := HostingProvidersIn([]string{"xserver", "amazon"}); len(got) != 2 || got[0].ID != "amazon" || got[1].ID != "xserver" {
		t.Errorf("two companies: %+v", got)
	}
}

// Which databases the rules that render go by.
func TestCustomRulesGoBy(t *testing.T) {
	rule := func(enabled bool, kind, value string) CustomRule {
		return CustomRule{ID: "cr" + kind, Enabled: enabled, Action: GeoActionDeny, Conditions: []CustomCondition{{Kind: CustomCondPath, Values: []string{"^/x"}}, {Kind: kind, Values: []string{value}}}}
	}
	for _, c := range []struct {
		what             string
		rules            []CustomRule
		country, network bool
	}{
		{"none", nil, false, false},
		{"by country", []CustomRule{rule(true, "country", "JP")}, true, false},
		{"by AS number", []CustomRule{rule(true, "asn", "64500")}, false, true},
		{"by hosting company", []CustomRule{rule(true, "hosting", "any")}, false, true},
		{"one of each", []CustomRule{rule(true, "hosting", "ovh"), rule(true, "country", "JP")}, true, true},
		{"by address", []CustomRule{rule(true, "ip", "203.0.113.5")}, false, false},
		{"switched off", []CustomRule{rule(false, "country", "JP")}, false, false},
		{"not readable", []CustomRule{rule(true, "country", "Japan")}, false, false},
	} {
		if country, network := (Nginx{CustomRules: c.rules}).CustomRulesGoBy(); country != c.country || network != c.network {
			t.Errorf("%s: country %v network %v, want %v %v", c.what, country, network, c.country, c.network)
		}
	}
}
