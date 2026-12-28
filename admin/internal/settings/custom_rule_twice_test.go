package settings

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestAValueGivenTwiceIsKeptOnce: nginx refuses a map with the same key twice,
// and with it the whole configuration: after "JP, jp" on a rule's line no
// reload and no start of nginx went through.
func TestAValueGivenTwiceIsKeptOnce(t *testing.T) {
	const ja4 = "t13d1516h2_8daaf6152771_b0da82dd1658"
	for kind, c := range map[string]struct{ values, want []string }{
		CustomCondIP:      {[]string{"203.0.113.5", " 203.0.113.5", "203.0.113.6"}, []string{"203.0.113.5", "203.0.113.6"}},
		CustomCondJA4:     {[]string{ja4, strings.ToUpper(ja4), "t13d*", "t13d*"}, []string{ja4, "t13d*"}},
		CustomCondCountry: {[]string{"JP", "US", "jp"}, []string{"JP", "US"}},
		CustomCondASN:     {[]string{"16509", "AS16509", "016509", "4134"}, []string{"16509", "4134"}},
		CustomCondHosting: {[]string{"gmo", "ConoHa"}, []string{"gmo"}},
		CustomCondHost:    {[]string{"shop.example.jp", "Shop.Example.JP"}, []string{"shop.example.jp"}},
	} {
		line := CustomCondition{Kind: kind, Values: slices.Clone(c.values)}
		if err := NormalizeCustomCondition(&line); err != nil || !reflect.DeepEqual(line.Values, c.want) {
			t.Errorf("%s %q saves as %q (%v), want %q", kind, c.values, line.Values, err, c.want)
		}
		read, left, err := CustomRule{Action: GeoActionDeny, Conditions: []CustomCondition{{Kind: kind, Values: c.values}}}.Readable()
		if err != nil || len(left) != 0 || !reflect.DeepEqual(read.Conditions[0].Values, c.want) {
			t.Errorf("%s %q in a config.yml is read as %q, without %q (%v); want %q", kind, c.values, read.Conditions, left, err, c.want)
		}
	}
	// Two patterns of a file are one on the page, and a repeated one is one.
	read, _, err := CustomRule{Action: GeoActionDeny, Conditions: []CustomCondition{{Kind: CustomCondPath, Values: []string{"^/a", "^/b", "^/a"}}}}.Readable()
	if err != nil || !reflect.DeepEqual(read.Conditions[0].Values, []string{"^/a|^/b"}) {
		t.Errorf("three patterns, two of them the same: %+v (%v)", read.Conditions, err)
	}
}
