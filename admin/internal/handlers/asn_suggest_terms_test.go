package handlers

import (
	"reflect"
	"testing"
)

// TestResolveSuggestTokens pins query tokenization + the brand bridge that feeds
// the AND search (no mmdb needed -- it only touches the static catalog).
func TestResolveSuggestTokens(t *testing.T) {
	cases := []struct {
		q    string
		want []string
	}{
		// single brand token -> the name the networks have (junk raw form not searched)
		{"azure", []string{"Microsoft"}},
		{"gcp", []string{"Google"}},
		{"conoha", []string{"GMO Internet"}},
		{"idcf", []string{"IDC Frontier"}},
		// AND: a brand token is bridged, a plain qualifier stays literal
		{"azure china", []string{"Microsoft", "china"}},
		{"aws data", []string{"Amazon", "data"}},
		// a word the name has in it finds the provider as it is, and the
		// others of the name: a row of one is not to take the word over
		{"microsoft", []string{"microsoft"}},
		{"ovh", []string{"ovh"}},
		{"japan", []string{"japan"}},
		{"KDDI", []string{"KDDI"}},
		{"idc", []string{"idc"}},
		{"frontier", []string{"frontier"}},
		{"communications", []string{"communications"}},
		{"huawei", []string{"huawei"}},
		// numbers name no provider -> literal
		{"16509", []string{"16509"}},
		{"16509 13335", []string{"16509", "13335"}},
		// a non-catalog org name stays literal
		{"comcast", []string{"comcast"}},
		// an AMBIGUOUS token (matches many provider labels: "Google Cloud",
		// "Alibaba Cloud"...) is kept literal rather than bridged to one.
		{"cloud", []string{"cloud"}},
		// 1-char tokens dropped
		{"a ovh", []string{"ovh"}},
		{"  amazon   data ", []string{"amazon", "data"}},
	}
	for _, c := range cases {
		got := resolveSuggestTokens(c.q)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("resolveSuggestTokens(%q) = %v, want %v", c.q, got, c.want)
		}
	}
}

// TestResolveSuggestTokensCap: a pathological query is capped.
func TestResolveSuggestTokensCap(t *testing.T) {
	q := "aa bb cc dd ee ff gg hh ii jj kk" // 11 tokens
	if got := resolveSuggestTokens(q); len(got) > maxSuggestTokens {
		t.Errorf("tokens = %d, want <= %d (%v)", len(got), maxSuggestTokens, got)
	}
}
