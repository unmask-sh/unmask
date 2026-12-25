package settings

import (
	"strings"
	"testing"
)

// A list of hostnames is taken the way it is written, in the form, in
// config.yml and in the container's UNMASK_SERVER_NAME: "a.test, b.test" was
// the name "a.test," before, which answers for nothing.
func TestSplitHostnames(t *testing.T) {
	for in, want := range map[string]string{
		"example.test":                   "example.test",
		"Example.test  www.example.test": "example.test|www.example.test",
		"example.test, www.example.test": "example.test|www.example.test",
		"a.test,b.test,,c.test,":         "a.test|b.test|c.test",
		"a.test,\nb.test\r\n\tc.test":    "a.test|b.test|c.test",
		"~^s{1,2}\\.test$, a.test":       "~^s{1,2}\\.test$,|a.test", // a comma can be the expression's
		"":                               "",
		" , ":                            "",
	} {
		if got := strings.Join(SplitHostnames(in), "|"); got != want {
			t.Errorf("SplitHostnames(%q) = %q, want %q", in, got, want)
		}
	}
}

// What the container's environment put into config.yml with commas is read
// right from then on, the names and the certificate's domains alike.
func TestGatewayNamesWithCommas(t *testing.T) {
	s, err := LoadFromYAML("gateway:\n  listen: [http]\n  hostnames:\n    mode: custom\n    names: \"example.test, www.example.test\"\n" +
		"  certificates:\n    - mode: selfsigned\n      domains: \"example.test, www.example.test\"\n")
	if err != nil {
		t.Fatal(err)
	}
	g := s.Gateway
	g.Normalize()
	const want = "example.test www.example.test"
	if g.Hostnames.Names != want || g.Certificates[0].Domains != want {
		t.Errorf("names %q, domains %q, want %q", g.Hostnames.Names, g.Certificates[0].Domains, want)
	}
	if err := g.Validate(); err != nil {
		t.Error(err)
	}
}
