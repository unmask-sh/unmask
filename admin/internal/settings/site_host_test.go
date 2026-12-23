package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidSiteHost(t *testing.T) {
	for site, want := range map[string]bool{
		"shop.example.com":   true,
		"a-b.example.com":    true,
		"localhost":          true,
		"203.0.113.9":        true,
		"[2001:db8::1]":      true,
		"intranet_host":      true,
		`"shop.example.com"`: false, // quoted: the rule became one for every host
		`shop.example.com\`:  false, // `nginx -t`: unexpected "$"
		"default":            false, // duplicate default map parameter
		"Include":            false, // opens a file
		"hostnames":          false,
		"volatile":           false,
		"shop example.com":   false,
		"shop.example.com;":  false,
		"*.example.com":      false, // a host map matches whole names only
		"-shop.example.com":  false,
		"":                   false,
	} {
		if got := ValidSiteHost(site); got != want {
			t.Errorf("ValidSiteHost(%q) = %v, want %v", site, got, want)
		}
	}
}

// A custom rule's host line names hosts; the scope picker's word for the
// default scope is not one, and as a map key nginx would read it as its own.
func TestCustomRuleHostRefusesMapWords(t *testing.T) {
	for _, v := range []string{"default", "Default", "include"} {
		c := CustomCondition{Kind: CustomCondHost, Values: []string{v}}
		if err := NormalizeCustomCondition(&c); err == nil {
			t.Errorf("host %q was accepted", v)
		}
	}
	c := CustomCondition{Kind: CustomCondHost, Values: []string{"Shop.Example.com", "defaults.example.com"}}
	if err := NormalizeCustomCondition(&c); err != nil {
		t.Fatalf("real host names were refused: %v", err)
	}
	if len(c.Values) != 2 || c.Values[0] != "shop.example.com" {
		t.Errorf("values = %v", c.Values)
	}
}

// config.yml written by hand: the sites of the rows, and the keys of the
// per-site records, are read in the form a request's is held against.  nginx
// has no regard for a host's case; the daemon found no such row.
func TestLoadReadsSitesInTheOneForm(t *testing.T) {
	const body = `
challenge:
  sites:
    Shop.Example.com: {pow_difficulty: 18}
    news.example.com: {pow_difficulty: 17}
    News.example.com: {pow_difficulty: 12}
branding:
  sites:
    SHOP.example.com.: {site_name: Shop}
nginx:
  bypass_paths: {paths: [{path: ^/feed, site: Shop.Example.com}]}
  protected_paths: {paths: [{path: ^/office/, site: Shop.Example.com}]}
  honeypot: {urls: [{path: ^/old-admin, site: Shop.Example.com}]}
  geo: {exempt_paths: [{path: ^/feed, site: Shop.Example.com}]}
  asn: {exempt_paths: [{path: ^/feed, site: Shop.Example.com}, {path: ^/rss}, {path: ^/all, site: .}]}
rate_limit:
  zones: [{name: login, requests_per_min: 5, burst: 1, path_patterns: [^/login], site: Shop.Example.com}]
`
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := LoadFromYAML(body)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]Settings{"Load": loaded, "LoadFromYAML": restored} {
		n := s.Nginx
		var zone string
		for _, z := range s.RateLimit.Zones {
			if z.Name == "login" {
				zone = z.Site
			}
		}
		got := []string{n.BypassPaths.Paths[0].Site, n.ProtectedPaths.Paths[0].Site, n.Honeypot.URLs[0].Site,
			n.Geo.ExemptPaths[0].Site, n.Asn.ExemptPaths[0].Site, zone}
		if joined := strings.Join(got, " "); joined != strings.TrimSpace(strings.Repeat("shop.example.com ", 6)) {
			t.Errorf("%s: the rows' sites are %s", name, joined)
		}
		if n.Asn.ExemptPaths[1].Site != "" {
			t.Errorf("%s: a row of every site became one of %q", name, n.Asn.ExemptPaths[1].Site)
		}
		if n.Asn.ExemptPaths[2].Site == "" {
			t.Errorf("%s: a row whose site names nothing became one of every site", name)
		}
		if s.Challenge.Sites["shop.example.com"].PowDifficulty != 18 || s.Branding.Sites["shop.example.com"].SiteName != "Shop" {
			t.Errorf("%s: the shop's own records are not found: %v, %v", name, s.Challenge.Sites, s.Branding.Sites)
		}
		if c := s.Challenge.Sites; len(c) != 2 || c["news.example.com"].PowDifficulty != 17 {
			t.Errorf("%s: a site there under two names: %v", name, c)
		}
	}
}

// The daemon answers under /unmask/ alone: the rendered conf and the
// challenge page ask for nothing else.
func TestAnotherBasePathIsNotUsed(t *testing.T) {
	for _, line := range []string{"base_path: /gate", "base_path: /unmask/", `base_path: ""`, "port: 9477"} {
		s, err := LoadFromYAML("server:\n  " + line + "\n")
		if err != nil || s.Server.BasePath != "/unmask" {
			t.Errorf("%s: the daemon would answer under %q (%v)", line, s.Server.BasePath, err)
		}
	}
	for was, said := range map[string]string{"/gate": "/gate", "": "(empty)", "/": "/", "/unmask": "", "/unmask/": ""} {
		s := Settings{Server: Server{BasePath: was}}
		if got := normalizeBasePath(&s); got != said {
			t.Errorf("base_path %q: said as %q, want %q", was, got, said)
		}
	}
}
