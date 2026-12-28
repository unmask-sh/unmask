package settings

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// What is shown has no credential in it, whatever is asked for: not the ones
// that have a field, on a site's own record either, nor one typed into the
// address of something else.
func TestShownHasNoCredential(t *testing.T) {
	s := defaults()
	fillCredentials(reflect.ValueOf(&s).Elem(), "settings", 0)
	s = s.mapSecrets(func(path string, p *string) { *p = "LEAK-" + path })
	s.AIAdvisor.Endpoint = "https://ann:LEAK-in-an-address@models.example/v1"
	s.VersionCheckURL = "https://example.com/version?token=LEAK-in-a-query"
	s.Nginx.BypassPaths.Paths = []BypassPath{{Path: "^/hooks/receiver"}, {Path: `^/download\?token=`}}
	keys := [][]string{nil}
	for _, section := range yamlFields(reflect.TypeFor[Settings]()) {
		keys = append(keys, []string{section.name})
	}
	masks := 0
	eachSecret(&s, func(path, _ string) {
		masks++
		keys = append(keys, []string{path})
	})
	for _, k := range keys {
		text, _, err := Shown(s, k)
		if err != nil || strings.Contains(text, "LEAK") {
			t.Errorf("%q: %v\n%s", k, err, text)
		}
		if got := strings.Count(text, redactedSecret); k == nil && got != masks+2 {
			t.Errorf("%d values are masked, want %d and the two addresses", got, masks)
		} else if len(k) == 1 && IsSecretField(k[0]) && got != 1 {
			t.Errorf("%s: %d masks in\n%s", k[0], got, text)
		}
	}
	// A pattern for a path of the site's own is no credential.
	if text, _, _ := Shown(s, []string{"nginx.bypass_paths"}); !strings.Contains(text, "^/hooks/receiver") || !strings.Contains(text, `^/download\?token=`) {
		t.Errorf("the bypass paths:\n%s", text)
	}
	// One that is not set says so, and s itself is as it was.
	if text, unset, _ := Shown(defaults(), []string{"smtp.password", "secret.bv_secret"}); strings.Contains(text, redactedSecret) || !slices.Contains(unset, "smtp.password") {
		t.Errorf("no password and no key: %q, unset %q", text, unset)
	}
	if s.Secret.BVSecret == redactedSecret || s.Challenge.Sites["probe"].PublicTestPagesPassword == redactedSecret {
		t.Error("showing the settings masked them")
	}
}

// Without a key it is all of them, as the file has them.
func TestShownIsWhatTheFileHas(t *testing.T) {
	s := defaults()
	s.Nginx.CustomRules = []CustomRule{{ID: "cr1", Label: "多すぎる: \"x\"", Enabled: true, Action: "deny", Conditions: []CustomCondition{{Kind: "ua", Values: []string{"(?i)bot|#x"}, Memo: "a: b"}}}}
	s.Challenge.Sites = map[string]ChallengeValues{"shop.example": {PowDifficulty: 14}}
	got, unset, err := Shown(s, nil)
	if want := mustYAML(t, s.WithSecretsRedacted()); err != nil || unset != nil || got != want {
		t.Errorf("shown (%v, %q):\n%s\nwant\n%s", err, unset, got, want)
	}
}

// With keys it is those parts, under the keys above them, each once and in the
// file's order.
func TestShownPartByPart(t *testing.T) {
	s := defaults()
	s.Server.Port = 9815
	s.Nginx.Geo.Rules = []GeoRule{{Country: "JP", Action: "skip", Enabled: true}}
	s.Challenge.Sites = map[string]ChallengeValues{"example": {PowDifficulty: 13}, "example.jp": {PowDifficulty: 14}, "shop.example.jp": {PowDifficulty: 15}}
	const (
		port = "server:\n    port: 9815\n"
		geo  = "nginx:\n    geo:\n        rules:\n            - country: JP\n              action: skip\n              enabled: true\n"
	)
	for _, c := range []struct {
		keys, want string
		unset      string
	}{
		{"server.port", port, ""},
		{"nginx.geo.rules", geo, ""},
		{"nginx.geo.rules server.port nginx.geo.rules", port + geo, ""},
		{"nginx.geo.rules nginx.geo.", geo, ""},
		{"challenge.sites.example.jp.pow_difficulty", "challenge:\n    sites:\n        example.jp:\n            pow_difficulty: 14\n", ""},
		{"challenge.sites.shop.example.jp.pow_difficulty", "challenge:\n    sites:\n        shop.example.jp:\n            pow_difficulty: 15\n", ""},
		{"challenge.sites.example.pow_difficulty", "challenge:\n    sites:\n        example:\n            pow_difficulty: 13\n", ""},
		{"nginx.custom_rules", "", "nginx.custom_rules"},
		{"nginx.custom_rules server.port", port, "nginx.custom_rules"},
	} {
		got, unset, err := Shown(s, strings.Fields(c.keys))
		if err != nil || got != c.want || strings.Join(unset, " ") != c.unset {
			t.Errorf("%s: %v, unset %q\n%s\nwant\n%s", c.keys, err, unset, got, c.want)
		}
	}
	// Every setting can be asked for by its place in the file.
	var walk func(t *testing.T, typ reflect.Type, above string)
	walk = func(t *testing.T, typ reflect.Type, above string) {
		for _, f := range yamlFields(typ) {
			key := strings.TrimPrefix(above+"."+f.name, ".")
			if _, _, err := Shown(s, []string{key}); err != nil {
				t.Errorf("%s: %v", key, err)
			}
			for f.typ.Kind() == reflect.Pointer {
				f.typ = f.typ.Elem()
			}
			if f.typ.Kind() == reflect.Struct {
				walk(t, f.typ, key)
			}
		}
	}
	walk(t, reflect.TypeFor[Settings](), "")
}

// A key that is no setting is refused, with the ones there are.
func TestShownNamesWhatThereIs(t *testing.T) {
	s := defaults()
	s.Nginx.CustomRules = []CustomRule{{ID: "cr1"}}
	for key, want := range map[string]string{
		"":                        `no setting "": the key is empty`,
		"ratelimit":               `no setting "ratelimit": the sections are db, secret, `,
		"nginx.geos":              `no setting "nginx.geos": nginx has `,
		"nginx.geo.rule":          `no setting "nginx.geo.rule": nginx.geo has default_action, `,
		"server.port.x":           `no setting "server.port.x": server.port has nothing under it`,
		"nginx.custom_rules.cr1":  `no setting "nginx.custom_rules.cr1": nginx.custom_rules is a list, and is shown as a whole`,
		"challenge.sites.example": `no setting "challenge.sites.example": challenge.sites has nothing in it`,
	} {
		text, _, err := Shown(s, []string{"server.port", key})
		if !errors.Is(err, ErrNoSetting) || !strings.HasPrefix(err.Error(), want) || text != "" {
			t.Errorf("%q: %v (%q), want %q", key, err, text, want)
		}
	}
	s.Challenge.Sites = map[string]ChallengeValues{"b.example": {}, "a.example": {}}
	if _, _, err := Shown(s, []string{"challenge.sites.c.example"}); err == nil || !strings.HasSuffix(err.Error(), "challenge.sites has a.example, b.example") {
		t.Errorf("a site there is not: %v", err)
	}
}
