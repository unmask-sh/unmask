package settings

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The settings export is offered for another host and for git, and its secrets
// are masked.  Read as a config.yml, the mask was the key of the pass cookies
// -- a string in the public source -- and every password.
func TestTheExportsMaskIsNoSecret(t *testing.T) {
	old := presetBackfillStampFile
	presetBackfillStampFile = filepath.Join(t.TempDir(), "stamp") // not this machine's
	t.Cleanup(func() { presetBackfillStampFile = old })

	have := secretSettings()
	have.Secret.AdminSecret = "the-admins-own-key"
	export := have.WithSecretsRedacted()
	export.RateLimit.Default.RequestsPerMin = 77
	body := mustYAML(t, export)
	p := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	var set []string
	eachSecret(&have, func(path, value string) {
		if value != "" {
			set = append(set, path)
		}
	})
	if n := strings.Count(body, redactedSecret); n != len(set) || !slices.Contains(set, "challenge.sites.shop.captcha.hcaptcha_secret_key") {
		t.Fatalf("%d masks in the export, %d secrets set: %v", n, len(set), set)
	}
	if got := MaskedSecrets(p); !slices.Equal(got, set) {
		t.Errorf("masked: %v\nwant    %v", got, set)
	}

	// Nothing to put in their place: they are not set.  A key is made where
	// one is needed.
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	eachSecret(&s, func(path, value string) {
		switch path {
		case "secret.bv_secret", "secret.captcha_secret_base", "secret.admin_secret":
			if value == "" || IsSecretMask(value) {
				t.Errorf("%s is %q, want a key made here", path, value)
			}
		default:
			if value != "" {
				t.Errorf("%s is %q, want it not set", path, value)
			}
		}
	})

	// A process that has the values goes on with them, on the settings of the
	// export, and a save puts them into the file.
	got, err := MutateOver(p, have, func(*Settings) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	reread, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]Settings{"saved": got, "read again": reread} {
		if s.RateLimit.Default.RequestsPerMin != 77 {
			t.Errorf("%s: the export's own settings are not in force", name)
		}
		want := map[string]string{}
		eachSecret(&have, func(path, value string) { want[path] = value })
		eachSecret(&s, func(path, value string) {
			if value != want[path] {
				t.Errorf("%s: %s is %q, want %q", name, path, value, want[path])
			}
		})
	}
	if got := MaskedSecrets(p); got != nil {
		t.Errorf("the file still holds masks after a save: %v", got)
	}
}

// The tables name each credential by where it sits in config.yml: the names
// go into log lines, doctor and the admin, for someone to look up there.
func TestSecretsAreNamedByTheirPlaceInTheFile(t *testing.T) {
	s := defaults()
	want := map[string]string{}
	for i, f := range secretFieldList {
		*f.ptr(&s) = "outer-" + string(rune('a'+i))
		want[f.path] = *f.ptr(&s)
	}
	var shop ChallengeValues
	for i, f := range challengeSecretFieldList {
		*f.ptr(&s.Challenge.Default) = "default-" + string(rune('a'+i))
		*f.ptr(&shop) = "shop-" + string(rune('a'+i))
		want["challenge.default."+f.path] = *f.ptr(&s.Challenge.Default)
		want["challenge.sites.shop."+f.path] = *f.ptr(&shop)
	}
	s.Challenge.Sites = map[string]ChallengeValues{"shop": shop}
	var tree map[string]any
	if err := yaml.Unmarshal([]byte(mustYAML(t, s)), &tree); err != nil {
		t.Fatal(err)
	}
	for path, value := range want {
		var at any = tree
		for _, k := range strings.Split(path, ".") {
			m, _ := at.(map[string]any)
			at = m[k]
		}
		if at != value {
			t.Errorf("config.yml has %v at %s, want %q", at, path, value)
		}
	}
}
