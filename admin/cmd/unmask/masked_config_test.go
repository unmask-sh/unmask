package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A start on an exported settings file, its secrets masked: the pass cookies'
// key stays the one nginx has, whose next reload may be days off, and goes
// into the file with the rest.
func TestAStartOnAnExportedFileKeepsTheKeyNginxHas(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yml")
	const key = "0123456789abcdef0123456789abcdef"
	host, err := settings.LoadFromYAML("secret: {bv_secret: " + key + ", admin_secret: a123456789abcdef}\nsmtp: {password: hunter2}\nnginx: {output_dir: " + dir + "}\n")
	if err != nil {
		t.Fatal(err)
	}
	export := host.WithSecretsRedacted()
	mask := export.Secret.BVSecret
	start := func(rendered string) (settings.Settings, []string) {
		t.Helper()
		if err := settings.Save(export, cfg); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "http.inc"), []byte(rendered), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := settings.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		masked := settings.MaskedSecrets(cfg)
		return fillMaskedConfig(cfg, s), masked
	}

	s, masked := start(`unmask_bv_secret "` + key + `";` + "\n")
	if s.Secret.BVSecret != key {
		t.Errorf("the key is %q, want the one nginx has", s.Secret.BVSecret)
	}
	if !slices.Contains(masked, "secret.bv_secret") || !slices.Contains(masked, "smtp.password") {
		t.Fatalf("masked: %v", masked)
	}
	reread, err := settings.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if left := settings.MaskedSecrets(cfg); left != nil || reread.Secret != s.Secret {
		t.Errorf("the next start reads other keys (masks left: %v)", left)
	}

	// nginx was rendered with the mask itself, by a version that took it for a
	// key: that one ends here.  And with nothing rendered there is none.
	for _, rendered := range []string{`unmask_bv_secret "` + mask + `";` + "\n", ""} {
		if s, _ := start(rendered); s.Secret.BVSecret == "" || settings.IsSecretMask(s.Secret.BVSecret) || s.Secret.BVSecret == key {
			t.Errorf("rendered %q: the key is %q, want one made here", rendered, s.Secret.BVSecret)
		}
	}

	// doctor names the fields.
	var said []string
	checkMaskedSecrets(masked, func(title, m string) { said = append(said, title+": "+m) })
	if len(said) != 1 || !strings.Contains(said[0], "secret.bv_secret") || !strings.Contains(said[0], "smtp.password") {
		t.Errorf("doctor says %q", said)
	}
	checkMaskedSecrets(nil, func(title, m string) { t.Errorf("doctor says %s: %s of a file without masks", title, m) })
}
