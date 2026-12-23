package settings

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// config-init writes sig_hash: sha256-128 for a new install, and every command
// loads config.yml: what that form asks of nginx is for the daemon to say when
// it starts, not for `unmask backup`.  A form nobody knows is said on every
// load, since the cookies are signed in another than the file asks for.
func TestTheCookieFormIsNoWarningOfEveryCommand(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	for _, tc := range []struct {
		form, module string
		warned       bool
	}{
		{"", "", false},
		{"sha1", "", false},
		{"sha256", "0.1.53", false},
		{"sha256-128", "0.1.58", false},
		{"sha512", "", true},
	} {
		out.Reset()
		path := filepath.Join(t.TempDir(), "config.yml")
		body := "secret:\n  bv_secret: 0123456789abcdef0123456789abcdef\n  admin_secret: 0123456789abcdef0123456789abcdef\n"
		if tc.form != "" {
			body += "  sig_hash: " + tc.form + "\n"
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "sig_hash"); got != tc.warned {
			t.Errorf("sig_hash %q: loading it warns = %v, want %v\n%s", tc.form, got, tc.warned, out.String())
		}
		note := s.Secret.SigHashNote()
		if tc.module == "" && note != "" || !strings.Contains(note, tc.module) {
			t.Errorf("sig_hash %q: the daemon's note is %q, want one naming module %q", tc.form, note, tc.module)
		}
	}
}
