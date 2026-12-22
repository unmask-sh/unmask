package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestConfigInitKeepsAFileThatExists: whatever is at -out is left as it is,
// and the error says so and what to do instead.  A config.yml written over
// takes the install's settings and its keys with it.  A symbolic link is not
// written through, whether its target is there or not.
func TestConfigInitKeepsAFileThatExists(t *testing.T) {
	const mine = "secret:\n  bv_secret: the-key-this-install-signs-with\nnginx:\n  bypass_ips: [192.0.2.1]\n"
	for _, c := range []struct {
		name     string
		link     bool // -out is a link, and the content is its target's
		there    bool // there is a file at the end of it
		contents string
	}{
		{"a config in use", false, true, mine},
		{"an empty file", false, true, ""},
		{"a link to a config", true, true, mine},
		{"a link to nothing", true, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yml")
			file := path
			if c.link {
				file = filepath.Join(filepath.Dir(path), "elsewhere.yml")
				if err := os.Symlink(file, path); err != nil {
					t.Fatal(err)
				}
			}
			if c.there {
				if err := os.WriteFile(file, []byte(c.contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := cmdConfigInit([]string{"-out", path})
			if err == nil {
				t.Error("no error")
			} else {
				for _, s := range []string{path + " exists", "left as it is", "move it away"} {
					if !strings.Contains(err.Error(), s) {
						t.Errorf("the error lacks %q: %v", s, err)
					}
				}
			}
			switch got, err := os.ReadFile(file); {
			case !c.there && !os.IsNotExist(err):
				t.Errorf("a file was written at the end of the link: %q, %v", got, err)
			case c.there && (err != nil || string(got) != c.contents):
				t.Errorf("the file holds %q (%v), want what was there: %q", got, err, c.contents)
			}
		})
	}
}

// TestConfigInitWritesANewFile: with nothing at -out -- a package's first
// install -- the file is written, for its owner alone, loads, and holds keys
// of its own.
func TestConfigInitWritesANewFile(t *testing.T) {
	dir := t.TempDir()
	keys := map[string]bool{}
	for _, name := range []string{"a.yml", "b.yml"} {
		path := filepath.Join(dir, name)
		if err := cmdConfigInit([]string{"-out", path}); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %o, want 600", name, st.Mode().Perm())
		}
		s, err := settings.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{s.Secret.BVSecret, s.Secret.CaptchaSecretBase, s.Secret.AdminSecret} {
			if len(k) < 32 || keys[k] {
				t.Errorf("%s: a key of %d characters, or one used twice", name, len(k))
			}
			keys[k] = true
		}
	}
	if err := cmdConfigInit([]string{"-out", filepath.Join(dir, "no-such-dir", "config.yml")}); err == nil {
		t.Error("a directory that is not there: no error")
	}
}
