package settings

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"gopkg.in/yaml.v3"
)

const testSecrets = "secret: {bv_secret: 0123456789abcdef0123456789abcdef, captcha_secret_base: c123456789abcdef, admin_secret: a123456789abcdef}\n"

func notThisMachinesStamp(t *testing.T) {
	t.Helper()
	old := presetBackfillStampFile
	presetBackfillStampFile = filepath.Join(t.TempDir(), "stamp")
	t.Cleanup(func() { presetBackfillStampFile = old })
}

// config.yml may be a link into a working copy, or to where a tool keeps it.
// The first save put a file of its own in the link's place: what was saved
// never reached the other one, and what was written there was never read.  The
// group that may read the file keeps that; nobody else gets to.
func TestSaveWritesTheFileALinkLeadsTo(t *testing.T) {
	dir := t.TempDir()
	file, link := filepath.Join(dir, "managed", "unmask.yml"), filepath.Join(dir, "config.yml")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("managed", "unmask.yml"), link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ mode, want os.FileMode }{{0o640, 0o640}, {0o644, 0o640}, {0o600, 0o600}} {
		if err := os.Chmod(file, c.mode); err != nil {
			t.Fatal(err)
		}
		s := defaults()
		s.Branding.Default.SiteName = "Saved with " + c.mode.String()
		if err := Save(s, link); err != nil {
			t.Fatal(err)
		}
		if to, err := os.Readlink(link); err != nil || to != "managed/unmask.yml" {
			t.Fatalf("the link after a save: %q, %v", to, err)
		}
		b, _ := os.ReadFile(file)
		fi, err := os.Stat(file)
		if err != nil || !strings.Contains(string(b), s.Branding.Default.SiteName) {
			t.Errorf("the file the link leads to does not have the save (%v)", err)
		}
		if fi.Mode().Perm() != c.want || int(fi.Sys().(*syscall.Stat_t).Gid) != os.Getgid() {
			t.Errorf("a file of mode %o has %o after a save, want %o", c.mode, fi.Mode().Perm(), c.want)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "managed", ".*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A section that is not unmask's is kept as it is, and may refer to a value of
// one that is.  That one is written anew, without its anchor: after the first
// save the file did not load any more, and the daemon not start.
func TestSaveKeepsWhatAnotherSectionRefersTo(t *testing.T) {
	notThisMachinesStamp(t)
	for name, body := range map[string]string{
		"the anchor in unmask's section": "nginx:\n  admin_allowed_ips: &office [203.0.113.0/24]\nother_program:\n  allow: *office\n  again: *office\n",
		"an anchor within the value":     "branding: &b\n  default: &d {site_name: Shop}\nother_program:\n  whole: *b\n  part: *d\n  allow: [203.0.113.0/24]\n  again: [203.0.113.0/24]\nnginx:\n  admin_allowed_ips: [203.0.113.0/24]\n",
		"the anchor in the other one":    "x-office: &office [203.0.113.0/24]\nnginx:\n  admin_allowed_ips: *office\nother_program:\n  allow: *office\n  again: *office\n",
	} {
		p := filepath.Join(t.TempDir(), "config.yml")
		if err := os.WriteFile(p, []byte(testSecrets+body), 0o600); err != nil {
			t.Fatal(err)
		}
		for i := range 2 { // the second reads what the first wrote
			if err := Update(p, func(s *Settings) error { s.EventsRetentionDays = 9 + i; return nil }); err != nil {
				t.Fatalf("%s, save %d: %v", name, i+1, err)
			}
		}
		s, err := Load(p)
		if err != nil {
			t.Errorf("%s: config.yml does not load after a save: %v", name, err)
			continue
		}
		if len(s.Nginx.AdminAllowedIPs) != 1 || s.EventsRetentionDays != 10 {
			t.Errorf("%s: %v, %d days", name, s.Nginx.AdminAllowedIPs, s.EventsRetentionDays)
		}
		raw, _ := os.ReadFile(p)
		var other struct {
			Other struct {
				Allow, Again []string
			} `yaml:"other_program"`
		}
		if err := yaml.Unmarshal(raw, &other); err != nil || len(other.Other.Allow) != 1 || len(other.Other.Again) != 1 {
			t.Errorf("%s: the other program's section is %+v (%v)", name, other.Other, err)
		}
	}
}
