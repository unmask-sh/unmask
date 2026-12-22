package initsys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestartCommandNamesWhatTheHostHas(t *testing.T) {
	for _, c := range []struct {
		name  string
		files string // relative paths; a trailing slash makes a directory
		want  string
	}{
		{"systemd", "run/systemd/system/ sbin/service etc/init.d/nginx", "systemctl restart nginx"},
		{"OpenRC", "run/openrc/ etc/init.d/nginx", "rc-service nginx restart"},
		{"OpenRC, before its directory is there", "sbin/openrc", "rc-service nginx restart"},
		{"SysVinit", "sbin/service etc/init.d/nginx", "service nginx restart"},
		{"SysVinit, under /usr", "usr/sbin/service etc/init.d/nginx", "service nginx restart"},
		{"a service without an init script", "sbin/service etc/init.d/unmask", ""},
		{"a container", "", ""},
	} {
		dir := t.TempDir()
		for _, f := range strings.Fields(c.files) {
			p := filepath.Join(dir, f)
			if strings.HasSuffix(f, "/") {
				if err := os.MkdirAll(p, 0o755); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, nil, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		old := root
		root = dir
		got := RestartCommand("nginx")
		root = old
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
