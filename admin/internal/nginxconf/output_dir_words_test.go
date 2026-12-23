package nginxconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A directory of two words is one argument of the include that names it.
func TestADirectoryWithASpaceIsQuoted(t *testing.T) {
	base := t.TempDir()
	for name, quoted := range map[string]bool{"plain": false, "two words": true} {
		dir := filepath.Join(base, name)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		var s settings.Settings
		s.Nginx.OutputDir = dir
		s.CommunityBans.SubscribeMode = "fetch_apply"
		if err := Render(s, dir, "test"); err != nil {
			t.Fatal(err)
		}
		for file, inc := range map[string]string{"server.inc": "protect.inc", "http.inc": "community-bans-ip.map"} {
			want := "include " + filepath.Join(dir, inc) + ";"
			if quoted {
				want = `include "` + filepath.Join(dir, inc) + `";`
			}
			b, err := os.ReadFile(filepath.Join(dir, file))
			if err != nil || !strings.Contains(string(b), want) {
				t.Errorf("%s of %q lacks %s (%v)", file, name, want, err)
			}
		}
	}
}
