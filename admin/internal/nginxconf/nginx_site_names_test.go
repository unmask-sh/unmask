package nginxconf

import (
	"os"
	"testing"
)

// TestNginxKeepsTheRowsOfSitesOfOneShapeApart: the maps of a site's rows are
// named after the site, and two names that differ only in a character a
// variable's name cannot have ("a-b.example", "a.b.example") made one: nginx
// accepted it, and the first site ran on the second one's rows.
func TestNginxKeepsTheRowsOfSitesOfOneShapeApart(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	ask := startNginx(t, bin, mod, `nginx:
  protected_paths:
    paths:
      - {path: "^/", site: a-b.example, mode: captcha}
      - {path: "^/", site: a.b.example, mode: pow}
  bypass_paths:
    paths:
      - {path: "^/", site: a.b.example}
      - {path: "^/none/", site: a-b.example}
`, "$protected_mode|$is_bypass_path")
	for host, want := range map[string]string{
		"a-b.example": "captcha|0",
		"a.b.example": "pow|1",
		"a_b.example": "|0", // a site with no rows
	} {
		if got := ask(false, map[string]string{"Host": host}); got != want {
			t.Errorf("%s: protected mode and bypass are %q, want %q", host, got, want)
		}
	}
}
