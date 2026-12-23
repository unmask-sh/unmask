package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A per-site rule's Site keys nginx's host maps, so a value that is not a
// host name is refused with the row, not saved for nginx to reject (or, for
// a quoted name, to apply to every host).
func TestBypassPathSiteMustBeAHostName(t *testing.T) {
	post := func(site string) error {
		form := url.Values{"bp_path": {"^/feed/"}, "bp_site": {site}, "bp_enabled": {"1"}}
		r := httptest.NewRequest("POST", "/", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		var n settings.Nginx
		return applyBypassPathsForm(&n, r, i18n.LangEN)
	}
	for _, bad := range []string{`"shop.example.com"`, `shop.example.com\`, "default", "shop example.com"} {
		err := post(bad)
		var lf *listFieldError
		if !errors.As(err, &lf) || lf.Field != "bp_site" || lf.Value != bad {
			t.Errorf("site %q: %v", bad, err)
		}
	}
	for _, ok := range []string{"", "shop.example.com"} {
		if err := post(ok); err != nil {
			t.Errorf("site %q refused: %v", ok, err)
		}
	}
}

// A row's site is stored in the form a request's is held against, and a name
// the daemon would cut is refused: such a row was in force in nginx, which
// has no regard for case and holds the name whole, and unknown to the daemon.
func TestARowsSiteIsTheOneRequestsHave(t *testing.T) {
	long := strings.Repeat("a", 40) + "." + strings.Repeat("b", 20) + ".example.com"
	for _, c := range []struct {
		field string
		form  url.Values
		save  func(*settings.Settings, *http.Request) error
		site  func(*settings.Settings) string
	}{
		{"honeypot_url_site", url.Values{"honeypot_url_path": {"^/old-admin"}, "honeypot_url_enabled": {"1"}},
			func(s *settings.Settings, r *http.Request) error { return applyHoneypotForm(&s.Nginx, r, i18n.LangEN) },
			func(s *settings.Settings) string { return s.Nginx.Honeypot.URLs[0].Site }},
		{"protected_site", url.Values{"protected_path": {"^/office/"}, "protected_enabled": {"1"}},
			func(s *settings.Settings, r *http.Request) error { return applyProtectedForm(&s.Nginx, r, i18n.LangEN) },
			func(s *settings.Settings) string { return s.Nginx.ProtectedPaths.Paths[0].Site }},
		{"bp_site", url.Values{"bp_path": {"^/feed/"}, "bp_enabled": {"1"}},
			func(s *settings.Settings, r *http.Request) error {
				return applyBypassPathsForm(&s.Nginx, r, i18n.LangEN)
			},
			func(s *settings.Settings) string { return s.Nginx.BypassPaths.Paths[0].Site }},
		{"gx_site", url.Values{"gx_path": {"^/feed/"}, "gx_enabled": {"1"}},
			func(s *settings.Settings, r *http.Request) error {
				return applyExemptPathsForm(&s.Nginx.Geo.ExemptPaths, "gx", r, i18n.LangEN)
			},
			func(s *settings.Settings) string { return s.Nginx.Geo.ExemptPaths[0].Site }},
	} {
		post := func(site string) (*settings.Settings, error) {
			form := url.Values{c.field: {site}}
			for k, v := range c.form {
				form[k] = v
			}
			r := httptest.NewRequest("POST", "/", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			s := &settings.Settings{}
			return s, c.save(s, r)
		}
		s, err := post(" Shop.Example.com. ")
		if err != nil {
			t.Errorf("%s: %v", c.field, err)
		} else if got := c.site(s); got != normalizeSite("Shop.Example.com.") {
			t.Errorf("%s: stored as %q, a request's site is %q", c.field, got, normalizeSite("Shop.Example.com."))
		}
		_, err = post(long)
		var lf *listFieldError
		if !errors.As(err, &lf) || lf.Field != c.field || lf.Value != long || !strings.Contains(lf.Msg, "64") {
			t.Errorf("%s: %d characters: %v", c.field, len(long), err)
		}
	}
}
