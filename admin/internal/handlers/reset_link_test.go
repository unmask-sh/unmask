package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The password-reset / account-setup link is mailed to the account's own
// address, so the host it is built on decides who the token reaches.  The
// host is nginx.admin_public_url, else the first entry of
// admin_allowed_hosts that names a host, and never the request's, which is
// the requester's to set: until 0.1.53 an empty list trusted it, and until
// 0.1.65 a list of patterns did, for every name a pattern admits.
// X-Forwarded-Proto counts only off a trusted proxy.
func TestBuildResetURL(t *testing.T) {
	const tok = "0123456789abcdef"
	type req struct {
		peer, host, fwdHost, fwdProto, ja4 string
	}
	direct := func(host string) req { return req{peer: "203.0.113.9:5555", host: host} }
	viaProxy := func(host, fwdHost string) req {
		return req{peer: "127.0.0.1:41234", host: host, fwdHost: fwdHost}
	}
	cfg := func(hosts []string, disabled []bool) settings.Settings {
		var s settings.Settings
		s.Server.BasePath = "/unmask"
		s.Nginx.AdminAllowedHosts = hosts
		s.Nginx.AdminAllowedHostsDisabled = disabled
		return s
	}
	link := func(scheme, host string) string {
		return scheme + "://" + host + "/unmask/admin/reset-password?token=" + tok
	}
	cases := []struct {
		name string
		r    req
		cfg  settings.Settings
		want string
	}{
		{"empty list does not trust the Host header",
			direct("admin.example.com"), cfg(nil, nil), ""},
		{"empty list, X-Forwarded-Host off a trusted proxy is not trusted either",
			viaProxy("127.0.0.1:9477", "admin.example.com"), cfg(nil, nil), ""},
		{"exact: entry names the host, whatever the request says",
			direct("admin.example.com"), cfg([]string{"exact:admin.example.com"}, nil), link("http", "admin.example.com")},
		{"exact: entry, the request's case and port aside",
			direct("Admin.Example.com:8443"), cfg([]string{"exact:admin.example.com"}, nil), link("http", "admin.example.com")},
		{"exact: entry stands in for a host outside the list",
			direct("attacker.example"), cfg([]string{"exact:admin.example.com"}, nil), link("http", "admin.example.com")},
		{"subdomain: entry names the domain itself before an admitted subdomain",
			direct("ops.example.com"), cfg([]string{"subdomain:example.com"}, nil), link("http", "example.com")},
		{"subdomain: entry stands in with the domain itself",
			direct("example.com.attacker.example"), cfg([]string{"subdomain:example.com"}, nil), link("http", "example.com")},
		{"a pattern that admits the request's host does not name it",
			direct("web1-jp.example.com"), cfg([]string{`web\d+-[a-z]+\.example\.com`}, nil), ""},
		{"nor a customer's name under the domain, that a wide pattern admits",
			direct("customer-page.example.com"), cfg([]string{`.*\.example\.com`}, nil), ""},
		{"nor a host that X-Forwarded-Host names off a trusted proxy",
			viaProxy("127.0.0.1:9477", "customer-page.example.com"), cfg([]string{`.*\.example\.com`}, nil), ""},
		{"a list of patterns alone names no host to stand in",
			direct("attacker.example"), cfg([]string{`web\d+-[a-z]+\.example\.com`}, nil), ""},
		{"the first entry that names a host stands in, patterns skipped",
			direct("attacker.example"), cfg([]string{`web\d+\.example\.com`, "exact:admin.example.com"}, nil), link("http", "admin.example.com")},
		{"a bare plain name names a host",
			direct("attacker.example"), cfg([]string{"admin.example.com"}, nil), link("http", "admin.example.com")},
		{"a disabled entry neither admits nor stands in",
			direct("old.example.com"), cfg([]string{"exact:old.example.com", "exact:admin.example.com"}, []bool{true, false}),
			link("http", "admin.example.com")},
		{"X-Forwarded-Host off a trusted proxy changes nothing where an entry names the host",
			viaProxy("127.0.0.1:9477", "admin.example.com"), cfg([]string{"exact:admin.example.com"}, nil), link("http", "admin.example.com")},
		{"X-Forwarded-Proto off a trusted proxy sets the scheme",
			req{peer: "127.0.0.1:41234", host: "admin.example.com", fwdProto: "https"}, cfg([]string{"exact:admin.example.com"}, nil), link("https", "admin.example.com")},
		{"X-Forwarded-Proto off an untrusted peer is ignored",
			req{peer: "203.0.113.9:5555", host: "admin.example.com", fwdProto: "https"}, cfg([]string{"exact:admin.example.com"}, nil), link("http", "admin.example.com")},
		// Where nginx ends the TLS itself the header it hands on is the
		// client's own, and says http for whoever sends that.
		{"X-Forwarded-Proto: http on a connection with a TLS fingerprint is not believed",
			req{peer: "127.0.0.1:41234", host: "admin.example.com", fwdProto: "http", ja4: "t13d1516h2_8daaf6152771_b0da82dd1658"}, cfg([]string{"exact:admin.example.com"}, nil), link("https", "admin.example.com")},
		{"nor on one over QUIC",
			req{peer: "127.0.0.1:41234", host: "admin.example.com", fwdProto: "http", ja4: "q13d0312h3_55b375c5d22e_06cda9e17597"}, cfg([]string{"exact:admin.example.com"}, nil), link("https", "admin.example.com")},
		{"plain http all the way has none",
			req{peer: "127.0.0.1:41234", host: "admin.example.com", fwdProto: "http"}, cfg([]string{"exact:admin.example.com"}, nil), link("http", "admin.example.com")},
		{"and what stands there for a header nobody trusts is none",
			req{peer: "127.0.0.1:41234", host: "admin.example.com", fwdProto: "http", ja4: "NOT_TRUSTED"}, cfg([]string{"exact:admin.example.com"}, nil), link("http", "admin.example.com")},
		{"a fingerprint off an untrusted peer is ignored",
			req{peer: "203.0.113.9:5555", host: "admin.example.com", ja4: "t13d1516h2_8daaf6152771_b0da82dd1658"}, cfg([]string{"exact:admin.example.com"}, nil), link("http", "admin.example.com")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/unmask/admin/forgot-password", nil)
			r.RemoteAddr = c.r.peer
			r.Host = c.r.host
			if c.r.fwdHost != "" {
				r.Header.Set("X-Forwarded-Host", c.r.fwdHost)
			}
			if c.r.fwdProto != "" {
				r.Header.Set("X-Forwarded-Proto", c.r.fwdProto)
			}
			if c.r.ja4 != "" {
				r.Header.Set("X-Client-JA4", c.r.ja4)
			}
			if got := buildResetURL(r, c.cfg, tok); got != c.want {
				t.Errorf("buildResetURL = %q, want %q", got, c.want)
			}
		})
	}
}

// A TLS connection straight to the daemon says https by itself.
func TestBuildResetURLSchemeFromTLS(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "https://admin.example.com/unmask/admin/forgot-password", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	var s settings.Settings
	s.Server.BasePath = "/unmask"
	s.Nginx.AdminAllowedHosts = []string{"exact:admin.example.com"}
	if got, want := buildResetURL(r, s, "t"), "https://admin.example.com/unmask/admin/reset-password?token=t"; got != want {
		t.Errorf("buildResetURL = %q, want %q", got, want)
	}
}

// nginx.admin_public_url is the link's whole prefix -- scheme, host and base
// path as the operator wrote them -- before anything the request or the
// allowlist says; and with no host at all the path alone is what a mail
// carries.
func TestBuildResetURLPublicAddress(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/forgot-password", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	r.Host = "attacker.example"
	var s settings.Settings
	s.Server.BasePath = "/unmask"
	s.Nginx.AdminAllowedHosts = []string{"exact:admin.example.com"}
	s.Nginx.AdminPublicURL = "https://ops.example.net"
	if got, want := buildResetURL(r, s, "t"), "https://ops.example.net/admin/reset-password?token=t"; got != want {
		t.Errorf("buildResetURL = %q, want %q", got, want)
	}
	if got, want := resetLinkPath(s, "t"), "/unmask/admin/reset-password?token=t"; got != want {
		t.Errorf("resetLinkPath = %q, want %q", got, want)
	}
}

// The links of the advisor's digest are built like an alert's (adminURL): on
// the public address, or on the first entry of the allowed hosts that names
// a host.  The digest took the first entry as it is written, and a link came
// out as https://exact:admin.example.com/..., or on a pattern.
func TestAdvisorPageURL(t *testing.T) {
	const page = "/unmask/admin/advisor/"
	for _, c := range []struct {
		what   string
		public string
		hosts  []string
		want   string
	}{
		{"nothing to build it on", "", nil, ""},
		{"an exact: entry", "", []string{"exact:admin.example.com"}, "https://admin.example.com" + page},
		{"a subdomain: entry", "", []string{"subdomain:example.com"}, "https://example.com" + page},
		{"an entry from before the markers", "", []string{"admin.example.com"}, "https://admin.example.com" + page},
		{"a pattern before a name", "", []string{`web\d+\.example\.com`, "exact:admin.example.com"}, "https://admin.example.com" + page},
		{"patterns alone", "", []string{`web\d+\.example\.com`}, ""},
		{"the public address", "https://ops.example.net/unmask", []string{"exact:admin.example.com"}, "https://ops.example.net" + page},
	} {
		h := &Handler{}
		var s settings.Settings
		s.Server.BasePath = "/unmask"
		s.Nginx.AdminPublicURL, s.Nginx.AdminAllowedHosts = c.public, c.hosts
		h.SetSettings(s)
		if got := h.advisorPageURL(); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}
