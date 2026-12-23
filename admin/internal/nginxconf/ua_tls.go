package nginxconf

import (
	"regexp"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The patterns of the UA-TLS tier (http.conf.tmpl, from $unmask_ja4_t13 to
// $unmask_ua_tls_mismatch): the family a User-Agent names, and its versions
// from before TLS 1.3.
var (
	uaTLSFamilies = []struct {
		family    string
		name, old *regexp.Regexp
	}{
		{"c", regexp.MustCompile(`(?:Chrome|Chromium|CriOS|Edg|OPR|HeadlessChrome)/`), regexp.MustCompile(`Chrome/(?:[1-9]|[1-5][0-9]|6[0-4])\.`)},
		{"f", regexp.MustCompile(`(?:Firefox|FxiOS)/`), regexp.MustCompile(`Firefox/(?:[1-9]|[1-5][0-9])\.`)},
		{"s", regexp.MustCompile(`Version/[0-9][0-9.]* .{0,200}Safari/`), regexp.MustCompile(`Version/(?:[1-9]|1[01])\.[0-9.]* .{0,200}Safari/`)},
	}
	uaTLSChromiumCiphers = regexp.MustCompile(`^t13d[0-9]+h[12]_8daaf6152771_`)
	uaTLSTLS13           = regexp.MustCompile(`^[tq]13`)
)

// UATLSMismatch is the contradiction nginx finds between a User-Agent and a TLS
// fingerprint -- family, version or reverse -- and "" when the two agree or the
// tier is not in force.  For a page that says what nginx will do; a request is
// judged by nginx.
func UATLSMismatch(s settings.Settings, ua, ja4 string) string {
	if !UATLSActive(s) {
		return ""
	}
	for _, f := range uaTLSFamilies {
		if !f.name.MatchString(ua) {
			continue
		}
		switch {
		case f.family != "c" && majorBrowserJA4RE.MatchString(ja4):
			return "family"
		case uaTLSTLS13.MatchString(ja4) && f.old.MatchString(ua):
			return "version"
		case f.family == "c" && s.Global.UATLSReverseCheck && strings.HasPrefix(ja4, "t13") &&
			!uaTLSChromiumCiphers.MatchString(ja4) && !strings.Contains(ua, "CriOS/"):
			return "reverse"
		}
		return ""
	}
	return ""
}
