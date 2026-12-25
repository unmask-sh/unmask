package handlers

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The secrets config.yml holds masked and this host has no value for
// (settings/kept_secrets.go): what each of them turns off, for the bar on the
// admin pages, the daemon's log and doctor.

// MaskedSecretsOff names, by their place in config.yml, the secrets that stay
// masked: off, those something that is on needs, each with what is off without
// it, and idle, the rest.  In English, for the log and doctor.
func MaskedSecretsOff(left []settings.MaskedSecret) (off, idle []string) {
	for _, m := range left {
		if m.Used {
			off = append(off, m.Path+" ("+i18n.T(i18n.LangEN, "masked_secrets.off."+m.Key)+")")
		} else {
			idle = append(idle, m.Path)
		}
	}
	return off, idle
}

// keepSecrets has the host's own copy of its secrets follow a change of the
// settings (Handler.KeepSecrets).
func (h *Handler) keepSecrets(s settings.Settings) {
	if h.KeepSecrets != nil {
		h.KeepSecrets(s)
	}
}

// postedSecret is what the form has in the field of a secret, and keep where
// that is the mask: a page shows the mask in place of a value this host does
// not know, and gives it back with a save of something else.  Typed, it is no
// value either.  Taken for one it went into config.yml, and the next start put
// the secret from before in its place, out of the host's own copy: the AI key
// or the mail password, beside whatever address the same form had set for it.
func postedSecret(r *http.Request, field, keep string) string {
	if v := strings.TrimSpace(r.FormValue(field)); !settings.IsSecretMask(v) {
		return v
	}
	return keep
}

// MaskedSecretItem is one entry of the bar under the header that names those
// secrets (partial_masked_secrets_notice.html, part of header_tools like the
// notices before it).
type MaskedSecretItem struct {
	Name string
	Site string // the site whose own setting it is; "" elsewhere
	Off  string // what is off until it is entered again
	URL  string // the settings tab it is entered on; "" where none is
}

// maskedSecretsNotice: the bar for this render; nil, and nothing rendered,
// while nothing is off for want of one.
func (h *Handler) maskedSecretsNotice(lang i18n.Lang) (out []MaskedSecretItem) {
	for _, m := range h.cfg().MaskedLeft() {
		if !m.Used {
			continue
		}
		it := MaskedSecretItem{
			Name: i18n.T(lang, "masked_secrets.name."+m.Key),
			Site: m.Site,
			Off:  i18n.T(lang, "masked_secrets.off."+m.Key),
		}
		if tab := maskedSecretTab[m.Key]; tab != "" {
			it.URL = h.cfg().Server.BasePath + "/admin/settings/" + tab + "/"
			if m.Site != "" {
				it.URL += "?scope=" + url.QueryEscape(m.Site)
			}
		}
		out = append(out, it)
	}
	return out
}

// maskedSecretTab: the settings tab a secret is entered on.  The database's
// password has none: without it there is no admin page to say so on either
// (dbwait.masked).
var maskedSecretTab = map[string]string{
	"smtp.password":                "notifications",
	"ai_advisor.api_key":           "ai-advisor",
	"notifications.url":            "notifications",
	"notifications.critical_url":   "notifications",
	"captcha.turnstile_secret_key": "captcha",
	"captcha.hcaptcha_secret_key":  "captcha",
	"captcha.recaptcha_secret_key": "captcha",
	"public_test_pages_password":   "challenge",
}
