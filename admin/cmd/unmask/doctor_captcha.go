package main

import "github.com/unmask-sh/unmask/admin/internal/settings"

// checkCaptchaKeys: an outside CAPTCHA provider chosen without its key pair is
// not the one visitors get (settings.Captcha.MissingKeys).  The settings page
// refuses to save it; this is for a config.yml written by hand, and for a
// site's record brought back from the audit log, whose secret key is gone.
func checkCaptchaKeys(s settings.Settings, addWarn func(t, m string)) {
	for _, is := range s.Challenge.CaptchaKeysMissing() {
		addWarn("CAPTCHA provider", is.String()+". Set both keys (Settings > CAPTCHA for the default record), or choose the built-in one.")
	}
}
