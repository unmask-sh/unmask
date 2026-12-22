package settings

import (
	"slices"
	"strings"
	"testing"
)

func TestCaptchaKeysMissing(t *testing.T) {
	c := ChallengeConfig{
		Default: ChallengeValues{CaptchaProvider: Captcha{Provider: "turnstile", TurnstileSiteKey: "0xSITE", HCaptchaSecretKey: "another's"}},
		Sites: map[string]ChallengeValues{
			"b.example": {CaptchaProvider: Captcha{Provider: "recaptcha"}},
			"a.example": {CaptchaProvider: Captcha{Provider: "hcaptcha", HCaptchaSiteKey: "s", HCaptchaSecretKey: "k"}},
			"c.example": {CaptchaProvider: Captcha{Provider: "builtin"}},
			"d.example": {}, // follows the default record
			"e.example": {Disabled: true, CaptchaProvider: Captcha{Provider: "hcaptcha"}},
		},
	}
	var got []string
	for _, is := range c.CaptchaKeysMissing() {
		got = append(got, is.Key+": "+is.MissingNames())
	}
	want := []string{
		"challenge.default.captcha: turnstile_secret_key",
		"challenge.sites.b.example.captcha: recaptcha_site_key, recaptcha_secret_key",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if s := c.CaptchaKeysMissing()[1].String(); !strings.Contains(s, "no recaptcha_site_key and no recaptcha_secret_key") {
		t.Errorf("the line reads %q", s)
	}
}
