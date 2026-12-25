package settings

import (
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
)

// Keys is the key pair of the outside provider c chooses: the public one, for
// the page, and the secret one, for the provider's siteverify.  Both empty for
// the built-in CAPTCHA.
func (c Captcha) Keys() (site, secret string) {
	switch c.Provider {
	case "turnstile":
		return c.TurnstileSiteKey, c.TurnstileSecretKey
	case "hcaptcha":
		return c.HCaptchaSiteKey, c.HCaptchaSecretKey
	case "recaptcha":
		return c.RecaptchaSiteKey, c.RecaptchaSecretKey
	}
	return "", ""
}

// MissingKeys names, as config.yml does, what c lacks of the key pair of the
// outside provider it chooses.  nil: complete, or the built-in CAPTCHA.  The
// mask of an exported settings file is no key (kept_secrets.go).
//
// Such a provider cannot be asked, and the built-in CAPTCHA runs in its place.
// Without the secret key that used to be a widget whose every answer was
// refused, in no log: nobody passed, the operator included, whose admin sits
// behind the same CAPTCHA.
func (c Captcha) MissingKeys() []string {
	if c.Provider == "" || c.Provider == "builtin" {
		return nil
	}
	var out []string
	site, secret := c.Keys()
	if site == "" {
		out = append(out, c.Provider+"_site_key")
	}
	if secret == "" || IsSecretMask(secret) {
		out = append(out, c.Provider+"_secret_key")
	}
	return out
}

// CaptchaKeysIssue is a challenge record whose outside CAPTCHA provider lacks
// a key, so that visitors get the built-in one.
type CaptchaKeysIssue struct {
	// Key is where the record's CAPTCHA sits in config.yml:
	// challenge.default.captcha, or challenge.sites.<site>.captcha.
	Key      string
	Provider string
	Missing  []string
}

// MissingNames is Missing as one text, for the CAPTCHA tab.
func (i CaptchaKeysIssue) MissingNames() string { return strings.Join(i.Missing, ", ") }

// String reads as the body of a log line or of a doctor warning.
func (i CaptchaKeysIssue) String() string {
	return fmt.Sprintf("%s chooses %s but has no %s: visitors get the built-in CAPTCHA there", i.Key, i.Provider, strings.Join(i.Missing, " and no "))
}

// CaptchaKeysMissing lists the records in force that choose an outside
// provider without its key pair: the default's first, then the sites' by name.
func (c ChallengeConfig) CaptchaKeysMissing() (out []CaptchaKeysIssue) {
	add := func(key string, v ChallengeValues) {
		if m := v.CaptchaProvider.MissingKeys(); m != nil && !v.Disabled {
			out = append(out, CaptchaKeysIssue{Key: key + ".captcha", Provider: v.CaptchaProvider.Provider, Missing: m})
		}
	}
	add("challenge.default", c.Default)
	for _, site := range slices.Sorted(maps.Keys(c.Sites)) {
		add("challenge.sites."+site, c.Sites[site])
	}
	return out
}

// warnCaptchaKeys logs what CaptchaKeysMissing lists, once per load of a
// config file.
func warnCaptchaKeys(resolved string, s Settings) {
	for _, is := range s.Challenge.CaptchaKeysMissing() {
		log.Printf("unmask: config %s: %s. Set both keys, or choose the built-in one.", resolved, is)
	}
}
