package settings

import "testing"

// TestATrapsBanDoesWhatTheHoneypotTabNames: with no default of its own the
// honeypot tab reads "(unset = acts as ...)" and names the rate limit's
// chain.  The ban a trap placed took pow_then_captcha whatever that said, so
// an install that denies over its rate limit showed "deny" there and served a
// CAPTCHA.
func TestATrapsBanDoesWhatTheHoneypotTabNames(t *testing.T) {
	for _, mode := range []string{"", RateChallengePoWOnly, RateChallengeCaptchaOnly, RateChallengePoWThenCaptcha, RateChallengeDeny} {
		s := defaults()
		s.RateLimit.Default.ChallengeMode = mode
		if got, shown := s.BanAction("honeypot"), s.HoneypotDefaultChain(); got != shown {
			t.Errorf("rate limit %q: the tab names %q for an unset trap, the ban does %q", mode, shown, got)
		}
		// A ban placed by hand has a default of its own.
		if got := s.BanAction("manual"); got != RateChallengePoWThenCaptcha {
			t.Errorf("rate limit %q: a ban placed by hand does %q", mode, got)
		}
	}
	// What the tab was given stands over the rate limit's.
	s := defaults()
	s.RateLimit.Default.ChallengeMode = RateChallengeDeny
	s.Nginx.Honeypot.DefaultAction = RateChallengeCaptchaOnly
	if got := s.BanAction("honeypot"); got != RateChallengeCaptchaOnly {
		t.Errorf("the trap's own default is captcha_only, the ban does %q", got)
	}
}
