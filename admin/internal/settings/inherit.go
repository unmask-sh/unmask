package settings

// Per-field inheritance for the per-site records.
//
// A site record used to be inherited whole or owned whole: Resolve returned
// Sites[host] outright and never consulted Default.  Setting one knob for one
// site therefore detached that site from Default for every OTHER knob too, and
// silently: raising the global PoW difficulty afterwards skipped every site
// that had ever been given a per-site setting, with nothing in the UI saying
// so.  The settings page had to paper over this by seeding each new record with
// a full snapshot of Default, which is what froze the values in the first
// place.
//
// Now a record carries only what the operator actually set for that site, and
// Resolve lays it over Default field by field.  "Not set" is the Go zero for
// most fields -- an empty string, a nil map, a zero int that already meant
// "fall back" -- and an explicit pointer for the handful of bools where false
// is a real answer that must not read as silence.
//
// The save path (Sparsify) is the other half: it strips fields matching Default
// before storing, so a form that submits every field still produces a record
// that says only what differs.  Without it the merge would be correct but never
// exercised, since every save would write every field explicitly.

// BoolPtr returns a pointer to v, for setting an optional bool explicitly.
func BoolPtr(v bool) *bool { return &v }

// boolValue reads an optional bool, treating "not set" as false: after a merge
// a nil means neither the site nor Default said anything, and every one of
// these flags is off unless turned on.
func boolValue(p *bool) bool { return p != nil && *p }

// IsPublicTestPages / IsPublicTestPagesSitePicker / IsObserveOnly: read the
// optional flags without every caller having to nil-check.
func (c ChallengeValues) IsPublicTestPages() bool { return boolValue(c.PublicTestPages) }

// IsPublicTestPagesSitePicker: unset means ON, unlike the other flags here.
// The picker only ever renders when PublicTestPages is also on, and that one
// ships OFF -- so the operator turning the pages public is looking at this
// checkbox (already ticked) and the Basic Auth field in the same block.  With
// the decision point covered, the default favours a public test page that can
// actually exercise a per-site challenge instead of one that silently only
// tests the default site.
func (c ChallengeValues) IsPublicTestPagesSitePicker() bool {
	return c.PublicTestPagesSitePicker == nil || *c.PublicTestPagesSitePicker
}
func (c ChallengeValues) IsObserveOnly() bool { return boolValue(c.ObserveOnly) }

// IsChallengeJSInline reports whether the challenge page carries its script
// on every serve (challenge_js_inline).
func (c ChallengeValues) IsChallengeJSInline() bool { return boolValue(c.ChallengeJSInline) }

// IsChallengePageGzip reports whether the daemon compresses the challenge
// page itself (challenge_page_gzip).  Unset means ON, as with the site
// picker above.
func (c ChallengeValues) IsChallengePageGzip() bool {
	return c.ChallengePageGzip == nil || *c.ChallengePageGzip
}

// IsShowCredit reports whether the challenge page shows the credit line.
func (b BrandingValues) IsShowCredit() bool { return boolValue(b.ShowCredit) }

// mergeChallenge lays a site's record over Default, field by field.  Only what
// the site actually set wins; everything else keeps tracking Default, so a
// later change to Default reaches the site.
//
// Disabled is not merged: it says whether this record applies at all, which is
// a property of the record and not a value to inherit.
func mergeChallenge(base, over ChallengeValues) ChallengeValues {
	out := base
	if over.PowCookieValidSeconds != 0 {
		out.PowCookieValidSeconds = over.PowCookieValidSeconds
	}
	if over.CaptchaCookieValidSeconds != 0 {
		out.CaptchaCookieValidSeconds = over.CaptchaCookieValidSeconds
	}
	if over.DebugRateLimitPer5Min != 0 {
		out.DebugRateLimitPer5Min = over.DebugRateLimitPer5Min
	}
	if over.ChallengeHTMLPath != "" {
		out.ChallengeHTMLPath = over.ChallengeHTMLPath
	}
	if over.ChallengeJSPath != "" {
		out.ChallengeJSPath = over.ChallengeJSPath
	}
	if over.ChallengeJSInline != nil {
		out.ChallengeJSInline = over.ChallengeJSInline
	}
	if over.ChallengePageGzip != nil {
		out.ChallengePageGzip = over.ChallengePageGzip
	}
	if over.PublicTestPages != nil {
		out.PublicTestPages = over.PublicTestPages
	}
	if over.PublicTestPagesPassword != "" {
		out.PublicTestPagesPassword = over.PublicTestPagesPassword
	}
	if over.PublicTestPagesSitePicker != nil {
		out.PublicTestPagesSitePicker = over.PublicTestPagesSitePicker
	}
	// The CAPTCHA provider is merged as a unit: a provider's key pair is only
	// meaningful next to the provider that uses it, so taking the site's
	// provider but Default's keys (or the reverse) would produce a combination
	// the operator never configured.
	if over.CaptchaProvider.Provider != "" {
		out.CaptchaProvider = over.CaptchaProvider
	}
	if over.PowDifficulty != 0 {
		out.PowDifficulty = over.PowDifficulty
	}
	// How the page is shown.  These four were stored on a site's record and
	// never read from it: the site's form showed "invisible" selected and the
	// site got Default's page.
	if over.DisplayStyle != "" {
		out.DisplayStyle = over.DisplayStyle
	}
	if over.MinDisplayMS != nil {
		out.MinDisplayMS = over.MinDisplayMS
	}
	if over.InvisibleRevealMS != 0 {
		out.InvisibleRevealMS = over.InvisibleRevealMS
	}
	if over.RevealFadeMS != nil {
		out.RevealFadeMS = over.RevealFadeMS
	}
	if over.ObserveOnly != nil {
		out.ObserveOnly = over.ObserveOnly
	}
	out.Disabled = over.Disabled
	return out
}

// Shown returns what the site's form shows: Default with the site's record
// laid over it, whether the record is in force or not.  Resolve is what the
// site gets; a record turned off keeps its values for the day it is turned
// on again, and the form, greyed out, shows those.
//
// The form shows this and not the record: a field the site has not set is
// empty in the record, and shown as such it read as the built-in value --
// seven days of PoW cookie where Default said one -- which a save of the form
// as shown then stored for the site.
func (c ChallengeConfig) Shown(site string) ChallengeValues {
	if v, ok := c.Sites[site]; ok {
		return mergeChallenge(c.Default, v)
	}
	return c.Default
}

// Shown: the same for the appearance record.
func (b Branding) Shown(site string) BrandingValues {
	if v, ok := b.Sites[site]; ok {
		return mergeBranding(b.Default, v)
	}
	return b.Default
}

// mergeBranding: same rule for the appearance record.
func mergeBranding(base, over BrandingValues) BrandingValues {
	out := base
	if over.LogoPath != "" {
		out.LogoPath = over.LogoPath
	}
	if over.LogoHeight != 0 {
		out.LogoHeight = over.LogoHeight
	}
	if over.SiteName != "" {
		out.SiteName = over.SiteName
	}
	if over.FooterText != "" {
		out.FooterText = over.FooterText
	}
	if over.PrivacyURL != "" {
		out.PrivacyURL = over.PrivacyURL
	}
	if over.CopyPreset != "" {
		out.CopyPreset = over.CopyPreset
	}
	if over.Theme != "" {
		out.Theme = over.Theme
	}
	if over.CustomColors != nil {
		out.CustomColors = over.CustomColors
	}
	if over.ShowCredit != nil {
		out.ShowCredit = over.ShowCredit
	}
	if over.DenyRateTheme != "" {
		out.DenyRateTheme = over.DenyRateTheme
	}
	if over.DenyRateCopyPreset != "" {
		out.DenyRateCopyPreset = over.DenyRateCopyPreset
	}
	if over.DenyRateColors != nil {
		out.DenyRateColors = over.DenyRateColors
	}
	if over.DenyBanTheme != "" {
		out.DenyBanTheme = over.DenyBanTheme
	}
	if over.DenyBanCopyPreset != "" {
		out.DenyBanCopyPreset = over.DenyBanCopyPreset
	}
	if over.DenyBanColors != nil {
		out.DenyBanColors = over.DenyBanColors
	}
	out.Disabled = over.Disabled
	return out
}

// SparsifyChallenge strips fields that match Default, so a form submitting every
// field still stores only what differs for this site.  Skipped for a Disabled
// record: Disabled means "inherit for now, remember my values", and stripping
// them is exactly what that state promises not to do.
//
// "Match" is by what the value comes to, not by how it is written: a field
// the form states as the built-in value (a seven-day cookie, a flag that is
// off, the visible page) matches a Default that leaves that field unset.
// Compared as written, the two differed, and the first save of a site's form
// stored the built-in value for the site -- which then stayed when Default
// was given another.
//
// Consequence worth knowing: a site cannot pin a value by setting it to the
// same value Default already has -- that reads as "unchanged", and the site
// follows Default if Default later moves.  Pinning would need a per-field
// control in the UI, and the cost of that lands on every operator who does not
// want one; following the global is what "I left it alone" normally means.
func SparsifyChallenge(v, def ChallengeValues) ChallengeValues {
	if v.Disabled {
		return v
	}
	if v.PowCookieValidSecondsResolved() == def.PowCookieValidSecondsResolved() {
		v.PowCookieValidSeconds = 0
	}
	if v.CaptchaCookieValidSecondsResolved() == def.CaptchaCookieValidSecondsResolved() {
		v.CaptchaCookieValidSeconds = 0
	}
	if v.DebugRateLimitPer5Min == def.DebugRateLimitPer5Min {
		v.DebugRateLimitPer5Min = 0
	}
	if v.ChallengeHTMLPath == def.ChallengeHTMLPath {
		v.ChallengeHTMLPath = ""
	}
	if v.ChallengeJSPath == def.ChallengeJSPath {
		v.ChallengeJSPath = ""
	}
	if v.IsChallengeJSInline() == def.IsChallengeJSInline() {
		v.ChallengeJSInline = nil
	}
	if v.IsChallengePageGzip() == def.IsChallengePageGzip() {
		v.ChallengePageGzip = nil
	}
	if v.IsPublicTestPages() == def.IsPublicTestPages() {
		v.PublicTestPages = nil
	}
	// Two masks (kept_secrets.go) are no two equal passwords: the site keeps
	// that it has one of its own.
	if v.PublicTestPagesPassword == def.PublicTestPagesPassword && !v.TestPagesClosed() {
		v.PublicTestPagesPassword = ""
	}
	if v.IsPublicTestPagesSitePicker() == def.IsPublicTestPagesSitePicker() {
		v.PublicTestPagesSitePicker = nil
	}
	if v.CaptchaProvider == def.CaptchaProvider {
		v.CaptchaProvider = Captcha{}
	}
	if v.ResolvedPowDifficulty() == def.ResolvedPowDifficulty() {
		v.PowDifficulty = 0
	}
	if v.ResolvedDisplayStyle() == def.ResolvedDisplayStyle() {
		v.DisplayStyle = ""
	}
	if v.ResolvedMinDisplayMS() == def.ResolvedMinDisplayMS() {
		v.MinDisplayMS = nil
	}
	if v.ResolvedInvisibleRevealMS() == def.ResolvedInvisibleRevealMS() {
		v.InvisibleRevealMS = 0
	}
	if v.ResolvedRevealFadeMS() == def.ResolvedRevealFadeMS() {
		v.RevealFadeMS = nil
	}
	// observe_only is not on the form: it passes through as it is written.
	if boolEq(v.ObserveOnly, def.ObserveOnly) {
		v.ObserveOnly = nil
	}
	return v
}

// SparsifyBranding: same for the appearance record.
func SparsifyBranding(v, def BrandingValues) BrandingValues {
	if v.Disabled {
		return v
	}
	if v.LogoPath == def.LogoPath {
		v.LogoPath = ""
	}
	if v.LogoHeight == def.LogoHeight {
		v.LogoHeight = 0
	}
	if v.SiteName == def.SiteName {
		v.SiteName = ""
	}
	if v.FooterText == def.FooterText {
		v.FooterText = ""
	}
	// By what the value comes to, as in SparsifyChallenge: the form states
	// "friendly", "auto" and an unticked credit line outright, and those are
	// what a Default that says nothing comes to.
	if v.ResolvedCopyPreset() == def.ResolvedCopyPreset() {
		v.CopyPreset = ""
	}
	if themeOrAuto(v.Theme) == themeOrAuto(def.Theme) {
		v.Theme = ""
	}
	if colorsEq(v.CustomColors, def.CustomColors) {
		v.CustomColors = nil
	}
	if v.IsShowCredit() == def.IsShowCredit() {
		v.ShowCredit = nil
	}
	if v.ResolvedDenyRateTheme() == def.ResolvedDenyRateTheme() {
		v.DenyRateTheme = ""
	}
	if v.ResolvedDenyRateCopyPreset() == def.ResolvedDenyRateCopyPreset() {
		v.DenyRateCopyPreset = ""
	}
	if colorsEq(v.DenyRateColors, def.DenyRateColors) {
		v.DenyRateColors = nil
	}
	if v.ResolvedDenyBanTheme() == def.ResolvedDenyBanTheme() {
		v.DenyBanTheme = ""
	}
	if v.ResolvedDenyBanCopyPreset() == def.ResolvedDenyBanCopyPreset() {
		v.DenyBanCopyPreset = ""
	}
	if colorsEq(v.DenyBanColors, def.DenyBanColors) {
		v.DenyBanColors = nil
	}
	return v
}

// themeOrAuto: the challenge theme a record's Theme comes to where it says
// nothing.  ("auto" is the page's own fallback: handlers.pickChallengeTheme.)
func themeOrAuto(t string) string {
	if t == "" {
		return "auto"
	}
	return t
}

func boolEq(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func colorsEq(a, b map[string]ChallengeThemeColors) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok || av != bv {
			return false
		}
	}
	return true
}

// ChallengeOverridesFor / BrandingOverridesFor report which fields a site
// actually sets, keyed by the form field name.  The settings page uses this to
// mark the rest as inherited, so an operator can see at a glance which values
// on the per-site form are the site's own and which are following the global
// record -- without that, a form pre-filled with resolved values looks
// identical whether a number is pinned or borrowed.
//
// A record that is turned off is read like any other: the form shows its
// values, greyed out (Shown), and none reported for it put the "global" mark
// beside every one of them.
//
// The keys are the names the form's fields carry, since the page's script
// looks each field up by its name: a key that is not a field's name marks
// nothing, and the field it was meant for reads "inherited" whatever the
// site set.  (The appearance map was keyed by the YAML names, which only
// "theme" and "show_credit" share with the form.)
func ChallengeOverridesFor(c ChallengeConfig, site string) map[string]bool {
	v, ok := c.Sites[site]
	if !ok {
		return map[string]bool{}
	}
	return map[string]bool{
		"pow_cookie_valid_seconds":      v.PowCookieValidSeconds != 0,
		"captcha_cookie_valid_seconds":  v.CaptchaCookieValidSeconds != 0,
		"debug_rate_limit_per_5min":     v.DebugRateLimitPer5Min != 0,
		"challenge_html_path":           v.ChallengeHTMLPath != "",
		"challenge_js_path":             v.ChallengeJSPath != "",
		"challenge_js_inline":           v.ChallengeJSInline != nil,
		"challenge_page_gzip":           v.ChallengePageGzip != nil,
		"public_test_pages":             v.PublicTestPages != nil,
		"public_test_pages_password":    v.PublicTestPagesPassword != "",
		"public_test_pages_site_picker": v.PublicTestPagesSitePicker != nil,
		"captcha":                       v.CaptchaProvider.Provider != "",
		"pow_difficulty":                v.PowDifficulty != 0,
		"challenge_display_style":       v.DisplayStyle != "",
		"min_display_ms":                v.MinDisplayMS != nil,
		"invisible_reveal_ms":           v.InvisibleRevealMS != 0,
		"reveal_fade_ms":                v.RevealFadeMS != nil,
		"observe_only":                  v.ObserveOnly != nil,
	}
}

func BrandingOverridesFor(b Branding, site string) map[string]bool {
	v, ok := b.Sites[site]
	if !ok {
		return map[string]bool{}
	}
	return map[string]bool{
		// The logo's field holds two controls: the file and the "remove" box.
		"branding_logo_file":   v.LogoPath != "",
		"branding_logo_clear":  v.LogoPath != "",
		"branding_logo_height": v.LogoHeight != 0,
		"branding_site_name":   v.SiteName != "",
		"branding_footer_text": v.FooterText != "",
		"branding_copy_preset": v.CopyPreset != "",
		"theme":                v.Theme != "",
		"custom_colors":        v.CustomColors != nil,
		"show_credit":          v.ShowCredit != nil,
		"deny_theme":           v.DenyRateTheme != "",
		"deny_copy_preset":     v.DenyRateCopyPreset != "",
		"deny_colors":          v.DenyRateColors != nil,
		"ban_deny_theme":       v.DenyBanTheme != "",
		"ban_copy_preset":      v.DenyBanCopyPreset != "",
		"ban_colors":           v.DenyBanColors != nil,
	}
}

// normalizeDefaults turns an explicit false into "unset" on the Default
// records -- for the flags that are off where nothing is said; the site
// picker, which is on, the other way round.  On a site record the difference matters -- false means "off here
// even though the global says on" -- but Default is the bottom of the chain,
// with nothing above it to inherit from, so there the two say the same thing.
// Keeping the pointer would rewrite the config file on every save (yaml's
// omitempty drops a nil pointer but keeps one aimed at false), which turns a
// no-op save into a diff and buries real changes in churn.
func normalizeDefaults(s *Settings) {
	if s.Challenge.Default.PublicTestPages != nil && !*s.Challenge.Default.PublicTestPages {
		s.Challenge.Default.PublicTestPages = nil
	}
	// The site picker is the one flag here that is ON where nothing is said
	// (IsPublicTestPagesSitePicker), so the value that says nothing is the
	// explicit true.  The explicit false is the operator's "off", and it was
	// dropped with the others': the picker stayed off until the daemon was
	// restarted, read the file, found nothing about it, and showed the public
	// test pages' visitors the list of sites again.
	if p := s.Challenge.Default.PublicTestPagesSitePicker; p != nil && *p {
		s.Challenge.Default.PublicTestPagesSitePicker = nil
	}
	// The page's compression is ON where nothing is said too
	// (IsChallengePageGzip): the explicit true is the value that says nothing.
	if p := s.Challenge.Default.ChallengePageGzip; p != nil && *p {
		s.Challenge.Default.ChallengePageGzip = nil
	}
	if s.Challenge.Default.ObserveOnly != nil && !*s.Challenge.Default.ObserveOnly {
		s.Challenge.Default.ObserveOnly = nil
	}
	if s.Branding.Default.ShowCredit != nil && !*s.Branding.Default.ShowCredit {
		s.Branding.Default.ShowCredit = nil
	}
}
