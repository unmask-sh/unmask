package settings

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// keptIn puts the host's own copy of its secrets, and the stamp a load may
// write, into a directory of the test's.
func keptIn(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	t.Cleanup(SetKeptSecretsDirForTests(dir))
	old := presetBackfillStampFile
	presetBackfillStampFile = filepath.Join(t.TempDir(), "stamp")
	t.Cleanup(func() { presetBackfillStampFile = old })
	return dir
}

// hostSettings is a host with every secret there is, and what they are for
// turned on.
func hostSettings() Settings {
	s := secretSettings()
	s.Secret.AdminSecret = "LEAK-admin"
	s.DB.Driver = "mariadb"
	s.SMTP.Host, s.SMTP.Username = "smtp.example.com", "mailer"
	s.AIAdvisor.Enabled = true
	s.Challenge.Default.PublicTestPages = BoolPtr(true)
	return s
}

func putExport(t *testing.T, path string, s Settings) {
	t.Helper()
	if err := os.WriteFile(path, []byte(mustYAML(t, s.WithSecretsRedacted())), 0o600); err != nil {
		t.Fatal(err)
	}
}

func secretsOf(s Settings) map[string]string {
	out := map[string]string{}
	eachSecret(&s, func(path, value string) {
		if value != "" {
			out[path] = value
		}
	})
	return out
}

// An exported settings file put in place of config.yml while unmask is stopped,
// or followed at once by a restart: the start had nothing to fill its masks
// from, and wrote every password of the host back into the file as empty.
func TestAStartOnAMaskedFileHasThisHostsSecrets(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	host := hostSettings()
	if err := KeepSecrets(p, host); err != nil { // the daemon, while it ran
		t.Fatal(err)
	}
	export := host
	export.RateLimit.Default.RequestsPerMin = 77
	putExport(t, p, export)

	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := secretsOf(s), secretsOf(host); !maps.Equal(got, want) {
		t.Errorf("the start has  %v\nthe host had   %v", got, want)
	}
	if s.RateLimit.Default.RequestsPerMin != 77 {
		t.Error("the file's own settings are not in force")
	}
	if left := s.MaskedLeft(); left != nil {
		t.Errorf("left masked: %+v", left)
	}

	// A command that saves (`unmask upgrade-review --apply`) puts them into
	// the file too.
	if err := Update(p, func(s *Settings) error { s.RateLimit.Default.RequestsPerMin = 78; return nil }); err != nil {
		t.Fatal(err)
	}
	if masks := MaskedSecrets(p); masks != nil {
		t.Errorf("a command's save left masks for what this host has: %v", masks)
	}
	if s, err = Load(p); err != nil || !maps.Equal(secretsOf(s), secretsOf(host)) {
		t.Errorf("after a command's save: %v (%v)", secretsOf(s), err)
	}
}

// The export opens by saying that its passwords and keys are masked.  In a
// config.yml that is so while one of them is; with the last mask the lines go,
// and what the operator wrote beside them stays.
func TestTheExportsHeaderGoesWithTheLastMask(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	host := hostSettings()
	const own = "# the shop's front end\n"
	saved := func() string {
		t.Helper()
		if err := Update(p, func(s *Settings) error { s.RateLimit.Default.RequestsPerMin++; return nil }); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	for _, before := range []string{"", own, own + "\n"} { // none, in one block with it, in a block of its own
		if err := os.Remove(KeptSecretsPath(p)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(before+ExportHeader+mustYAML(t, host.WithSecretsRedacted())), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := saved(); !strings.HasPrefix(got, before+ExportHeader) {
			t.Errorf("after %q, with masks in it, the file begins:\n%.500s", before, got)
		}
		if err := KeepSecrets(p, host); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if got := saved(); !strings.HasPrefix(got, before+saveHeader) || strings.Contains(got, "exported") || strings.Contains(got, redactedSecret) {
				t.Errorf("after %q, with the values in it, the file begins:\n%.500s", before, got)
			}
		}
	}
}

// Without the value the field stays masked: empty in memory, where what needs
// it is off, and the mask in the file, never empty.
func TestWhatThisHostHasNoValueForStaysMasked(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	host := hostSettings()
	putExport(t, p, host)
	keys := []string{"secret.bv_secret", "secret.captcha_secret_base", "secret.admin_secret"}

	for _, when := range []string{"the first start", "after a save"} {
		s, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		var left []string
		for _, m := range s.MaskedLeft() {
			left = append(left, m.Path)
		}
		want := map[string]string{} // what is left, and its value in memory
		for path := range secretsOf(host) {
			if !slices.Contains(keys, path) {
				want[path] = ""
			}
			if strings.HasSuffix(path, "public_test_pages_password") {
				want[path] = redactedSecret // empty, the pages would ask for none
			}
		}
		if got := slices.Sorted(slices.Values(left)); !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
			t.Errorf("%s: left masked %v\nwant %v", when, got, slices.Sorted(maps.Keys(want)))
		}
		eachSecret(&s, func(path, value string) {
			if w, ok := want[path]; ok && value != w {
				t.Errorf("%s: %s is %q in memory, want %q", when, path, value, w)
			}
			if slices.Contains(keys, path) && (value == "" || IsSecretMask(value)) {
				t.Errorf("%s: %s is %q, want a key made here", when, path, value)
			}
		})
		if !s.Challenge.Resolve("shop").TestPagesClosed() || !s.Challenge.Resolve("other.example").TestPagesClosed() {
			t.Errorf("%s: test pages whose password nobody here knows are open", when)
		}

		if err := Update(p, func(s *Settings) error { s.RateLimit.Default.RequestsPerMin++; return nil }); err != nil {
			t.Fatal(err)
		}
		if masks := MaskedSecrets(p); !slices.Equal(slices.Sorted(slices.Values(masks)), slices.Sorted(maps.Keys(want))) {
			t.Errorf("%s: the file holds masks for %v\nwant %v", when, masks, slices.Sorted(maps.Keys(want)))
		}
	}
}

// A site's name in a file from elsewhere can be written as nobody uses it.  Its
// masks are asked for by the name in use, or they were neither filled nor left.
func TestAMaskUnderASiteWrittenWithCapitals(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	const key = "challenge.sites.shop.example.com.captcha.turnstile_secret_key"
	put := func() {
		t.Helper()
		if err := os.WriteFile(p, []byte("challenge: {sites: {Shop.Example.com: {captcha: {provider: turnstile, turnstile_site_key: K, turnstile_secret_key: '"+redactedSecret+"'}}}}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put()
	if err := Update(p, func(s *Settings) error { s.RateLimit.Default.RequestsPerMin++; return nil }); err != nil {
		t.Fatal(err)
	}
	if left := MaskedSecrets(p); !slices.Equal(left, []string{key}) {
		t.Errorf("without a value, a save leaves masks for %v", left)
	}

	host := defaults()
	host.Challenge.Sites = map[string]ChallengeValues{"shop.example.com": {CaptchaProvider: Captcha{Provider: "turnstile", TurnstileSiteKey: "K", TurnstileSecretKey: "own-shop"}}}
	if err := KeepSecrets(p, host); err != nil {
		t.Fatal(err)
	}
	put()
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Challenge.Sites["shop.example.com"].CaptchaProvider.TurnstileSecretKey; got != "own-shop" || s.MaskedLeft() != nil {
		t.Errorf("with the value, the site has %q, left %v", got, s.MaskedLeft())
	}
}

// Two masks are not two equal passwords: a save of a site's form keeps that the
// site has one of its own, and its test pages stay closed when Default's is
// entered.
func TestASitesOwnMaskedPasswordIsNotDefaults(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	masked := func() ChallengeValues {
		return ChallengeValues{PublicTestPages: BoolPtr(true), PublicTestPagesPassword: redactedSecret}
	}
	s := defaults()
	s.Challenge.Default.PublicTestPages, s.Challenge.Default.PublicTestPagesPassword = BoolPtr(true), redactedSecret
	s.Challenge.Sites = map[string]ChallengeValues{"own.example": masked(), "follows.example": {PowDifficulty: 17}}
	if err := Save(s, p); err != nil {
		t.Fatal(err)
	}
	if err := Update(p, func(s *Settings) error {
		for site, v := range s.Challenge.Sites {
			v.PowDifficulty = 18
			s.Challenge.Sites[site] = SparsifyChallenge(v, s.Challenge.Default)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := Update(p, func(s *Settings) error { s.Challenge.Default.PublicTestPagesPassword = "entered"; return nil }); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if v := s.Challenge.Resolve("own.example"); !v.TestPagesClosed() {
		t.Errorf("the site's own pages open with %q", v.PublicTestPagesPassword)
	}
	if v := s.Challenge.Resolve("follows.example"); v.PublicTestPagesPassword != "entered" {
		t.Errorf("a site without one of its own asks for %q, want Default's", v.PublicTestPagesPassword)
	}
}

// What the masks turn off: what is on and cannot do without them.
func TestMaskedSecretsThatAreNeeded(t *testing.T) {
	keptIn(t)
	used := func(s Settings) (out []string) {
		for _, m := range s.WithSecretsRedacted().WithSecretsFrom(Settings{}).MaskedLeft() {
			if m.Used {
				out = append(out, m.Path)
			}
		}
		return out
	}
	want := []string{
		"secret.bv_secret", "secret.captcha_secret_base", "secret.admin_secret", // made anew by a load
		"db.mariadb.password", "smtp.password", "ai_advisor.api_key",
		"notifications.url", "notifications.critical_url",
		"challenge.default.captcha.turnstile_secret_key", "challenge.default.public_test_pages_password",
		"challenge.sites.shop.captcha.hcaptcha_secret_key", "challenge.sites.shop.public_test_pages_password",
	}
	if got := used(hostSettings()); !slices.Equal(got, want) {
		t.Errorf("needed %v\nwant   %v", got, want)
	}

	s := hostSettings()
	s.DB.Driver, s.SMTP.Host, s.AIAdvisor.Enabled, s.Notifications.WebhookDisabled = "sqlite", "", false, true
	s.Challenge.Default.PublicTestPages = nil
	s.Challenge.Default.CaptchaProvider.Provider = "builtin"
	shop := s.Challenge.Sites["shop"]
	shop.Disabled = true
	s.Challenge.Sites["shop"] = shop
	if got := used(s); !slices.Equal(got, want[:3]) {
		t.Errorf("with everything off, needed %v\nwant %v", got, want[:3])
	}

	// A site that shows its test pages and has no password of its own asks for
	// the default's.
	shop.Disabled, shop.PublicTestPages, shop.PublicTestPagesPassword = false, BoolPtr(true), ""
	s.Challenge.Sites["shop"] = shop
	if got := used(s); !slices.Contains(got, "challenge.default.public_test_pages_password") {
		t.Errorf("the default's password, which a site asks for: needed %v", got)
	}

	// Each has its line in the admin and in doctor: one added here needs both
	// (i18n masked_secrets.name.* and .off.*, handlers/masked_secrets.go).
	if n := len(secretFieldList) + len(challengeSecretFieldList); n != 13 {
		t.Errorf("%d secrets, this test knows 13", n)
	}
}

// An emptied field is the operator's will: not a mask, and never filled.
func TestAnEmptiedSecretStaysEmpty(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	host := hostSettings()
	if err := KeepSecrets(p, host); err != nil {
		t.Fatal(err)
	}
	// By hand, with unmask stopped, in a file whose others are masked.
	edited := host.WithSecretsRedacted()
	edited.SMTP.Password = ""
	if err := os.WriteFile(p, []byte(mustYAML(t, edited)), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.SMTP.Password != "" || s.MaskedLeft() != nil || s.Notifications.URL != host.Notifications.URL {
		t.Errorf("password %q, left %+v, url %q", s.SMTP.Password, s.MaskedLeft(), s.Notifications.URL)
	}

	// The copy follows, so that an older file with a mask there does not
	// bring it back.
	if err := KeepSecrets(p, s); err != nil {
		t.Fatal(err)
	}
	putExport(t, p, host)
	if s, err = Load(p); err != nil {
		t.Fatal(err)
	}
	if s.SMTP.Password != "" {
		t.Errorf("the emptied password came back: %q", s.SMTP.Password)
	}
	if left := s.MaskedLeft(); len(left) != 1 || left[0].Path != "smtp.password" {
		t.Errorf("left masked: %+v", left)
	}
}

// A mask that is left ends when somebody enters the value or empties the
// field, and not before.
func TestAMaskThatIsLeftEndsWithAnAnswer(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	host := hostSettings()
	save := func(fn func(*Settings)) Settings {
		t.Helper()
		live, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		s, err := MutateOver(p, live, func(s *Settings) error { fn(s); return nil })
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	masked := func(path string) bool { return slices.Contains(MaskedSecrets(p), path) }

	putExport(t, p, host)
	// A form that shows the field gives back what it showed.
	s := save(func(s *Settings) {
		if !IsSecretMask(s.Notifications.URL) {
			t.Errorf("a save sees %q, want the mask", s.Notifications.URL)
		}
	})
	if !masked("notifications.url") || s.Notifications.URL != "" {
		t.Errorf("given back as it was: %q in memory", s.Notifications.URL)
	}
	s = save(func(s *Settings) { s.Notifications.URL = "" })
	if masked("notifications.url") || s.Notifications.URL != "" || slices.Contains(s.masked, "notifications.url") {
		t.Error("an emptied field is still masked")
	}
	s = save(func(s *Settings) { s.SMTP.Password = "new"; s.Challenge.Default.PublicTestPagesPassword = "" })
	if masked("smtp.password") || s.SMTP.Password != "new" {
		t.Error("an entered password is not there")
	}
	if s.Challenge.Default.TestPagesClosed() || masked("challenge.default.public_test_pages_password") {
		t.Error("the test pages' password was emptied, and they are still closed")
	}
	if !masked("notifications.critical_url") {
		t.Error("one nobody touched is gone from the file")
	}
	// A site's record deleted takes its masks along.
	s = save(func(s *Settings) { s.Challenge.Sites = nil })
	for _, m := range s.MaskedLeft() {
		if m.Site != "" {
			t.Errorf("left of a site that is gone: %+v", m)
		}
	}
}

// The copy: one file beside the daemon's key files, its user's alone, with what
// the settings have now and nothing older; and one per config file.
func TestTheHostsOwnCopyOfItsSecrets(t *testing.T) {
	dir := keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	host := hostSettings()
	if err := KeepSecrets(p, host); err != nil {
		t.Fatal(err)
	}
	copyAt := KeptSecretsPath(p)
	fi, err := os.Stat(copyAt)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || filepath.Dir(copyAt) != dir {
		t.Errorf("%s has mode %o", copyAt, fi.Mode().Perm())
	}
	if err := KeepSecrets(p, host); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.Stat(copyAt); !os.SameFile(fi, again) {
		t.Error("written again with nothing changed")
	}

	host.SMTP.Password, host.AIAdvisor.APIKey = "LEAK-smtp-2", ""
	if err := KeepSecrets(p, host); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(copyAt)
	if err != nil {
		t.Fatal(err)
	}
	if text := string(raw); !strings.Contains(text, "LEAK-smtp-2") || strings.Contains(text, "LEAK-smtp\n") || strings.Contains(text, "LEAK-ai") {
		t.Error("the copy holds an older value, or lacks the new one")
	}

	other := filepath.Join(t.TempDir(), "config.yml")
	if err := KeepSecrets(other, Settings{Secret: Secret{BVSecret: "LEAK-other"}}); err != nil {
		t.Fatal(err)
	}
	if got := keptSecretValues(p)["secret.bv_secret"]; got != host.Secret.BVSecret {
		t.Errorf("a second instance's copy took the first one's place: %q", got)
	}
	if got := filepath.Base(KeptSecretsPath("/etc/unmask/config.yml")); got != "config_secrets" {
		t.Errorf("the packages' config file has its copy at %s", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("%d files in the directory, want the two copies", len(entries))
	}

	// No such directory: nothing is kept, and nothing fails.
	t.Cleanup(SetKeptSecretsDirForTests(filepath.Join(dir, "absent")))
	if err := KeepSecrets(p, host); err != nil {
		t.Errorf("without the directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "absent")); err == nil {
		t.Error("the directory was made")
	}
}

// A copy that cannot be read may hold what the file has masked: it stays.
func TestAnUnreadableCopyIsNotReplacedWhileSomethingIsMissing(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	host := hostSettings()
	broken := []byte("secrets: [LEAK-smtp\n")
	if err := os.WriteFile(KeptSecretsPath(p), broken, 0o600); err != nil {
		t.Fatal(err)
	}
	putExport(t, p, host)
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := KeepSecrets(p, s); err == nil {
		t.Error("replaced without a word")
	}
	if raw, _ := os.ReadFile(KeptSecretsPath(p)); string(raw) != string(broken) {
		t.Error("the copy that could not be read is gone")
	}
	// With nothing missing it is of no use to anyone.
	if err := KeepSecrets(p, host); err != nil {
		t.Fatal(err)
	}

	// And of one that can be read again, the values the daemon does without
	// stay in it until the next start takes them.
	if err := KeepSecrets(p, s); err != nil {
		t.Fatal(err)
	}
	if got := keptSecretValues(p); got["smtp.password"] != host.SMTP.Password || got["secret.bv_secret"] != s.Secret.BVSecret {
		t.Errorf("the copy: smtp %q, bv_secret %q", got["smtp.password"], got["secret.bv_secret"])
	}
}

// What the pages compare and show: a settings file with masks left is the same
// text as the settings read from it, or the config watch would take them for a
// change with every look.
func TestMasksLeftAreInTheSavedForm(t *testing.T) {
	keptIn(t)
	p := filepath.Join(t.TempDir(), "config.yml")
	putExport(t, p, hostSettings())
	if err := Update(p, func(*Settings) error { return nil }); err != nil { // the keys are made
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	text, err := SavedYAML(s)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(text, redactedSecret), len(MaskedSecrets(p)); got != want || got == 0 {
		t.Errorf("%d masks in the saved form, %d in the file", got, want)
	}
	if got := strings.Count(mustYAML(t, s.WithSecretsRedacted()), redactedSecret); got != len(secretsOf(hostSettings())) {
		t.Errorf("%d masks in an export of it, want one for each of the %d secrets", got, len(secretsOf(hostSettings())))
	}
}
