package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A start on an exported settings file, its secrets masked: the pass cookies'
// key stays the one nginx has, whose next reload may be days off, and goes
// into the file with the rest.
func TestAStartOnAnExportedFileKeepsTheKeyNginxHas(t *testing.T) {
	t.Cleanup(settings.SetKeptSecretsDirForTests(t.TempDir())) // a first start: no copy of the host's own yet
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yml")
	const key = "0123456789abcdef0123456789abcdef"
	host, err := settings.LoadFromYAML("secret: {bv_secret: " + key + ", admin_secret: a123456789abcdef}\nsmtp: {password: hunter2}\nnginx: {output_dir: " + dir + "}\n")
	if err != nil {
		t.Fatal(err)
	}
	export := host.WithSecretsRedacted()
	mask := export.Secret.BVSecret
	start := func(rendered string) (settings.Settings, []string) {
		t.Helper()
		if err := settings.Save(export, cfg); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "http.inc"), []byte(rendered), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := settings.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		masked := settings.MaskedSecrets(cfg)
		return fillMaskedConfig(cfg, s), masked
	}

	s, masked := start(`unmask_bv_secret "` + key + `";` + "\n")
	if s.Secret.BVSecret != key {
		t.Errorf("the key is %q, want the one nginx has", s.Secret.BVSecret)
	}
	if !slices.Contains(masked, "secret.bv_secret") || !slices.Contains(masked, "smtp.password") {
		t.Fatalf("masked: %v", masked)
	}
	reread, err := settings.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if left := settings.MaskedSecrets(cfg); !slices.Equal(left, []string{"smtp.password"}) || reread.Secret != s.Secret {
		t.Errorf("the next start reads other keys, or the password nobody here knows is gone from the file (masks left: %v)", left)
	}

	// nginx was rendered with the mask itself, by a version that took it for a
	// key: that one ends here.  And with nothing rendered there is none.
	for _, rendered := range []string{`unmask_bv_secret "` + mask + `";` + "\n", ""} {
		if s, _ := start(rendered); s.Secret.BVSecret == "" || settings.IsSecretMask(s.Secret.BVSecret) || s.Secret.BVSecret == key {
			t.Errorf("rendered %q: the key is %q, want one made here", rendered, s.Secret.BVSecret)
		}
	}
}

// maskedHost is a host as its daemon ran on it, with passwords that something
// needs, and its config.yml's place.  The copy the daemon keeps is made when
// keep is set.
func maskedHost(t *testing.T, keep bool) (host settings.Settings, cfg string) {
	t.Helper()
	t.Cleanup(settings.SetKeptSecretsDirForTests(t.TempDir()))
	dir := t.TempDir()
	cfg = filepath.Join(dir, "config.yml")
	host, err := settings.LoadFromYAML(`
secret: {bv_secret: "0123456789abcdef0123456789abcdef", captcha_secret_base: c123456789abcdef, admin_secret: a123456789abcdef}
db: {driver: mariadb, mariadb: {host: db.example.com, port: 3306, database: unmask, user: unmask, password: made-up-db}}
smtp: {host: smtp.example.com, username: mailer, password: made-up-smtp}
ai_advisor: {api_key: made-up-ai}
nginx: {output_dir: "` + dir + `"}
`)
	if err != nil {
		t.Fatal(err)
	}
	if keep {
		keepSecrets(cfg)(host)
	}
	if err := settings.Save(host.WithSecretsRedacted(), cfg); err != nil {
		t.Fatal(err)
	}
	return host, cfg
}

func startOn(t *testing.T, cfg string) (s settings.Settings, said string) {
	t.Helper()
	buf := logTo(t)
	s, err := readSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s = fillMaskedConfig(cfg, s)
	return s, buf.String()
}

func logTo(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// An exported settings file, put in place while unmask was stopped or
// followed at once by a restart, costs this host nothing it had: the database
// password, which the start needs before anything else, included.
func TestAStartOnAnExportedFileTakesTheHostsOwnSecrets(t *testing.T) {
	host, cfg := maskedHost(t, true)
	s, said := startOn(t, cfg)
	if s.DB != host.DB || s.SMTP != host.SMTP || s.AIAdvisor.APIKey != host.AIAdvisor.APIKey || s.Secret != host.Secret {
		t.Error("the start does not run on what this host had")
	}
	if left := settings.MaskedSecrets(cfg); left != nil {
		t.Errorf("the file still has masks for %v", left)
	}
	if !strings.Contains(said, "db.mariadb.password") || strings.Contains(said, "WARNING") || strings.Contains(said, "made-up") {
		t.Errorf("the log:\n%s", said)
	}
	if _, again := startOn(t, cfg); strings.Contains(again, "REDACTED") {
		t.Errorf("the next start still speaks of it:\n%s", again)
	}
}

// What a command writes between the start's read and its write is in the file
// after it, and in what the daemon runs on.
func TestTheStartsWriteKeepsWhatACommandWrote(t *testing.T) {
	host, cfg := maskedHost(t, true)
	s, err := readSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	other := host.WithSecretsRedacted()
	other.RateLimit.Default.RequestsPerMin = 77
	if err := settings.Save(other, cfg); err != nil {
		t.Fatal(err)
	}
	s = fillMaskedConfig(cfg, s)
	next, err := settings.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.RateLimit.Default.RequestsPerMin != 77 || next.RateLimit.Default.RequestsPerMin != 77 || next.SMTP != host.SMTP || settings.MaskedSecrets(cfg) != nil {
		t.Errorf("runs on %d a minute, the file has %d; masks left: %v", s.RateLimit.Default.RequestsPerMin, next.RateLimit.Default.RequestsPerMin, settings.MaskedSecrets(cfg))
	}
}

// Without the values -- another host's file, on a host that is new -- the
// file keeps its masks, and each start says what is off.
func TestAStartWithoutTheValuesSaysWhatIsOff(t *testing.T) {
	_, cfg := maskedHost(t, false)
	want := []string{"db.mariadb.password", "smtp.password", "ai_advisor.api_key"}
	for range 2 {
		s, said := startOn(t, cfg)
		if s.DB.MariaDB.Password != "" || s.SMTP.Password != "" {
			t.Error("the mask is used as a password")
		}
		if left := settings.MaskedSecrets(cfg); !slices.Equal(left, want) {
			t.Errorf("the file has masks for %v, want %v", left, want)
		}
		// not the first warning of the start: where the state directory cannot
		// be written, those of the generated keys come before it
		_, warned, _ := strings.Cut(said, "WARNING: config "+cfg)
		warned, idle, _ := strings.Cut(warned, "\n")
		for _, w := range []string{"db.mariadb.password (no database", "smtp.password (no mail is sent)"} {
			if !strings.Contains(warned, w) {
				t.Errorf("the warning lacks %q:\n%s", w, said)
			}
		}
		if strings.Contains(warned, "ai_advisor") || !strings.Contains(idle, "does not need now: ai_advisor.api_key") {
			t.Errorf("what nothing needs is not told apart:\n%s", said)
		}
	}

	// A command that opens the database says what is missing before the
	// database refuses it.
	buf := logTo(t)
	if _, err := loadSettings(cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "in place of db.mariadb.password") {
		t.Errorf("a command says:\n%s", buf)
	}
}

// A config.yml the daemon cannot write: it runs on the host's own, and says
// where from.
func TestAStartOnAnExportedFileItCannotWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes everywhere")
	}
	host, cfg := maskedHost(t, true)
	if err := os.Chmod(filepath.Dir(cfg), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(cfg), 0o700) })
	s, said := startOn(t, cfg)
	if s.SMTP.Password != host.SMTP.Password || !strings.Contains(said, settings.KeptSecretsPath(cfg)) || !strings.Contains(said, "could not be written") {
		t.Errorf("password %v, log:\n%s", s.SMTP.Password == host.SMTP.Password, said)
	}
}

// `unmask upgrade-review` writes config.yml as well: with the key nginx has.
func TestUpgradeReviewOnAnExportedFileKeepsTheKeyNginxHas(t *testing.T) {
	_, cfg := maskedHost(t, false)
	const key = "fedcba9876543210fedcba9876543210"
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfg), "http.inc"), []byte(`unmask_bv_secret "`+key+`";`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdUpgradeReview([]string{"--config", cfg, "--policy", "apply"}); err != nil {
		t.Fatal(err)
	}
	s, err := settings.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.Secret.BVSecret != key {
		t.Error("the key in the file is not the one nginx has")
	}
	if left := settings.MaskedSecrets(cfg); !slices.Contains(left, "smtp.password") || slices.Contains(left, "secret.bv_secret") {
		t.Errorf("masks left: %v", left)
	}
}

// doctor tells apart what the daemon puts back, what has to be entered, and
// what nothing needs.
func TestDoctorOnMaskedSecrets(t *testing.T) {
	say := func(cfg string) (oks, errs []string) {
		s, err := settings.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		checkMaskedSecrets(settings.MaskedSecrets(cfg), s.MaskedLeft(),
			func(_, m string) { oks = append(oks, m) }, func(_, m string) { errs = append(errs, m) })
		return oks, errs
	}
	host, cfg := maskedHost(t, true)
	if oks, errs := say(cfg); len(oks) != 0 || len(errs) != 1 || !strings.Contains(errs[0], "smtp.password") || !strings.Contains(errs[0], "This host has the values") {
		t.Errorf("before the start: ok %q, errors %q", oks, errs)
	}
	if err := settings.Save(host, cfg); err != nil {
		t.Fatal(err)
	}
	if oks, errs := say(cfg); len(oks)+len(errs) != 0 {
		t.Errorf("of a file without masks: %q %q", oks, errs)
	}

	_, cfg = maskedHost(t, false)
	startOn(t, cfg)
	oks, errs := say(cfg)
	if len(errs) != 1 || !strings.Contains(errs[0], "smtp.password (no mail is sent)") || strings.Contains(errs[0], "ai_advisor") || strings.Contains(errs[0], "secret.") {
		t.Errorf("errors %q", errs)
	}
	if len(oks) != 1 || !strings.Contains(oks[0], "ai_advisor.api_key") {
		t.Errorf("ok %q", oks)
	}
}

// The daemon's copy that cannot be written is said once, not with each save.
func TestACopyThatCannotBeWrittenIsSaidOnce(t *testing.T) {
	host, cfg := maskedHost(t, false)
	if err := os.Mkdir(settings.KeptSecretsPath(cfg), 0o700); err != nil { // a directory in its place
		t.Fatal(err)
	}
	buf := logTo(t)
	keep := keepSecrets(cfg)
	keep(host)
	host.SMTP.Password = "made-up-2"
	keep(host)
	if n := strings.Count(buf.String(), "could not be written"); n != 1 || strings.Contains(buf.String(), "made-up") {
		t.Errorf("said %d times:\n%s", n, buf)
	}
	if keepSecrets("") != nil {
		t.Error("a daemon without a config file keeps a copy")
	}
}
