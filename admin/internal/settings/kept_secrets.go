package settings

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// The secrets of a masked config.yml.
//
// The settings file the admin offers for download has a mask in place of
// every password and key (WithSecretsRedacted), and it is made to be put in
// place of a config.yml: on another host, or here again, from git.  Each
// masked field then takes the value this host has.  While the daemon runs,
// that is the one it runs on (LoadOver).  At a start, and in a command, it is
// the one in the host's own copy (KeepSecrets): apart from the key in nginx's
// rendered configuration there was none, so a start on such a file lost the
// passwords of the database, the mail server and the rest, and wrote them back
// into config.yml as empty.
//
// A field this host has no value for stays masked.  In memory it is empty, so
// that what needs it is off, and not run on a string that is in the public
// source; Settings.masked names it.  In the file it is the mask again
// (WithMasksLeft), so that nobody takes it for a field that was never set.
// That ends when a value is entered or the field is emptied, in the admin or
// in the file.
//
// The test pages' password is the one that is not empty in memory: empty, it
// says that the pages ask for no password.  It stays the mask, and the pages
// are closed while it does (ChallengeValues.TestPagesClosed).

// ExportHeader opens the settings file the admin offers for download, for
// whoever opens it later or puts it in place of a config.yml.  A save keeps a
// file's comments, this one too while something in it is masked; the save that
// leaves no mask puts the header of a config.yml in its place, since a file
// with the passwords in it must not say that they are masked.
const ExportHeader = "# unmask settings, exported from the admin UI (Audit log).\n" +
	"# Passwords and keys in an export are masked: ***REDACTED***.  In place of a config.yml, a\n" +
	"# masked field takes the value that host has, whether unmask runs there or not; one the host\n" +
	"# has no value for stays masked, and what needs it is off until it is entered.  An unmask\n" +
	"# before 0.1.64 takes the mask for the value: enter them all before putting the file there.\n"

// MaskedSecret is a secret config.yml holds as the mask, and this host has no
// value for.
type MaskedSecret struct {
	// Path is its place in config.yml.
	Path string
	// Key is Path without the challenge record it is in: "smtp.password",
	// "captcha.turnstile_secret_key".
	Key string
	// Site is the site whose challenge record it is in; "" for the default
	// record, and for what is in none.
	Site string
	// Used: something that is turned on needs it, and is off or does without
	// until somebody enters it again.
	Used bool
}

// testPagesPassword is the key of the one secret that stays the mask in
// memory.
const testPagesPassword = "public_test_pages_password"

// TestPagesClosed reports whether the test pages have a password this host
// does not know: config.yml holds the mask in its place.  Nobody can enter it,
// and opening the pages without one is not what the file asks for.
func (c ChallengeValues) TestPagesClosed() bool { return IsSecretMask(c.PublicTestPagesPassword) }

// MaskedLeft lists the secrets that stay masked, in the order of config.yml's
// sections, the sites by name.  nil on an install without any.
func (s Settings) MaskedLeft() (out []MaskedSecret) {
	add := func(m MaskedSecret, value string) {
		if IsSecretMask(value) || value == "" && slices.Contains(s.masked, m.Path) {
			out = append(out, m)
		}
	}
	for _, f := range secretFieldList {
		add(MaskedSecret{Path: f.path, Key: f.path, Used: s.secretUsed(f.path)}, *f.ptr(&s))
	}
	record := func(prefix, site string, v ChallengeValues) {
		for _, f := range challengeSecretFieldList {
			used := !v.Disabled && f.path == "captcha."+v.CaptchaProvider.Provider+"_secret_key"
			if f.path == testPagesPassword {
				used = s.testPagesAsk(site)
			}
			add(MaskedSecret{Path: prefix + f.path, Key: f.path, Site: site, Used: used}, *f.ptr(&v))
		}
	}
	record("challenge.default.", "", s.Challenge.Default)
	for _, site := range slices.Sorted(maps.Keys(s.Challenge.Sites)) {
		record("challenge.sites."+site+".", site, s.Challenge.Sites[site])
	}
	return out
}

// secretUsed reports whether something that is turned on needs the secret at
// path, one outside the challenge records.
func (s Settings) secretUsed(path string) bool {
	switch path {
	case "db.mariadb.password":
		return s.DB.Driver == "mariadb"
	case "smtp.password":
		return s.SMTP.Host != "" && s.SMTP.Username != ""
	case "community_bans.token":
		return false // without one the daemon registers for a new one (internal/communitybans)
	case "ai_advisor.api_key":
		return s.AIAdvisor.Enabled && s.AIAdvisor.ResolvedProvider() != "ollama"
	case "notifications.url", "notifications.critical_url":
		return !s.Notifications.Disabled && !s.Notifications.WebhookDisabled
	}
	return true
}

// testPagesAsk reports whether test pages that are on ask for the password in
// site's record, or for site "" in the default one, which a site without a
// password of its own takes.
func (s Settings) testPagesAsk(site string) bool {
	c := s.Challenge
	if site != "" {
		return !c.Sites[site].Disabled && c.Shown(site).IsPublicTestPages()
	}
	if c.Default.IsPublicTestPages() {
		return true
	}
	for name, v := range c.Sites {
		if !v.Disabled && v.PublicTestPagesPassword == "" && c.Shown(name).IsPublicTestPages() {
			return true
		}
	}
	return false
}

// WithMasksLeft is s as config.yml has it: the mask in every field this host
// has no value for (MaskedLeft).  What saves, compares or shows the settings
// as they are in the file reads this.
func (s Settings) WithMasksLeft() Settings {
	left := s.masked
	if len(left) == 0 {
		return s
	}
	s = s.mapSecrets(func(path string, p *string) {
		if *p == "" && slices.Contains(left, path) {
			*p = redactedSecret
		}
	})
	s.masked = nil
	return s
}

// refill is s with the value have holds, by the secret's place in config.yml,
// wherever s holds the mask.  What have does not hold is left masked.
func (s Settings) refill(have map[string]string) Settings {
	var left []string
	s = s.WithMasksLeft().mapSecrets(func(path string, p *string) {
		if !IsSecretMask(*p) {
			return
		}
		if v := have[path]; v != "" {
			*p = v
		} else if !strings.HasSuffix(path, "."+testPagesPassword) {
			*p = ""
			left = append(left, path)
		}
	})
	slices.Sort(left)
	s.masked = left
	return s
}

// secretValues is every secret s has a value for, by its place in config.yml.
func (s Settings) secretValues() map[string]string {
	out := map[string]string{}
	eachSecret(&s, func(path, value string) {
		if value != "" && !IsSecretMask(value) {
			out[path] = value
		}
	})
	return out
}

// mapSecrets returns a copy of s with fn applied to every secret, by its place
// in config.yml.
func (s Settings) mapSecrets(fn func(path string, p *string)) Settings {
	for _, f := range secretFieldList {
		fn(f.path, f.ptr(&s))
	}
	record := func(prefix string, v *ChallengeValues) {
		for _, f := range challengeSecretFieldList {
			fn(prefix+f.path, f.ptr(v))
		}
	}
	record("challenge.default.", &s.Challenge.Default)
	s.Challenge.Sites = mapChallengeSites(s.Challenge.Sites, func(name string, v *ChallengeValues) {
		record("challenge.sites."+name+".", v)
	})
	return s
}

// keptSecretsDir is where the host's own copy of its secrets lies: beside the
// key files (BVSecretSidecarPath), in the daemon's directory.
var keptSecretsDir = "/var/lib/unmask"

// SetKeptSecretsDirForTests moves it, and returns what moves it back.
func SetKeptSecretsDirForTests(dir string) (restore func()) {
	old := keptSecretsDir
	keptSecretsDir = dir
	return func() { keptSecretsDir = old }
}

// keptSecrets is the copy: every secret the settings in use have a value for,
// by its place in config.yml.
type keptSecrets struct {
	Config  string            `yaml:"config"`
	Secrets map[string]string `yaml:"secrets"`
}

const keptSecretsHeader = "# The passwords and keys of the config file below, as unmask last ran on them.  unmask writes this\n" +
	"# file whenever its settings change, and reads it only where the config file has a mask in place of\n" +
	"# one: a settings file downloaded from the admin UI, put in its place.  Change them there, not here.\n"

// KeptSecretsPath is the file with the host's own copy of the secrets of the
// config file at configPath.  A config file in another place than the
// packages' -- a second instance -- has a copy of its own.
func KeptSecretsPath(configPath string) string {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		abs = configPath
	}
	name := "config_secrets"
	if !slices.Contains(defaultPaths, abs) {
		sum := sha256.Sum256([]byte(abs))
		name += "." + hex.EncodeToString(sum[:4])
	}
	return filepath.Join(keptSecretsDir, name)
}

func readKeptSecrets(p string) (kept keptSecrets, err error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return kept, err
	}
	if err := yaml.Unmarshal(raw, &kept); err != nil {
		return keptSecrets{}, fmt.Errorf("parse %s: %w", p, err)
	}
	return kept, nil
}

// keptSecretValues is what the host's own copy holds for the config file at
// configPath; nil without one.
func keptSecretValues(configPath string) map[string]string {
	kept, err := readKeptSecrets(KeptSecretsPath(configPath))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("unmask: config %s holds masks in place of secrets, and this host's own copy of them cannot be read: %v", configPath, err)
		}
		return nil
	}
	return kept.Secrets
}

// KeepSecrets writes the host's own copy of the secrets of the config file at
// configPath: s's, and nothing else -- a password changed or emptied in the
// settings is changed or gone here, with no older one left.  The daemon calls
// it at its start and after every change of its settings.
//
// The file is the daemon's user's alone (0600, as the key files beside it),
// replaced in one step, and not touched where nothing changed.  An install
// without the directory keeps none.
//
// While a field is left masked, what the copy has for it stays there; and a
// copy that cannot be read is not replaced, since the value may be in it.
func KeepSecrets(configPath string, s Settings) error {
	p := KeptSecretsPath(configPath)
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return err
	}
	want := keptSecrets{Config: abs, Secrets: s.secretValues()}
	left := s.MaskedLeft()
	was, err := readKeptSecrets(p)
	switch {
	case err == nil:
		for _, m := range left {
			if v := was.Secrets[m.Path]; v != "" {
				want.Secrets[m.Path] = v
			}
		}
		if was.Config == want.Config && maps.Equal(was.Secrets, want.Secrets) {
			return nil
		}
	case !errors.Is(err, fs.ErrNotExist) && len(left) > 0:
		return fmt.Errorf("left as it is, for %s is masked in %s and may be in it: %w", left[0].Path, configPath, err)
	}
	body, err := yaml.Marshal(want)
	if err != nil {
		return err
	}
	err = replaceFile(p, append([]byte(keptSecretsHeader), body...), nil)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // no such directory
	}
	return err
}
