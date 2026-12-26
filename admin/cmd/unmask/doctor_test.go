package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// captureChecks: simple helper-set collector so the table tests below can
// observe what doctor's helpers emit without printing to stdout.
type checks struct {
	ok, warn, err []string
}

func newCaptures() (*checks, func(t, m string), func(t, m string), func(t, m string)) {
	c := &checks{}
	add := func(slice *[]string) func(t, m string) {
		return func(t, m string) {
			*slice = append(*slice, t+" | "+m)
		}
	}
	return c, add(&c.ok), add(&c.warn), add(&c.err)
}

// TestCheckMMDBPath covers the three significant outcomes:
//  1. file missing  -> WARN with install-ipgeo hint
//  2. file present + not an mmdb -> ERR
//  3. empty path -> no-op (caller filters)
func TestCheckMMDBPath(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		expect string // "ok" / "warn" / "err" / "none"
		match  string // substring required in the emitted line
	}{
		{"empty path skipped", "", "none", ""},
		{"missing file WARN", "/nonexistent/path/missing.mmdb", "warn", "install-ipgeo"},
		{"non-mmdb file ERR", "/etc/passwd", "err", "not a valid mmdb"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cap, addOK, addWarn, addErr := newCaptures()
			checkMMDBPath("test", c.path, addOK, addWarn, addErr)
			switch c.expect {
			case "ok":
				if len(cap.ok) != 1 {
					t.Fatalf("expected 1 OK, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
				}
				if !strings.Contains(cap.ok[0], c.match) {
					t.Errorf("OK line %q does not contain %q", cap.ok[0], c.match)
				}
			case "warn":
				if len(cap.warn) != 1 {
					t.Fatalf("expected 1 WARN, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
				}
				if !strings.Contains(cap.warn[0], c.match) {
					t.Errorf("WARN line %q does not contain %q", cap.warn[0], c.match)
				}
			case "err":
				if len(cap.err) != 1 {
					t.Fatalf("expected 1 ERR, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
				}
				if !strings.Contains(cap.err[0], c.match) {
					t.Errorf("ERR line %q does not contain %q", cap.err[0], c.match)
				}
			case "none":
				if len(cap.ok)+len(cap.warn)+len(cap.err) != 0 {
					t.Fatalf("expected no output, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
				}
			}
		})
	}
}

// TestCheckAdminBind: loopback / unix binds are OK; wildcard or routable
// binds WARN (the admin API is cleartext HTTP); a path that does not say it is
// a socket is what the daemon cannot start with.
func TestCheckAdminBind(t *testing.T) {
	cases := []struct {
		bind   string
		expect string // "ok" / "warn" / "err"
	}{
		{"127.0.0.1:9477", "ok"},
		{"127.0.0.1", "ok"},
		{"::1", "ok"},
		{"[::1]", "ok"}, // the same address, in brackets
		{"localhost:9477", "ok"},
		{"unix:/run/unmask/http.sock", "ok"},
		{"/run/unmask/http.sock", "err"},
		{"", "warn"}, // written out empty: every interface (absent is the loopback default)
		{"0.0.0.0:9477", "warn"},
		{"0.0.0.0", "warn"},
		{"::", "warn"},
		{"[::]", "warn"},
		{"10.0.0.5:9477", "warn"},
		{"192.168.1.10", "warn"},
	}
	for _, c := range cases {
		t.Run(c.bind, func(t *testing.T) {
			cap, addOK, addWarn, addErr := newCaptures()
			checkAdminBind(settings.Settings{Server: settings.Server{Bind: c.bind}}, addOK, addWarn, addErr)
			got := map[string][]string{"ok": cap.ok, "warn": cap.warn, "err": cap.err}
			if len(got[c.expect]) != 1 || len(cap.ok)+len(cap.warn)+len(cap.err) != 1 {
				t.Fatalf("bind %q: expected one line, %s, got ok=%v warn=%v err=%v", c.bind, c.expect, cap.ok, cap.warn, cap.err)
			}
		})
	}
}

// TestCheckRealIPReminder: without a database to read the events from, the
// check is the reminder it used to be, and only when a trusted LB is set
// (with events it judges: doctor_realip_test.go).
func TestCheckRealIPReminder(t *testing.T) {
	t.Run("no LB -> silent", func(t *testing.T) {
		cap, addOK, addWarn, addErr := newCaptures()
		checkRealIP(nil, settings.Settings{}, addOK, addWarn, addErr)
		if len(cap.warn)+len(cap.ok) != 0 {
			t.Errorf("expected silent, got %v %v", cap.ok, cap.warn)
		}
	})
	t.Run("preset LB -> WARN", func(t *testing.T) {
		cap, addOK, addWarn, addErr := newCaptures()
		checkRealIP(nil, settings.Settings{Nginx: settings.Nginx{TrustedLBPresets: []string{"gcp"}}}, addOK, addWarn, addErr)
		if len(cap.warn) != 1 || !strings.Contains(cap.warn[0], "real_ip_header") {
			t.Errorf("expected 1 WARN mentioning real_ip_header, got %v", cap.warn)
		}
	})
}

// TestCheckBVSecretSync: rendered http.inc matching the config is OK; a stale
// (mismatched) secret WARNs; a missing http.inc or empty config secret is
// silent (nothing to compare).
func TestCheckBVSecretSync(t *testing.T) {
	dir := t.TempDir()
	writeHTTPInc := func(body string) {
		if err := os.WriteFile(filepath.Join(dir, "http.inc"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(secret, outDir string) settings.Settings {
		var s settings.Settings
		s.Secret.BVSecret = secret
		s.Nginx.OutputDir = outDir
		return s
	}

	t.Run("match -> OK", func(t *testing.T) {
		writeHTTPInc(`unmask_bv_secret "samesecret";`)
		cap, addOK, addWarn, _ := newCaptures()
		checkBVSecretSync(mk("samesecret", dir), addOK, addWarn)
		if len(cap.ok) != 1 || len(cap.warn) != 0 {
			t.Fatalf("expected 1 OK / 0 WARN, got ok=%v warn=%v", cap.ok, cap.warn)
		}
	})
	t.Run("mismatch -> WARN", func(t *testing.T) {
		writeHTTPInc(`unmask_bv_secret "oldsecret";`)
		cap, addOK, addWarn, _ := newCaptures()
		checkBVSecretSync(mk("newsecret", dir), addOK, addWarn)
		if len(cap.warn) != 1 || len(cap.ok) != 0 {
			t.Fatalf("expected 1 WARN / 0 OK, got ok=%v warn=%v", cap.ok, cap.warn)
		}
		if !strings.Contains(cap.warn[0], "stale") {
			t.Errorf("WARN should mention 'stale', got %q", cap.warn[0])
		}
	})
	t.Run("no http.inc -> silent", func(t *testing.T) {
		cap, addOK, addWarn, _ := newCaptures()
		checkBVSecretSync(mk("x", t.TempDir()), addOK, addWarn)
		if len(cap.ok)+len(cap.warn) != 0 {
			t.Errorf("expected silent (no http.inc), got ok=%v warn=%v", cap.ok, cap.warn)
		}
	})
	t.Run("empty config secret -> silent", func(t *testing.T) {
		writeHTTPInc(`unmask_bv_secret "x";`)
		cap, addOK, addWarn, _ := newCaptures()
		checkBVSecretSync(mk("", dir), addOK, addWarn)
		if len(cap.ok)+len(cap.warn) != 0 {
			t.Errorf("expected silent (empty config secret), got ok=%v warn=%v", cap.ok, cap.warn)
		}
	})
}

// TestCheckGeoRules covers:
//  1. empty rules list -> no-op
//  2. all valid country codes -> OK with count
//  3. mixed valid + unknown -> WARN with the unknown ones listed
func TestCheckGeoRules(t *testing.T) {
	mk := func(rules ...settings.GeoRule) settings.Settings {
		return settings.Settings{Nginx: settings.Nginx{Geo: settings.GeoConfig{Rules: rules}}}
	}

	t.Run("empty list silent", func(t *testing.T) {
		cap, addOK, addWarn, _ := newCaptures()
		checkGeoRules(mk(), addOK, addWarn)
		if len(cap.ok)+len(cap.warn) != 0 {
			t.Errorf("expected silent, got ok=%v warn=%v", cap.ok, cap.warn)
		}
	})

	t.Run("all valid codes -> OK", func(t *testing.T) {
		cap, addOK, addWarn, _ := newCaptures()
		checkGeoRules(mk(
			settings.GeoRule{Country: "JP"},
			settings.GeoRule{Country: "US"},
			settings.GeoRule{Country: "DE"},
		), addOK, addWarn)
		if len(cap.warn) != 0 {
			t.Errorf("expected no WARN, got %v", cap.warn)
		}
		if len(cap.ok) != 1 || !strings.Contains(cap.ok[0], "3 rule(s)") {
			t.Errorf("expected 1 OK with 3 rules, got %v", cap.ok)
		}
	})

	t.Run("typo'd code -> WARN", func(t *testing.T) {
		cap, addOK, addWarn, _ := newCaptures()
		checkGeoRules(mk(
			settings.GeoRule{Country: "JP"},
			settings.GeoRule{Country: "JA"}, // typo for JP
			settings.GeoRule{Country: "ZZ"}, // not assigned
		), addOK, addWarn)
		if len(cap.ok) != 0 {
			t.Errorf("expected no OK, got %v", cap.ok)
		}
		if len(cap.warn) != 1 {
			t.Fatalf("expected 1 WARN, got %v", cap.warn)
		}
		if !strings.Contains(cap.warn[0], "JA") || !strings.Contains(cap.warn[0], "ZZ") {
			t.Errorf("WARN should list both bad codes, got %q", cap.warn[0])
		}
	})
}

// TestCheckBVSecret: a key left out of config.yml is no fault while the
// daemon and render-nginx share the one kept beside the runtime state, and an
// error where they cannot; a sample value is an error.  Each error says how to
// set the key in the file that is there and what to run after it, and none
// sends the operator to config-init, whose file has none of their settings.
func TestCheckBVSecret(t *testing.T) {
	const good = "0123456789abcdef0123456789abcdef"
	for _, c := range []struct {
		name, inFile, kept, loaded string // the key in config.yml, in the sidecar, and in use
		level                      string
	}{
		{"set", good, "", good, "ok"},
		{"left out, kept beside the state", "", good, good, "ok"},
		{"left out, nothing kept", "", "", good, "err"},
		{"left out, another key kept", "", "fedcba9876543210fedcba9876543210", good, "err"},
		{"a sample value", "change_me", "", "change_me", "err"},
		{"short", "0123456789", "", "0123456789", "warn"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath, sidecar := filepath.Join(dir, "config.yml"), filepath.Join(dir, "bv_secret")
			if err := os.WriteFile(cfgPath, []byte("secret:\n  bv_secret: \""+c.inFile+"\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if c.kept != "" {
				if err := os.WriteFile(sidecar, []byte(c.kept+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var s settings.Settings
			s.Secret.BVSecret = c.loaded
			cap, addOK, addWarn, addErr := newCaptures()
			checkBVSecret(s, cfgPath, sidecar, addOK, addWarn, addErr)
			got := map[string][]string{"ok": cap.ok, "warn": cap.warn, "err": cap.err}
			if len(cap.ok)+len(cap.warn)+len(cap.err) != 1 || len(got[c.level]) != 1 {
				t.Fatalf("want one %s, got ok=%v warn=%v err=%v", c.level, cap.ok, cap.warn, cap.err)
			}
			msg := got[c.level][0]
			if strings.Contains(msg, "config-init") {
				t.Errorf("the advice is config-init: %s", msg)
			}
			if c.level == "err" {
				for _, want := range []string{"secret.bv_secret in " + cfgPath, "openssl rand -hex 24", "`unmask render-nginx` and reload nginx"} {
					if !strings.Contains(msg, want) {
						t.Errorf("the advice lacks %q: %s", want, msg)
					}
				}
			}
		})
	}
}

// TestCheckAdminSecretNotRendered: the admin key in a rendered file is an
// ERR; absent from every rendered file it is OK and the OK says where the
// key lives (config.yml here); an empty key is silent (nothing to look for).
func TestCheckAdminSecretNotRendered(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(cfgPath, []byte("secret:\n  bv_secret: bvkey\n  admin_secret: the-admin-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mk := func(secret string) settings.Settings {
		var s settings.Settings
		s.Secret.AdminSecret = secret
		s.Nginx.OutputDir = dir
		return s
	}

	t.Run("absent -> OK", func(t *testing.T) {
		write("http.inc", `unmask_bv_secret "bvkey";`)
		write("server.inc", "set $unmask_orig_path \"\";\n")
		cap, addOK, addWarn, addErr := newCaptures()
		checkAdminSecretNotRendered(mk("the-admin-key"), cfgPath, addOK, addWarn, addErr)
		if len(cap.ok) != 1 || len(cap.warn)+len(cap.err) != 0 {
			t.Fatalf("expected 1 OK, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
		}
		if !strings.Contains(cap.ok[0], "config.yml") || !strings.Contains(cap.ok[0], "2 rendered") {
			t.Errorf("OK should name config.yml and the 2 files read, got %q", cap.ok[0])
		}
	})
	t.Run("rendered -> ERR", func(t *testing.T) {
		write("http.inc", "unmask_bv_secret \"bvkey\";\nmap \"\" $x { default \"the-admin-key\"; }\n")
		cap, addOK, addWarn, addErr := newCaptures()
		checkAdminSecretNotRendered(mk("the-admin-key"), cfgPath, addOK, addWarn, addErr)
		if len(cap.err) != 1 || len(cap.ok)+len(cap.warn) != 0 {
			t.Fatalf("expected 1 ERR, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
		}
		if !strings.Contains(cap.err[0], filepath.Join(dir, "http.inc")) {
			t.Errorf("ERR should name the file, got %q", cap.err[0])
		}
	})
	// The container's own: /etc/unmask holds config.yml and the includes.
	t.Run("config.yml in the render directory -> OK, a copy others can read -> ERR", func(t *testing.T) {
		write("http.inc", `unmask_bv_secret "bvkey";`)
		body, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		own := filepath.Join(dir, "config.yml")
		write("config.yml", string(body))
		cap, addOK, addWarn, addErr := newCaptures()
		checkAdminSecretNotRendered(mk("the-admin-key"), own, addOK, addWarn, addErr)
		if len(cap.ok) != 1 || len(cap.warn)+len(cap.err) != 0 || !strings.Contains(cap.ok[0], "2 rendered") {
			t.Errorf("want 1 OK over the 2 rendered files, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
		}
		write("config.yml.bak", string(body))
		cap, addOK, addWarn, addErr = newCaptures()
		checkAdminSecretNotRendered(mk("the-admin-key"), own, addOK, addWarn, addErr)
		if len(cap.err) != 1 || !strings.Contains(cap.err[0], own+".bak") {
			t.Errorf("want 1 ERR naming the copy, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
		}
		// The group is enough: nginx's worker may be in it.
		for _, c := range []struct {
			mode os.FileMode
			errs int
		}{{0o640, 1}, {0o600, 0}, {0o400, 0}} {
			if err := os.Chmod(own+".bak", c.mode); err != nil {
				t.Fatal(err)
			}
			cap, addOK, addWarn, addErr = newCaptures()
			checkAdminSecretNotRendered(mk("the-admin-key"), own, addOK, addWarn, addErr)
			if len(cap.err) != c.errs || len(cap.ok) != 1-c.errs || len(cap.warn) != 0 {
				t.Errorf("a copy of mode %#o: want %d ERR, got ok=%v warn=%v err=%v", c.mode, c.errs, cap.ok, cap.warn, cap.err)
			}
		}
		// A rendered file is read whatever its mode.
		write("http.inc", "map \"\" $x { default \"the-admin-key\"; }\n")
		if err := os.Chmod(filepath.Join(dir, "http.inc"), 0o600); err != nil {
			t.Fatal(err)
		}
		cap, addOK, addWarn, addErr = newCaptures()
		checkAdminSecretNotRendered(mk("the-admin-key"), own, addOK, addWarn, addErr)
		if len(cap.err) != 1 || !strings.Contains(cap.err[0], "http.inc") {
			t.Errorf("want 1 ERR naming http.inc, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
		}
	})
	t.Run("empty key -> silent", func(t *testing.T) {
		cap, addOK, addWarn, addErr := newCaptures()
		checkAdminSecretNotRendered(mk(""), cfgPath, addOK, addWarn, addErr)
		if len(cap.ok)+len(cap.warn)+len(cap.err) != 0 {
			t.Errorf("expected silent, got ok=%v warn=%v err=%v", cap.ok, cap.warn, cap.err)
		}
	})
}
