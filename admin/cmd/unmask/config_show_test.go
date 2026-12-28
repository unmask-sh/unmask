package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// `unmask config-show` prints the settings and none of the secrets, reads the
// words before and after a flag, and leaves the host as it is.
func TestConfigShowPrintsNoSecret(t *testing.T) {
	config, database := migrateConfig(t, "")
	body, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, "smtp:\n  host: mail.example.com\n  password: hunter2 # was hunter1\nai_advisor:\n  api_key: sk-hunter2\n"...)
	if err := os.WriteFile(config, body, 0o600); err != nil {
		t.Fatal(err)
	}
	show := func(args ...string) string {
		t.Helper()
		out, err := captureStdout(t, func() error { return cmdConfigShow(args) })
		if err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		return out
	}
	all := show("-config", config)
	for _, want := range []string{"sqlite_path: " + database, "bv_secret: '***REDACTED***'", "host: mail.example.com", "password: '***REDACTED***'", "api_key: '***REDACTED***'"} {
		if !strings.Contains(all, want) {
			t.Errorf("the settings lack %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "hunter") || strings.Contains(all, "0123456789abcdef") {
		t.Errorf("a secret is shown:\n%s", all)
	}
	want := "smtp:\n    host: mail.example.com\n    password: '***REDACTED***'\n"
	for _, args := range [][]string{{"-config", config, "smtp.host", "smtp.password"}, {"smtp.password", "-config", config, "smtp.host"}} {
		if got := show(args...); got != want {
			t.Errorf("%q prints\n%s\nwant\n%s", args, got, want)
		}
	}
	if got := show("-config", config, "nginx.custom_rules"); got != "" {
		t.Errorf("a setting without a value prints %q", got)
	}
	var usage usageError
	if out, err := captureStdout(t, func() error { return cmdConfigShow([]string{"-config", config, "smpt"}) }); !errors.As(err, &usage) || !strings.Contains(err.Error(), `no setting "smpt": the sections are `) || out != "" {
		t.Errorf("a word that is no setting: %v (%q)", err, out)
	}
	if _, err := captureStdout(t, func() error { return cmdConfigShow([]string{"-config", config + ".gone"}) }); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("a file that is not there: %v", err)
	}
	if after, err := os.ReadFile(config); err != nil || string(after) != string(body) {
		t.Errorf("the file was changed (%v)", err)
	}
	if _, err := os.Stat(database); err == nil {
		t.Error("the database was created")
	}
}
