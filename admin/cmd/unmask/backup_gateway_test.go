package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// tarHeaders returns the archive's entries as they would be unpacked.
func tarHeaders(t *testing.T, path string) (hdrs map[string]*tar.Header, bodies map[string]string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	hdrs, bodies = map[string]*tar.Header{}, map[string]string{}
	for tr := tar.NewReader(gz); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return hdrs, bodies
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		hdrs[hdr.Name], bodies[hdr.Name] = hdr, string(body)
	}
}

// backupOf runs a backup of a MariaDB install, whose archive holds the files
// alone, with more in its config.yml.
func backupOf(t *testing.T, config, more string) (path string, said []string) {
	t.Helper()
	body := "db:\n  driver: mariadb\n  mariadb: {host: db.example, port: 3306, password: made-up-db}\n" +
		"secret: {bv_secret: 0123456789abcdef0123456789abcdef, admin_secret: a123456789abcdef}\n" + more
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	path, err := runBackup(context.Background(), config, filepath.Join(filepath.Dir(config), "out"), false, time.Now(),
		func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })
	if err != nil {
		t.Fatal(err)
	}
	return path, said
}

func entriesOf(m map[string]*tar.Header) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// A backup made while config.yml still has the masks of an exported settings
// file holds this host's own values as well: the file has none of them.
func TestBackupOfAMaskedConfigHoldsTheValues(t *testing.T) {
	ownBackupKeys(t)
	t.Cleanup(settings.SetKeptSecretsDirForTests(t.TempDir()))
	config := filepath.Join(t.TempDir(), "config.yml")
	host, err := settings.LoadFromYAML("smtp: {host: smtp.example.com, username: mailer, password: made-up-smtp}\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := settings.KeepSecrets(config, host); err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(settings.KeptSecretsPath(config))

	path, _ := backupOf(t, config, "smtp: {host: smtp.example.com, username: mailer, password: made-up-smtp}\n")
	if hdrs, _ := tarHeaders(t, path); hdrs[name] != nil {
		t.Error("the copy is in the archive beside a config.yml that has every value")
	}
	if err := os.RemoveAll(filepath.Join(filepath.Dir(config), "out")); err != nil {
		t.Fatal(err)
	}
	path, said := backupOf(t, config, "smtp: {host: smtp.example.com, username: mailer, password: '"+host.WithSecretsRedacted().SMTP.Password+"'}\n")
	hdrs, bodies := tarHeaders(t, path)
	if hdrs[name] == nil || hdrs[name].Mode != 0o600 || !strings.Contains(bodies[name], "made-up-smtp") {
		t.Errorf("the archive holds %v, without this host's own copy of what config.yml has masked", entriesOf(hdrs))
	}
	if all := strings.Join(said, "\n"); !strings.Contains(all, name) || strings.Contains(all, "made-up") {
		t.Errorf("the run says:\n%s", all)
	}
	if !strings.Contains(backupUsage, "config_secrets") {
		t.Error("the restore steps do not name the copy")
	}
}
