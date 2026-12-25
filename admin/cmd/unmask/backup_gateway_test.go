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

// The certificates pasted under Settings > Gateway are in no other place: the
// config.yml that came back from a backup named files nobody had, and nginx
// does not start on such a configuration.
func TestBackupArchivesThePastedCertificates(t *testing.T) {
	ownBackupKeys(t)
	dir := t.TempDir()
	rendered := filepath.Join(dir, "nginx")
	if err := os.Mkdir(rendered, 0o750); err != nil {
		t.Fatal(err)
	}
	put := func(name string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(rendered, name)
		if err := os.WriteFile(p, []byte("made up: "+name), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	put("gateway.crt", 0o644) // pasted before a gateway had several
	put("gateway.key", 0o600)
	put("gateway-shop.crt", 0o644)
	put("gateway-shop.key", 0o600)
	put("gateway-half.key", 0o600)
	put("gateway-self.crt", 0o644)
	put("gateway-self.key", 0o600)
	put("http.inc", 0o640)
	path, said := backupOf(t, filepath.Join(dir, "config.yml"), `nginx: {output_dir: "`+rendered+`"}
gateway:
  hostnames: {mode: all}
  certificates:
    - {mode: upload, domains: old.example}
    - {id: shop, mode: upload, domains: shop.example www.shop.example}
    - {id: half, mode: upload, domains: half.example}
    - {id: self, mode: selfsigned, domains: self.example}
    - {id: own, mode: files, cert_path: /etc/ssl/own.pem, key_path: /etc/ssl/own.key, domains: own.example}
`)
	hdrs, bodies := tarHeaders(t, path)
	want := map[string]int64{
		"config.yml":        0o600,
		"nginx/gateway.crt": 0o644, "nginx/gateway.key": 0o600,
		"nginx/gateway-shop.crt": 0o644, "nginx/gateway-shop.key": 0o600,
		"nginx/gateway-half.key": 0o600,
	}
	all := strings.Join(said, "\n")
	for name, mode := range want {
		h := hdrs[name]
		if h == nil {
			t.Errorf("%s is not in the archive (it holds %v)", name, entriesOf(hdrs))
			continue
		}
		if h.Mode != mode {
			t.Errorf("%s has mode %o in the archive, want %o", name, h.Mode, mode)
		}
		if name == "config.yml" {
			continue
		}
		if h.Uid != os.Getuid() {
			t.Errorf("%s belongs to %d in the archive, want its owner, %d", name, h.Uid, os.Getuid())
		}
		if bodies[name] != "made up: "+filepath.Base(name) {
			t.Errorf("%s holds something else", name)
		}
		if !slices.ContainsFunc(said, func(l string) bool { return strings.HasPrefix(l, name+"  ") }) {
			t.Errorf("the run does not name %s:\n%s", name, all)
		}
	}
	if len(hdrs) != len(want) {
		t.Errorf("the archive holds %v", entriesOf(hdrs))
	}

	// The half that is missing: said, and the archive is made.
	missing := filepath.Join(rendered, "gateway-half.crt")
	if n := strings.Count(all, "WARNING"); n != 1 || !strings.Contains(all, "WARNING: "+missing+" is missing") || !strings.Contains(all, "half.example") {
		t.Errorf("%d warnings, want the one about %s:\n%s", n, missing, all)
	}
	for _, w := range []string{"nginx/", "Settings -> Gateway"} {
		if !strings.Contains(backupUsage, w) {
			t.Errorf("the usage does not name %q", w)
		}
	}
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
