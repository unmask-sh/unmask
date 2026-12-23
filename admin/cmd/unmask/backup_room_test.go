package main

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

func migratedConfig(t *testing.T) string {
	t.Helper()
	config, _ := migrateConfig(t, "")
	if _, err := captureStdout(t, func() error { return cmdMigrate([]string{"-config", config}) }); err != nil {
		t.Fatal(err)
	}
	return config
}

// The copy of the database went to a disk without room for it: it filled the
// disk, for the daemon and nginx's logs as well, and then failed.
func TestBackupLooksAtTheFreeSpaceFirst(t *testing.T) {
	config := migratedConfig(t)
	t.Cleanup(func(f func(string) (int64, error)) func() { return func() { backupDirFree = f } }(backupDirFree))
	out := t.TempDir()
	run := func(skip bool) error {
		_, err := runBackup(context.Background(), config, out, skip, time.Now(), func(string, ...any) {})
		return err
	}
	backupDirFree = func(dir string) (int64, error) {
		if dir != out {
			t.Errorf("asked for the space in %s, not %s", dir, out)
		}
		return 1 << 10, nil
	}
	err := run(false)
	if err == nil || !strings.Contains(err.Error(), "-out") || !strings.Contains(err.Error(), "-skip-space-check") {
		t.Errorf("1 KB free: %v", err)
	}
	if left, _ := os.ReadDir(out); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if err := run(true); err != nil {
		t.Errorf("-skip-space-check: %v", err)
	}
	backupDirFree = func(string) (int64, error) { return 1 << 40, nil }
	if err := run(false); err != nil {
		t.Errorf("1 TB free: %v", err)
	}
}

// Root started it, and it does not run as root: "permission denied" on root's
// own directory says nothing of that.
func TestBackupNamesTheUserWhoCannotWrite(t *testing.T) {
	t.Cleanup(func(was string) func() { return func() { droppedFromRoot = was } }(droppedFromRoot))
	droppedFromRoot = "unmask"
	err := notWritable("/backup/unmask", &fs.PathError{Op: "mkdir", Path: "/backup/unmask/x", Err: fs.ErrPermission})
	if !strings.Contains(err.Error(), "`sudo install -d -m 0700 -o unmask /backup/unmask`") {
		t.Errorf("no way out: %v", err)
	}
	full := &fs.PathError{Op: "mkdir", Path: "/backup/unmask/x", Err: fs.ErrExist}
	if got := notWritable("/backup/unmask", full); got != error(full) {
		t.Errorf("another error: %v", got)
	}
}

// A config.yml without the keys leaves them to two files, and an install put
// back without those is not the same one: new keys, every pass refused.
func TestBackupTakesTheKeysConfigLeavesOut(t *testing.T) {
	config := migratedConfig(t) // has a bv_secret, and no admin_secret
	s, err := loadSettings(config)
	if err != nil {
		t.Fatal(err)
	}
	bv, admin := ownBackupKeys(t)
	for p, key := range map[string]string{bv: "left from an earlier install", admin: s.Secret.AdminSecret} {
		if err := os.WriteFile(p, []byte(key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path, err := runBackup(context.Background(), config, t.TempDir(), false, time.Now(), func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	got := readTarGz(t, path)
	if string(got["admin_secret"]) != s.Secret.AdminSecret+"\n" {
		t.Errorf("the admin's key is not in the archive: %v", keysOf(got))
	}
	if _, ok := got["bv_secret"]; ok {
		t.Error("a key nothing uses is in the archive")
	}
}
