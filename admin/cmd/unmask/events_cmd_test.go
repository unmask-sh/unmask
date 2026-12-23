package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// `events -since 0` reads everything there is: a pause after each batch held
// a busy site's tail back, further the longer it ran.
func TestEventsReadsWhatIsThereWithoutAPause(t *testing.T) {
	config, _ := migrateConfig(t, "")
	if _, err := captureStdout(t, func() error { return cmdMigrate([]string{"-config", config}) }); err != nil {
		t.Fatal(err)
	}
	s, err := loadSettings(config)
	if err != nil {
		t.Fatal(err)
	}
	d, err := openDB(s)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	const n = 650 // three batches and a part of one
	if _, err := d.Exec(`WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM k WHERE i < ?)
	                     INSERT INTO unmask_event (site, host, ip_address, user_agent, phase, date_created)
	                     SELECT 's','h',x'0a000001','x','serve',datetime('now') FROM k`, n); err != nil {
		t.Fatal(err)
	}
	// It tails on after the last one, so it is ended from here, well within
	// the pause that comes then.
	done := make(chan struct{})
	time.AfterFunc(3*time.Second, func() { close(done) })
	out, err := captureStdout(t, func() error {
		go func() { _ = cmdEvents([]string{"-config", config, "-since", "0", "-poll-ms", "60000"}) }()
		<-done
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out, " serve "); got != n {
		t.Errorf("%d of %d events printed before the first pause", got, n)
	}
}

// A reference is what the page shows, copied by hand: a phone writes its
// first letter large.
func TestEventsRefTakesCapitals(t *testing.T) {
	config, _ := migrateConfig(t, "")
	if _, err := captureStdout(t, func() error { return cmdMigrate([]string{"-config", config}) }); err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = null
	defer func() { os.Stderr = old; null.Close() }()
	if err := cmdEvents([]string{"-config", config, "-ref", "A1b2c3d4e5f60718"}); err != nil {
		t.Errorf("a capital letter: %v", err)
	}
	if err := cmdEvents([]string{"-config", config, "-ref", "a1b2c-3d4e5"}); err == nil || !strings.Contains(err.Error(), "16 digits") {
		t.Errorf("a reference of another form: %v", err)
	}
}

// What -dry-run prints is read, and pasted into questions.
func TestDryRunKeepsTheKeyToItself(t *testing.T) {
	config, _ := migrateConfig(t, "")
	out, err := captureStdout(t, func() error { return cmdRenderNginx([]string{"-config", config, "-dry-run"}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "0123456789abcdef0123456789abcdef") {
		t.Error("the key that signs the passes is in what -dry-run prints")
	}
	if !strings.Contains(out, `"(left out)";`) || !strings.Contains(out, "log_format unmask_minimal") {
		t.Error("the line of the key, or the rest of http.inc, is gone")
	}
}
