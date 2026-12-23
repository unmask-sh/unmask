package handlers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// The module is taken out while a compaction, or a schema update, holds the
// database's writes: the row that says protection is off is written when the
// hold is over, as every other alert's is.  It was tried once, and the list
// never said it.
func TestTheFailsafeRowOutlivesAHold(t *testing.T) {
	dir := t.TempDir()
	h := failsafeHandler(t, dir)
	ctx := t.Context()
	h.failsafeTick(ctx) // a healthy install, seen once

	h.DB.HoldWritesForVacuum(true)
	if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker),
		[]byte("reason: no bundled module for host nginx 1.99.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.failsafeTick(ctx)
	h.DB.HoldWritesForVacuum(false)
	h.Notices.RetryHeld()
	h.failsafeTick(ctx)
	if rows := failsafeRows(t, h); len(rows) != 1 {
		t.Errorf("the module is out and the hold is over: the list has %d row(s) of it, want 1", len(rows))
	}
}
