package nginxconf

import (
	"os"
	"path/filepath"
	"testing"
)

// A render into the configuration's own directory that cannot write the
// bypass list says so (LastBypassWriteFault), and stops saying so once the
// file holds what it would have written -- whoever wrote it -- or a render
// writes it.  A preview's list is no business of the bar.
func TestBypassWriteFaultIsRecordedAndCleared(t *testing.T) {
	s, outDir, banDir := bypassRenderSettings(t)
	path := filepath.Join(banDir, BypassRuntimeFile)
	// A directory where the list goes: the rename into place fails, as a
	// full disk or a read-only file system would make it.
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A process that does not keep the outcome records nothing.
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatalf("the render failed with the list: %v", err)
	}
	if f := LastBypassWriteFault(); f != nil {
		t.Fatalf("recorded without KeepBypassWriteOutcome: %+v", f)
	}
	// The daemon keeps it.
	KeepBypassWriteOutcome()
	t.Cleanup(func() {
		bypassWrite.mu.Lock()
		bypassWrite.keep, bypassWrite.fault = false, nil
		bypassWrite.mu.Unlock()
	})
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatalf("the render failed with the list: %v", err)
	}
	f := LastBypassWriteFault()
	if f == nil || f.Path != path || f.Err == "" || f.At.IsZero() {
		t.Fatalf("fault = %+v, want one for %s", f, path)
	}

	// The file comes to hold what the render meant to write (another
	// process wrote it -- what a preview of the same configuration writes
	// beside its own files): nothing to say.  The preview records nothing.
	preview := t.TempDir()
	if err := Render(s, preview, "test"); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(preview, BypassRuntimeFile))
	if err != nil {
		t.Fatal(err)
	}
	if LastBypassWriteFault() == nil {
		t.Fatal("a preview cleared the fault")
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, want, 0o644); err != nil {
		t.Fatal(err)
	}
	if f := LastBypassWriteFault(); f != nil {
		t.Errorf("fault %+v stands with the file written", f)
	}
	// Something else in it, and the fault stands again.
	if err := os.WriteFile(path, []byte("# old\n198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if LastBypassWriteFault() == nil {
		t.Error("an old list reads as written")
	}
	// No list at all: the module takes the geo in http.inc, which the
	// render wrote, and no older list is in force.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if f := LastBypassWriteFault(); f != nil {
		t.Errorf("fault %+v stands with no list for the module to read", f)
	}
	if err := os.WriteFile(path, []byte("# old\n198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A render that writes it clears the fault.
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	if f := LastBypassWriteFault(); f != nil {
		t.Errorf("fault %+v stands after a render wrote the list", f)
	}

	// A preview that cannot write its own list records nothing.
	preview = t.TempDir()
	if err := os.MkdirAll(filepath.Join(preview, BypassRuntimeFile, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Render(s, preview, "test"); err != nil {
		t.Fatal(err)
	}
	if f := LastBypassWriteFault(); f != nil {
		t.Errorf("a preview's list recorded a fault: %+v", f)
	}
}
