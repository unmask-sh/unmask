package moduletrial

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestNoteKeepsWhatPassed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plugin", ".module-tried")
	n := Note{Nginx: Version{1, 30, 10}, Module: Version{1, 30, 9}, Tried: time.Date(2027, 1, 20, 3, 4, 5, 0, time.UTC),
		Checks: 2529, NginxSum: strings.Repeat("a", 64), ModuleSum: strings.Repeat("b", 64)}
	if _, ok := ReadNote(path); ok {
		t.Fatal("a note where there is none")
	}
	if err := n.Write(path); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadNote(path)
	if !ok || got != n {
		t.Errorf("ReadNote = %+v, %v; want %+v", got, ok, n)
	}
	failed := n
	failed.Checks, failed.Failed = 0, "worker process 7 exited on signal 11"
	if err := failed.Write(path); err != nil {
		t.Fatal(err)
	}
	if got, ok := ReadNote(path); !ok || got != failed {
		t.Errorf("of one that failed: ReadNote = %+v, %v; want %+v", got, ok, failed)
	}
	// doctor reads it as the daemon's user.
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
	if !got.Of(n.NginxSum, n.ModuleSum) || got.Of(n.ModuleSum, n.ModuleSum) || got.Of(n.NginxSum, n.NginxSum) || (Note{}).Of("", "") {
		t.Error("Of: not the two files it is about, or others as well")
	}
}

// The directory is one the daemon's user can write to, and root writes the
// note: a link in its place is replaced, and what it leads to stays as it is.
func TestNoteIsNotWrittenThroughALink(t *testing.T) {
	dir := t.TempDir()
	target, path := filepath.Join(dir, "target"), filepath.Join(dir, "note")
	if err := os.WriteFile(target, []byte("as it was"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := (Note{Nginx: Version{1, 30, 10}, Module: Version{1, 30, 9}}).Write(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "as it was" {
		t.Errorf("the link's target now holds %q", b)
	}
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the note is %v, %v", fi.Mode(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "note.*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// Half a note, or one that something else wrote, is none: then the trial is
// made again.
func TestReadNoteRefusesHalfOfOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "note")
	whole := (Note{Nginx: Version{1, 30, 10}, Module: Version{1, 30, 9}, Tried: time.Unix(1, 0), Checks: 1, NginxSum: "a", ModuleSum: "b"}).text()
	lines := strings.SplitAfter(whole, "\n")
	for i := range lines {
		if strings.HasPrefix(lines[i], "checks") || lines[i] == "" {
			continue
		}
		part := strings.Join(append(append([]string{}, lines[:i]...), lines[i+1:]...), "")
		if err := os.WriteFile(path, []byte(part), 0o600); err != nil {
			t.Fatal(err)
		}
		if n, ok := ReadNote(path); ok {
			t.Errorf("without %q: %+v", lines[i], n)
		}
	}
}

// Root reads it, and what is in its place may be the daemon's user's.
func TestReadNoteWaitsForNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "note")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, ok := ReadNote(path); ok {
		t.Errorf("a pipe is a note: %+v", n)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Truncate(1 << 40); err != nil {
		t.Fatal(err)
	}
	if n, ok := ReadNote(path); ok {
		t.Errorf("a terabyte of nothing is a note: %+v", n)
	}
}
