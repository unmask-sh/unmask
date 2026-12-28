package moduletrial

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// noted writes the note of a trial that nginx and module, with its number in
// it, have passed.
func noted(t *testing.T, path, nginx, module string) Note {
	t.Helper()
	b, was, err := Renumbered(module, Version{1, 30, 10})
	if err != nil {
		t.Fatal(err)
	}
	sum, err := SumFile(nginx)
	if err != nil {
		t.Fatal(err)
	}
	n := Note{Nginx: Version{1, 30, 10}, Module: was, Tried: time.Unix(1798441347, 0).UTC(), Checks: 2529, NginxSum: sum, ModuleSum: Sum(b)}
	if err := n.Write(path); err != nil {
		t.Fatal(err)
	}
	return n
}

// A file is there after a trial that passed and at no other time, and the
// same two are not tried twice.
func TestAdoptMakesAFileOnlyForWhatPassed(t *testing.T) {
	nginx := stubNginx(t, "nginx/1.30.10")
	module := fakeModule(t, binary.LittleEndian, moduleSymbol, moduleHead(1030009))
	dir := t.TempDir()
	q := Request{Nginx: nginx, Module: module, Out: filepath.Join(dir, "new.so"), Note: filepath.Join(dir, "note")}

	_, _, err := Adopt(t.Context(), q)
	if err == nil || !strings.HasPrefix(err.Error(), "it does not like the module (tried ") {
		t.Fatalf("what nginx said, and nothing of the trial's own files: %v", err)
	}
	if _, err := os.Lstat(q.Out); !os.IsNotExist(err) || starts(nginx) != 1 {
		t.Fatalf("after a trial that failed: %v, nginx started %d times", err, starts(nginx))
	}
	// Asked again, it is tried again.
	if _, _, err := Adopt(t.Context(), q); err == nil || starts(nginx) != 2 {
		t.Errorf("the second time: %v, nginx started %d times", err, starts(nginx))
	}

	n := noted(t, q.Note, nginx, module)
	got, took, err := Adopt(t.Context(), q)
	if err != nil || got != n || took != 0 || starts(nginx) != 2 {
		t.Fatalf("one in the note: %+v in %s, %v, nginx started %d times", got, took, err, starts(nginx))
	}
	if v, err := ModuleVersion(q.Out); err != nil || v != n.Nginx {
		t.Errorf("the file is for nginx %s, %v", v, err)
	}
	// A name that is taken is not written to.
	if _, _, err := Adopt(t.Context(), q); err == nil {
		t.Error("a file that was there was written over")
	}

	// Another build of the same version is another nginx.
	if err := os.Remove(q.Out); err != nil {
		t.Fatal(err)
	}
	q.Nginx = stubNginx(t, "nginx/1.30.10 (another)")
	if _, _, err := Adopt(t.Context(), q); err == nil || starts(q.Nginx) != 1 {
		t.Errorf("another build with the note of the first: %v, started %d times", err, starts(q.Nginx))
	}
}

// The run that nginx waits for does not repeat a trial that failed, for a day.
func TestAdoptOnce(t *testing.T) {
	nginx := stubNginx(t, "nginx/1.30.10")
	dir := t.TempDir()
	q := Request{Nginx: nginx, Module: fakeModule(t, binary.LittleEndian, moduleSymbol, moduleHead(1030009)),
		Out: filepath.Join(dir, "new.so"), Note: filepath.Join(dir, "note"), Once: true}
	ask := func(what string, started int) string {
		t.Helper()
		_, _, err := Adopt(t.Context(), q)
		if err == nil || starts(nginx) != started {
			t.Fatalf("%s: %v, nginx started %d times, want %d", what, err, starts(nginx), started)
		}
		return err.Error()
	}
	first := ask("the first time", 1)
	if again := ask("the next start", 1); again != first {
		t.Errorf("%q the first time, and then %q", first, again)
	}
	n, ok := ReadNote(q.Note)
	if !ok || n.Failed != "it does not like the module" {
		t.Fatalf("the note: %+v, %v", n, ok)
	}
	aged := func(ago time.Duration) {
		t.Helper()
		n.Tried = time.Now().Add(-ago)
		if err := n.Write(q.Note); err != nil {
			t.Fatal(err)
		}
	}
	aged(23 * time.Hour)
	ask("a start on the same day", 1)
	aged(25 * time.Hour)
	ask("a start a day later", 2)
	aged(-time.Hour) // the clock was put back
	ask("a note of the future", 3)
	// Another module is another trial.
	q.Module = fakeModule(t, binary.LittleEndian, moduleSymbol, moduleHead(1030008))
	if n, _ := ReadNote(q.Note); n.Module != (Version{1, 30, 9}) {
		t.Fatalf("the note is of %s", n.Module)
	}
	b, err := os.ReadFile(q.Module)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(q.Module, append(b, "of another package"...), 0o600); err != nil {
		t.Fatal(err)
	}
	ask("with another module", 4)
}

// What kept a trial from being made may be gone at the next start of nginx.
func TestAdoptNotTried(t *testing.T) {
	nginx := stubNginx(t, "nginx/1.30.10")
	does(t, nginx, "not run")
	dir := t.TempDir()
	q := Request{Nginx: nginx, Module: fakeModule(t, binary.LittleEndian, moduleSymbol, moduleHead(1030009)),
		Out: filepath.Join(dir, "new.so"), Note: filepath.Join(dir, "note"), Once: true}
	if _, _, err := Adopt(t.Context(), q); err == nil || !strings.HasPrefix(err.Error(), "not tried: ") || starts(nginx) != 0 {
		t.Errorf("%v, started with the module %d times", err, starts(nginx))
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	does(t, nginx, "")
	if _, _, err := Adopt(t.Context(), q); err == nil || starts(nginx) != 1 {
		t.Errorf("the next start: %v, started with the module %d times", err, starts(nginx))
	}
}

// Nor does it speak against the module when somebody else ended its nginx: a
// panel's service script kills every nginx of the panel's before it starts one.
func TestAdoptStoppedFromOutside(t *testing.T) {
	nginx := stubNginx(t, "nginx/1.30.10")
	does(t, nginx, "hang")
	dir := t.TempDir()
	go func() {
		for starts(nginx) == 0 && t.Context().Err() == nil {
			time.Sleep(10 * time.Millisecond)
		}
		if pids := started(nginx); len(pids) == 1 {
			if pid, err := strconv.Atoi(pids[0]); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	}()
	_, _, err := Adopt(t.Context(), Request{Nginx: nginx, Module: fakeModule(t, binary.LittleEndian, moduleSymbol, moduleHead(1030009)),
		Out: filepath.Join(dir, "new.so"), Note: filepath.Join(dir, "note"), Once: true})
	if err == nil || err.Error() != "not tried: nginx was stopped from outside" {
		t.Errorf("%v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A trial that was cut off has found nothing out, and nothing is noted.
func TestAdoptCutOff(t *testing.T) {
	nginx := stubNginx(t, "nginx/1.30.10")
	does(t, nginx, "hang")
	dir := t.TempDir()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go func() {
		for starts(nginx) == 0 && ctx.Err() == nil {
			time.Sleep(10 * time.Millisecond)
		}
		stop()
	}()
	_, _, err := Adopt(ctx, Request{Nginx: nginx, Module: fakeModule(t, binary.LittleEndian, moduleSymbol, moduleHead(1030009)),
		Out: filepath.Join(dir, "new.so"), Note: filepath.Join(dir, "note")})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// Of a file that is in place already nothing is made and nothing started: it
// is the module that was tried, or it is not.
func TestAdoptOfAFileInPlace(t *testing.T) {
	nginx := stubNginx(t, "nginx/1.30.10")
	module := fakeModule(t, binary.LittleEndian, moduleSymbol, moduleHead(1030009))
	dir := t.TempDir()
	placed, note := filepath.Join(dir, "placed.so"), filepath.Join(dir, "note")
	ask := func() (Note, error) {
		n, took, err := Adopt(t.Context(), Request{Nginx: nginx, Module: module, Placed: placed, Note: note})
		if took != 0 || starts(nginx) != 0 {
			t.Errorf("nginx was started for it (%s)", took)
		}
		return n, err
	}
	if _, err := ask(); err == nil {
		t.Error("a file that is not there is the module that was tried")
	}
	if _, err := renumber(module, placed, Version{1, 30, 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := ask(); err == nil || !strings.Contains(err.Error(), "has not been tried") {
		t.Errorf("without a note: %v", err)
	}
	n := noted(t, note, nginx, module)
	if got, err := ask(); err != nil || got != n {
		t.Errorf("with one: %+v, %v", got, err)
	}
	// The note says what it said, and the file is another one.
	if err := os.WriteFile(placed, []byte("something else"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ask(); err == nil || !strings.Contains(err.Error(), "is another module") {
		t.Errorf("another file in its place: %v", err)
	}
	// The directory may be the daemon's user's: a file without end, or a pipe
	// nobody writes to, does not hold up the start of nginx.
	if err := os.Truncate(placed, 1<<40); err != nil {
		t.Fatal(err)
	}
	if _, err := ask(); err == nil || !strings.Contains(err.Error(), "is another module") {
		t.Errorf("a file of a terabyte: %v", err)
	}
	if err := os.Remove(placed); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(placed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ask(); err == nil || !strings.Contains(err.Error(), "is no file") {
		t.Errorf("a pipe: %v", err)
	}
	// One that failed is not the module that was tried.
	if err := os.Remove(placed); err != nil {
		t.Fatal(err)
	}
	if _, err := renumber(module, placed, Version{1, 30, 10}); err != nil {
		t.Fatal(err)
	}
	n.Failed = "it answered wrongly"
	if err := n.Write(note); err != nil {
		t.Fatal(err)
	}
	if _, err := ask(); err == nil || !strings.Contains(err.Error(), "has not been tried") {
		t.Errorf("one that failed: %v", err)
	}
}

// Not every pair is worth a trial.
func TestAdoptRefusesWithoutATrial(t *testing.T) {
	for _, c := range []struct {
		name, nginx string
		module      uint64
		want        string
	}{
		{"another branch", "nginx/1.32.0", 1030009, "1.32.0 is no later patch release of it"},
		{"an earlier release", "nginx/1.30.8", 1030009, "1.30.8 is no later patch release of it"},
		{"the same release", "nginx/1.30.9", 1030009, "1.30.9 is no later patch release of it"},
		{"a fork", "openresty/1.30.10.1", 1030009, "a fork of nginx"},
	} {
		nginx := stubNginx(t, c.nginx)
		out := filepath.Join(t.TempDir(), "new.so")
		_, _, err := Adopt(t.Context(), Request{Nginx: nginx, Module: fakeModule(t, binary.LittleEndian, moduleSymbol, moduleHead(c.module)), Out: out})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) || starts(nginx) != 0 {
			t.Errorf("%s: a file was made (%v), or nginx started %d times", c.name, err, starts(nginx))
		}
	}
}
