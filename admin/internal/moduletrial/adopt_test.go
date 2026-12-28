package moduletrial

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stubNginx names a version, as nginx -V does, and refuses to start: what a
// trial makes of it is seen without an nginx.
func stubNginx(t *testing.T, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nginx")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = -V ]; then
    echo "nginx version: %s" >&2
    echo "configure arguments: --with-compat --with-http_realip_module" >&2
    exit 0
fi
echo started >> "$0.starts"
echo "nginx: [emerg] it does not like the module in $PWD/nginx.conf:1" >&2
exit 1
`, version)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { //nolint:gosec // a program
		t.Fatal(err)
	}
	return path
}

func starts(nginx string) int {
	b, _ := os.ReadFile(nginx + ".starts")
	return strings.Count(string(b), "started")
}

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
	if err == nil || err.Error() != "it does not like the module" {
		t.Fatalf("what nginx said, and nothing of the trial's own files: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 || starts(nginx) != 1 {
		t.Fatalf("after a trial that failed: %v, nginx started %d times", left, starts(nginx))
	}
	// A failure is not remembered.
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
