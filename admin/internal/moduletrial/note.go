package moduletrial

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// NotePath is where place-module.sh has a trial that passed noted: for the
// next start of the same nginx, which then needs no other, and for doctor,
// which says from it which module this nginx runs.  A variable so a test can
// point it elsewhere.
var NotePath = "/var/lib/unmask/plugin/.module-tried"

// Note is a trial that passed.
type Note struct {
	Nginx  Version // the nginx it was
	Module Version // the one the module was built for
	Tried  time.Time
	Checks int
	// The SHA-256 of the two files, in hex: the nginx binary, and the module
	// with this nginx's number in it.
	NginxSum, ModuleSum string
}

// Of reports whether n is about these two files.
func (n Note) Of(nginxSum, moduleSum string) bool {
	return nginxSum != "" && moduleSum != "" && n.NginxSum == nginxSum && n.ModuleSum == moduleSum
}

// Sum is the SHA-256 of b, and SumFile that of a file, as a Note has them.
func Sum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func SumFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (n Note) text() string {
	return fmt.Sprintf("nginx: %s\nmodule: %s\ntried: %s\nchecks: %d\nnginx-sha256: %s\nmodule-sha256: %s\n",
		n.Nginx, n.Module, n.Tried.UTC().Format(time.RFC3339), n.Checks, n.NginxSum, n.ModuleSum)
}

// ReadNote reads the note at path; false when there is none, or half of one.
func ReadNote(path string) (Note, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Note{}, false
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ": "); ok {
			m[k] = v
		}
	}
	n := Note{NginxSum: m["nginx-sha256"], ModuleSum: m["module-sha256"]}
	var okN, okM bool
	n.Nginx, okN = ParseVersion(m["nginx"])
	n.Module, okM = ParseVersion(m["module"])
	n.Tried, err = time.Parse(time.RFC3339, m["tried"])
	n.Checks, _ = strconv.Atoi(m["checks"])
	return n, okN && okM && err == nil && n.NginxSum != "" && n.ModuleSum != ""
}

// Write puts n at path.  The directory is one the daemon's user can change,
// and this is root: the note is made under a name of its own and renamed into
// place, so that a link at path is replaced and never written through.
func (n Note) Write(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // doctor reads the note as the daemon's user
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".")
	if err != nil {
		return err
	}
	_, err = f.WriteString(n.text())
	if e := f.Chmod(0o644); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
