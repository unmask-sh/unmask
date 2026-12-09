package nginxconf

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"sync"
	"time"
)

// A run-time bypass list the render could not write.  The module reads the
// list beside the ban file as it runs, and its answer wins over the static
// geo in http.inc whenever it has one -- so a list it read before goes on
// deciding who skips the challenge: a range taken out of the settings is
// still let through, and one put in is not yet.  The render itself succeeds
// (the list is no file nginx has to load, and a change to it is no reason to
// reload), and the daemon log was all that said so.  In the daemon
// (KeepBypassWriteOutcome) the render records the outcome of each write into
// the configuration's own directory, and the admin shows a failure under its
// header (BypassWriteFault).  Another process -- `unmask render-nginx`, a
// test -- records nothing: the command prints the failure where it is run,
// and a test that renders with a ban file it cannot write beside says
// nothing to the next test's pages.

// BypassWriteFault: a write of the run-time bypass list that failed.
type BypassWriteFault struct {
	Path string    // the list nginx's module reads
	Err  string    // why it could not be written
	At   time.Time // when
}

var bypassWrite struct {
	mu    sync.Mutex
	keep  bool // KeepBypassWriteOutcome was called
	fault *BypassWriteFault
	want  [sha256.Size]byte // what the failed write would have put in the file
}

// KeepBypassWriteOutcome makes this process's renders keep how their write
// of the run-time bypass list went, for LastBypassWriteFault.  The daemon
// calls it before its first render.
func KeepBypassWriteOutcome() {
	bypassWrite.mu.Lock()
	bypassWrite.keep = true
	bypassWrite.mu.Unlock()
}

// noteBypassWrite records how the render's write of the list at path, with
// text, went, when the process keeps it.
func noteBypassWrite(path string, text []byte, err error) {
	bypassWrite.mu.Lock()
	defer bypassWrite.mu.Unlock()
	if !bypassWrite.keep {
		return
	}
	if err == nil {
		bypassWrite.fault = nil
		return
	}
	bypassWrite.fault = &BypassWriteFault{Path: path, Err: err.Error(), At: time.Now()}
	bypassWrite.want = sha256.Sum256(text)
}

// LastBypassWriteFault: the last write of the run-time bypass list this
// process made, when it failed and a list other than the one it would have
// written is there for the module to read -- another process (`unmask
// render-nginx`) may have written the right one since.  nil when there is
// nothing to say, and where there is no list at all: the module then takes
// the geo in http.inc, which the same render wrote, so no older list is in
// force (doctor says nothing there either).  It reads the file: a caller on
// every page caches the answer.
func LastBypassWriteFault() *BypassWriteFault {
	bypassWrite.mu.Lock()
	f, want := bypassWrite.fault, bypassWrite.want
	bypassWrite.mu.Unlock()
	if f == nil {
		return nil
	}
	cur, err := os.ReadFile(f.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err == nil && bytes.Equal(sumOf(cur), want[:]):
		return nil
	}
	c := *f
	return &c
}

func sumOf(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}
