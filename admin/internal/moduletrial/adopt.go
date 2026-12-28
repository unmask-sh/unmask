package moduletrial

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
)

// Request is for a module file for Nginx out of Module, which is built for an
// earlier patch release of the same branch.
type Request struct {
	Nginx  string
	Module string
	// Out is the file to make.  It must not exist yet, and is there afterwards
	// only when the two work together.
	Out string
	// Placed, in the place of Out, is a file that is there already: is it the
	// one Module would become, and has this nginx been tried with it?  Nothing
	// is made and no nginx is started for that.
	Placed string
	// Note is where the trial is noted.  The same nginx with the same module
	// is not tried again when it passed.  "" for none.
	Note string
	// Once: nor when it failed, for a day.  For the run that nginx waits for
	// with every start of it: the sites are down for as long.
	Once bool
	As   *syscall.Credential // see Options
	// Warn is told what went wrong beside the point.
	Warn func(error)
}

// again is how long a trial that failed stands (Request.Once).  Not for good:
// it may have failed of the host, which was busy or out of memory.
const again = 24 * time.Hour

// Adopt answers a Request with the trial that speaks for the file, and how
// long it took: no time at all when it is the one in the note.
func Adopt(ctx context.Context, q Request) (Note, time.Duration, error) {
	fail := func(err error) (Note, time.Duration, error) { return Note{}, 0, err }
	b, err := Probe(ctx, q.Nginx)
	if err != nil {
		return fail(err)
	}
	module, was, err := Renumbered(q.Module, b.Version)
	if err != nil {
		return fail(err)
	}
	if !b.Version.Follows(was) {
		return fail(fmt.Errorf("the module is built for nginx %s, and %s is no later patch release of it", was, b.Version))
	}
	n := Note{Nginx: b.Version, Module: was, ModuleSum: Sum(module)}
	if n.NginxSum, err = SumFile(q.Nginx); err != nil {
		return fail(err)
	}
	last, noted := ReadNote(q.Note)
	noted = noted && last.Of(n.NginxSum, n.ModuleSum)
	passed := noted && last.Failed == ""

	if q.Placed != "" {
		// What the file has to hold is worked out from Module, which is the
		// package's: the note is in a directory of the daemon's user, and so
		// may the file be (place-module.sh has a second home for it).
		b, err := readUpTo(q.Placed, int64(len(module))+1)
		switch {
		case err != nil:
			return fail(err)
		case !bytes.Equal(b, module):
			return fail(fmt.Errorf("%s is another module", q.Placed))
		case !passed:
			return fail(fmt.Errorf("%s has not been tried with this nginx", q.Placed))
		}
		return last, 0, nil
	}
	if ago := time.Since(last.Tried); q.Once && noted && !passed && ago >= 0 && ago < again {
		return fail(last.failure())
	}
	if err := WriteModule(q.Out, module); err != nil {
		return fail(err)
	}
	if passed {
		return last, 0, nil
	}
	r, err := Run(ctx, Options{Nginx: q.Nginx, Module: q.Out, As: q.As})
	n.Tried, n.Checks = time.Now(), r.Checks
	if err != nil {
		_ = os.Remove(q.Out)
		if ctx.Err() != nil || errors.Is(err, errNotTried) { // nothing was found out
			return fail(err)
		}
		n.Failed = strings.ReplaceAll(err.Error(), "\n", " ")
	}
	if q.Note != "" {
		if e := n.Write(q.Note); e != nil && q.Warn != nil {
			q.Warn(fmt.Errorf("the trial could not be noted, and the next start of nginx will wait for another: %w", e))
		}
	}
	if n.Failed != "" {
		return fail(n.failure())
	}
	return n, r.Took, nil
}
