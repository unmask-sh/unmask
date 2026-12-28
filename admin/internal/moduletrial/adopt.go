package moduletrial

import (
	"context"
	"fmt"
	"os"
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
	// Note is where a trial that passed is noted.  The same nginx with the
	// same module is not tried again.  "" for none.
	Note string
	As   *syscall.Credential // see Options
	// Warn is told what went wrong beside the point.
	Warn func(error)
}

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
	last, tried := ReadNote(q.Note)
	tried = tried && last.Of(n.NginxSum, n.ModuleSum)

	if q.Placed != "" {
		// What the file has to hold is worked out from Module, which is the
		// package's: the note is in a directory of the daemon's user, and so
		// may the file be (place-module.sh has a second home for it).
		sum, err := SumFile(q.Placed)
		switch {
		case err != nil:
			return fail(err)
		case sum != n.ModuleSum:
			return fail(fmt.Errorf("%s is another module", q.Placed))
		case !tried:
			return fail(fmt.Errorf("%s has not been tried with this nginx", q.Placed))
		}
		return last, 0, nil
	}
	if err := WriteModule(q.Out, module); err != nil {
		return fail(err)
	}
	if tried {
		return last, 0, nil
	}
	r, err := Run(ctx, Options{Nginx: q.Nginx, Module: q.Out, As: q.As})
	if err != nil {
		_ = os.Remove(q.Out)
		return fail(err)
	}
	n.Tried, n.Checks = time.Now(), r.Checks
	if q.Note != "" {
		if err := n.Write(q.Note); err != nil && q.Warn != nil {
			q.Warn(fmt.Errorf("the trial could not be noted, and the next start of nginx will wait for another: %w", err))
		}
	}
	return n, r.Took, nil
}
