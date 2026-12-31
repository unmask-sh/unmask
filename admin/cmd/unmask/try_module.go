package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"

	"github.com/unmask-sh/unmask/admin/internal/moduletrial"
)

// cmdTryModule makes a module file for an nginx the package has none for: the
// one built for an earlier patch release of the same branch, with this nginx's
// version number in it, once this nginx has been run with it and gave the
// right answers (package moduletrial).  Called by place-module.sh, before
// every start of such an nginx.  With no file to make it only tries the module
// it is given, as it is.
func cmdTryModule(args []string) error {
	fs := flag.NewFlagSet("try-module", flag.ExitOnError)
	var q moduletrial.Request
	fs.StringVar(&q.Module, "module", "", "the module file built for an earlier patch release; without -out and -placed, one for this nginx, to try as it is")
	fs.StringVar(&q.Nginx, "nginx", "", "the nginx to try it with (default: the one on PATH)")
	fs.StringVar(&q.Out, "out", "", "the file to make: the same module, for this nginx; it must not exist yet, and is there only when the trial passed")
	fs.StringVar(&q.Placed, "placed", "", "in the place of -out: only say whether this file is that module and has been tried with this nginx")
	fs.StringVar(&q.Note, "note", "", "the file that keeps the last trial: the same nginx with the same module is not tried again when it passed")
	fs.BoolVar(&q.Once, "once", false, "with -note: nor when it failed within the last day")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if q.Module == "" || (q.Out != "" && q.Placed != "") {
		return usageError("-module FILE is needed, and -out FILE or -placed FILE, not both")
	}
	if q.Nginx == "" {
		bin, err := exec.LookPath("nginx")
		if err != nil {
			return err
		}
		q.Nginx = bin
	}
	if q.Placed == "" {
		as, err := trialUser()
		if err != nil {
			return err
		}
		q.As = as
	}
	q.Warn = func(err error) { fmt.Fprintln(os.Stderr, "unmask try-module:", err) }
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	if q.Out == "" && q.Placed == "" {
		r, err := moduletrial.Run(ctx, moduletrial.Options{Nginx: q.Nginx, Module: q.Module, As: q.As})
		if err != nil {
			return err
		}
		fmt.Printf("nginx %s works with this module (%d answers checked in %.1f s)\n", r.Nginx, r.Checks, r.Took.Seconds())
		return nil
	}
	n, took, err := moduletrial.Adopt(ctx, q)
	if err != nil {
		return err
	}
	how := fmt.Sprintf("%d answers checked in %.1f s", n.Checks, took.Seconds())
	if took == 0 {
		how = "tried " + n.When()
	}
	fmt.Printf("nginx %s works with the module built for nginx %s (%s)\n", n.Nginx, n.Module, how)
	return nil
}

// trialUser is who a trial's nginx runs as when root asks for the trial: the
// daemon's user, or nobody where the daemon runs as root as well.
func trialUser() (*syscall.Credential, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	uid, gid, _, err := daemonIdentity()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil && uid != 0 {
		return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil //nolint:gosec // a file's owner, 32 bits wide
	}
	who := &syscall.Credential{Uid: 65534, Gid: 65534}
	if u, err := user.Lookup("nobody"); err == nil {
		if n, err := strconv.ParseInt(u.Uid, 10, 32); err == nil && n > 0 {
			who.Uid = uint32(n)
		}
		if n, err := strconv.ParseInt(u.Gid, 10, 32); err == nil && n > 0 {
			who.Gid = uint32(n)
		}
	}
	return who, nil
}
