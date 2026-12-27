package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// One serve per database and per access-log socket.  A second `unmask serve`
// started next to a running one -- by hand, by a second unit, by an init
// script that lost its pid file -- set up the access-log socket before it got
// to the admin listener: it removed the running daemon's socket and bound its
// own, then ended on "address already in use", taking the path with it.  The
// first daemon ran on with no socket at the path, and the access-log counts,
// the honeypot's automatic bans and the render watch stopped until it was
// restarted.  With the admin on a unix socket, the second one replaced that
// socket too and both ran on the same database.
//
// serve now takes an exclusive lock first, one beside the SQLite database and
// one beside the access-log socket, and refuses to start when another serve
// holds either: a config of one's own, tried beside the installed one, names
// another database and rarely another socket.  The database's is a file; the
// socket's bears the socket's name, not the directory's: two daemons on
// purpose keep their sockets side by side in /run/unmask, and one daemon
// whose database and socket share a directory, under two spellings of it,
// would be refused over its own lock.  The locks go with the process, however
// it ends, so a crash leaves nothing to clean up.  Where one cannot be made,
// serve says so and starts unguarded.
//
// The socket's lock is a directory.  Beside the socket is the unit's runtime
// directory, which systemd keeps over a restart (nginxlog/handover.go), and
// whose content it gives to the unit's user again before the next start.
// With SELinux enforcing it may not do that to a regular file of the type the
// directory carries for nginx (httpd_var_run_t, on RHEL 9 and 10): with one
// there the start fails, and every start after it, until the file is removed
// or the host rebooted.  Sockets and directories it may.  So nothing unmask
// puts in that directory is a regular file, the pid in the lock included: that
// is a directory's name.  (The package removes the files that versions before
// this one left there: rpm/scripts/postinstall.sh.)

// serveLock: a file (dir: a directory) the running serve holds its lock on,
// and what a second one is told of the serve that has it.
type serveLock struct {
	path, has, way string
	dir            bool
}

func serveLocks(s settings.Settings) []serveLock {
	var locks []serveLock
	sqlite := false
	if d := strings.ToLower(strings.TrimSpace(s.DB.Driver)); d == "" || d == "sqlite" {
		if p := strings.TrimSpace(s.DB.SQLitePath); p != "" {
			sqlite = true
			locks = append(locks, serveLock{path: filepath.Join(filepath.Dir(p), ".serve.lock"),
				has: "is running on this database", way: "stop it before starting this one"})
		}
	}
	// On MariaDB the socket's stands for the database's as well.
	if p := strings.TrimSpace(s.NginxLog.SocketPath); p != "" && (s.NginxLog.Enabled || !sqlite) {
		// Made here where it is not there yet, as nginxlog.StartWith would a
		// moment later.
		_ = os.MkdirAll(filepath.Dir(p), 0o750)
		locks = append(locks, serveLock{path: p + ".lock", has: "receives nginx's access log at " + p,
			way: "stop it before starting this one, or give this one an nginx_log.socket_path of its own", dir: true})
	}
	return locks
}

// lockServe takes serve's locks and returns their release, or an error naming
// the serve that holds one.
func lockServe(s settings.Settings) (func(), error) {
	var held []func()
	release := func() {
		for _, r := range held {
			r()
		}
	}
	for _, l := range serveLocks(s) {
		r, err := l.take()
		if err != nil {
			release()
			return nil, err
		}
		held = append(held, r)
	}
	return release, nil
}

// open makes what the lock is held on, where it is not there yet, and opens it.
func (l serveLock) open() (*os.File, error) {
	if !l.dir {
		return os.OpenFile(l.path, os.O_RDWR|os.O_CREATE, 0o600)
	}
	if err := os.Mkdir(l.path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return os.Open(l.path)
}

// sign leaves this process's pid in the lock it holds, for holder.
func (l serveLock) sign(f *os.File) {
	pid := strconv.Itoa(os.Getpid())
	if !l.dir {
		_ = f.Truncate(0)
		_, _ = f.WriteAt([]byte(pid+"\n"), 0)
		return
	}
	for _, p := range l.pids() {
		_ = os.Remove(filepath.Join(l.path, p))
	}
	_ = os.Mkdir(filepath.Join(l.path, pid), 0o700)
}

// pids: the serves that signed the lock's directory, by what they left in it.
// Anything there that is no pid was not theirs, and is left alone.
func (l serveLock) pids() []string {
	var pids []string
	in, _ := os.ReadDir(l.path)
	for _, e := range in {
		if _, err := strconv.ParseUint(e.Name(), 10, 32); err == nil {
			pids = append(pids, e.Name())
		}
	}
	return pids
}

// holder: the pid the lock was signed with, "unknown" where there is none.
func (l serveLock) holder() string {
	var pid string
	if l.dir {
		if pids := l.pids(); len(pids) > 0 {
			pid = pids[0]
		}
	} else if b, err := os.ReadFile(l.path); err == nil {
		pid = strings.TrimSpace(string(b))
	}
	if pid == "" {
		return "unknown"
	}
	return pid
}

func (l serveLock) take() (func(), error) {
	f, err := l.open()
	if err != nil {
		log.Printf("serve: no single-instance lock (%v): a second serve would not be refused", err)
		return func() {}, nil
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another unmask serve %s (pid %s, holding %s): %s", l.has, l.holder(), l.path, l.way)
		}
		log.Printf("serve: no single-instance lock (%v): a second serve would not be refused", err)
		return func() {}, nil
	}
	l.sign(f)
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
