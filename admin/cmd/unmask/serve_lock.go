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
// serve now takes an exclusive lock first, on a file beside the SQLite
// database and on one beside the access-log socket, and refuses to start when
// another serve holds either: a config of one's own, tried beside the
// installed one, names another database and rarely another socket.  The
// socket's lock bears the socket's name, not the directory's: two daemons on
// purpose keep their sockets side by side in /run/unmask, and one daemon
// whose database and socket share a directory, under two spellings of it,
// would be refused over its own lock.  The locks go with the process, however
// it ends, so a crash leaves nothing to clean up.  Where a file cannot be
// made, serve says so and starts unguarded.

// serveLock: a file the running serve holds its lock on, and what a second
// one is told of the serve that has it.
type serveLock struct{ path, has, way string }

func serveLocks(s settings.Settings) []serveLock {
	var locks []serveLock
	sqlite := false
	if d := strings.ToLower(strings.TrimSpace(s.DB.Driver)); d == "" || d == "sqlite" {
		if p := strings.TrimSpace(s.DB.SQLitePath); p != "" {
			sqlite = true
			locks = append(locks, serveLock{filepath.Join(filepath.Dir(p), ".serve.lock"),
				"is running on this database", "stop it before starting this one"})
		}
	}
	// On MariaDB the socket's stands for the database's as well.
	if p := strings.TrimSpace(s.NginxLog.SocketPath); p != "" && (s.NginxLog.Enabled || !sqlite) {
		// Made here where it is not there yet, as nginxlog.StartWith would a
		// moment later.
		_ = os.MkdirAll(filepath.Dir(p), 0o750)
		locks = append(locks, serveLock{p + ".lock", "receives nginx's access log at " + p,
			"stop it before starting this one, or give this one an nginx_log.socket_path of its own"})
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

func (l serveLock) take() (func(), error) {
	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		log.Printf("serve: no single-instance lock (%v): a second serve would not be refused", err)
		return func() {}, nil
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		held, _ := os.ReadFile(l.path)
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			pid := strings.TrimSpace(string(held))
			if pid == "" {
				pid = "unknown"
			}
			return nil, fmt.Errorf("another unmask serve %s (pid %s, holding %s): %s", l.has, pid, l.path, l.way)
		}
		log.Printf("serve: no single-instance lock (%v): a second serve would not be refused", err)
		return func() {}, nil
	}
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
