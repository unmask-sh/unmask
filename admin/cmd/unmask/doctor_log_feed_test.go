package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// doctor says when nginx's access log is not received while something that is
// on takes its bans from it, and what that is: switched off, or on with nobody
// reading the socket.
func TestDoctorLogFeed(t *testing.T) {
	dir, err := os.MkdirTemp("", "dlf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "log.sock")
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	run := func(s settings.Settings, reads bool) (oks, warns []string) {
		checkLogFeed(s, reads,
			func(_, m string) { oks = append(oks, m) },
			func(_, m string) { warns = append(warns, m) })
		return
	}
	on := settings.Settings{NginxLog: settings.NginxLog{Enabled: true, SocketPath: path}}
	on.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "^/trap"}}
	on.Nginx.CrawlerVerify.Enabled = true
	off := on
	off.NginxLog.Enabled = false

	if oks, warns := run(on, true); len(oks)+len(warns) != 0 {
		t.Errorf("received: ok=%v warn=%v", oks, warns)
	}
	for _, reads := range []bool{true, false} {
		oks, warns := run(off, reads)
		if len(oks) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "switched off (Settings -> Log management") ||
			!strings.Contains(warns[0], "the honeypot's bans; the bans of forged crawlers") {
			t.Errorf("switched off: ok=%v warn=%v", oks, warns)
		}
	}

	// The daemon runs, and nobody reads the socket: a path that is not there,
	// and one a daemon before it left behind.
	gone := on
	gone.NginxLog.SocketPath = filepath.Join(dir, "none.sock")
	left := on
	left.NginxLog.SocketPath = filepath.Join(dir, "left.sock")
	old, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: left.NginxLog.SocketPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	for _, s := range []settings.Settings{gone, left} {
		oks, warns := run(s, true)
		if len(oks) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "nobody reads "+s.NginxLog.SocketPath) || !strings.Contains(warns[0], "the honeypot's bans") {
			t.Errorf("no reader: ok=%v warn=%v", oks, warns)
		}
		// A daemon that is down, or has no database, is another check's.
		if oks, warns := run(s, false); len(oks)+len(warns) != 0 {
			t.Errorf("the daemon does not read: ok=%v warn=%v", oks, warns)
		}
	}
}
