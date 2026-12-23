package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A daemon that does not answer is an error, and doctor ends with 1: nginx
// lets every visitor through while it lasts, and nothing else shows that.
func TestDoctorAsksWhetherTheDaemonAnswers(t *testing.T) {
	dir, err := os.MkdirTemp("", "s") // short: a socket's path ends at 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	daemon := func(name string, h http.HandlerFunc) settings.Settings {
		path := filepath.Join(dir, name)
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewUnstartedServer(h)
		ts.Listener.Close()
		ts.Listener = ln
		ts.Start()
		t.Cleanup(ts.Close)
		return settings.Settings{Server: settings.Server{Bind: "unix:" + path, BasePath: "/guard"}}
	}
	old := daemonPatience
	daemonPatience = 200 * time.Millisecond
	t.Cleanup(func() { daemonPatience = old })

	var asked atomic.Int32 // a request given up on is still being served while the next one is
	for _, c := range []struct {
		name  string
		s     settings.Settings
		level string
		want  string
		asked int32
	}{
		{"it answers", daemon("up", func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			if r.URL.Path != "/guard/healthz" {
				t.Errorf("asked for %s, want /guard/healthz", r.URL.Path)
			}
		}), "ok", "30 answers from unix:" + dir + "/up", 30},
		{"nothing listens", settings.Settings{Server: settings.Server{Bind: "unix:" + dir + "/none"}}, "err", "lets every visitor through unchecked", 0},
		{"it hangs", daemon("hangs", func(_ http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			<-r.Context().Done()
		}), "err", "lets every visitor through unchecked", 3},
		{"it hangs after an answer", daemon("once", func(_ http.ResponseWriter, r *http.Request) {
			if asked.Add(1) > 1 {
				<-r.Context().Done()
			}
		}), "err ok", "3 of 4 requests to unix:" + dir + "/once failed", 4},
		{"it fails now and then", daemon("flaky", func(w http.ResponseWriter, _ *http.Request) {
			if asked.Add(1)%10 == 0 {
				w.WriteHeader(http.StatusBadGateway)
			}
		}), "err ok", "3 of 30 requests to unix:" + dir + "/flaky failed, the last with: HTTP 502 Bad Gateway", 30},
	} {
		t.Run(c.name, func(t *testing.T) {
			asked.Store(0)
			var levels, said []string
			add := func(level string) func(t, m string) {
				return func(_, m string) { levels, said = append(levels, level), append(said, m) }
			}
			checkDaemonAnswers(c.s, add("ok"), add("skip"), add("warn"), add("err"))
			if strings.Join(levels, " ") != c.level || !strings.Contains(strings.Join(said, "\n"), c.want) {
				t.Errorf("got %q %q, want %s with %q", levels, said, c.level, c.want)
			}
			if n := asked.Load(); n != c.asked {
				t.Errorf("asked %d times, want %d", n, c.asked)
			}
		})
	}
}

// A socket that is not open to the user who runs doctor says nothing about
// the daemon.
func TestDoctorMayNotAskTheDaemon(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens every socket")
	}
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "http.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	var said []string
	fail := func(ti, m string) { t.Errorf("%s: %s", ti, m) }
	checkDaemonAnswers(settings.Settings{Server: settings.Server{Bind: "unix:" + path}}, fail,
		func(_, m string) { said = append(said, m) }, fail, fail)
	if len(said) != 1 || !strings.Contains(said[0], "sudo unmask doctor") {
		t.Errorf("it says %q", said)
	}
}
