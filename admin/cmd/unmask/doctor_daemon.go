package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	iofs "io/fs"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// daemonPatience: how long one answer of the daemon is waited for.  A variable
// for the tests.
var daemonPatience = 2 * time.Second

// daemonClient is a client whose every request goes to the bind the daemon
// listens on, a TCP address or a socket, and the URL of its pages there.
func daemonClient(srv settings.Server) (client *http.Client, base string) {
	network, addr := daemonDial(srv)
	client = &http.Client{
		Timeout: daemonPatience,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, addr)
		}},
	}
	return client, "http://unmask.local" + cmp.Or(strings.TrimSpace(srv.BasePath), "/unmask")
}

// checkDaemonHasDB asks the running daemon whether it has its database
// (GET {base}/readyz).  The "DB connect" check above is this process's own
// connection, made now; the daemon made its own when it started, and one
// that started while the database was away runs without it -- challenge
// pages served, no statistics, no new bans, no admin UI -- until its retry
// finds the database and it starts over.  On a host where the database is
// back, that is a daemon in trouble under a doctor that reads all green.
//
// A daemon that is not running is checkDaemonAnswers' finding, and one older
// than /readyz answers 404: neither is said here.
func checkDaemonHasDB(s settings.Settings, addOK, addErr func(string, string)) {
	client, base := daemonClient(s.Server)
	resp, err := client.Get(base + "/readyz")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		addOK("daemon database", "the running daemon has its database (readyz 200)")
	case http.StatusServiceUnavailable:
		addErr("daemon database", "the running daemon has no database (readyz 503): its start could not open it. "+
			"Challenge pages are served; statistics, new bans and the admin UI are off. On an install that is set up "+
			"the daemon retries and starts over by itself once the database answers -- its log names the error it gets; "+
			"restarting the service retries at once")
	}
}

// checkDaemonAnswers asks the daemon for its health page 30 times in a row:
//   - nothing listens on its bind, or nothing answers there -> ERR.  nginx is
//     rendered to fail open, so nobody is challenged then and no page of the
//     site looks any different.
//   - some of the requests fail -> ERR
//   - p95 over 100ms -> WARN, else OK
//
// Three in a row without an answer are enough: a daemon that hangs costs their
// timeouts, not thirty of them.
func checkDaemonAnswers(s settings.Settings, addOK, addSkip, addWarn, addErr func(t, m string)) {
	const samples = 30
	const slowP95 = 100 * time.Millisecond

	client, base := daemonClient(s.Server)
	where := daemonAddr(s.Server)
	down := func(why string) {
		msg := fmt.Sprintf("no answer on %s (%s): until it answers, nginx lets every visitor through unchecked.", where, why)
		if cmd := serviceCommand("unmask", "restart"); cmd != "" {
			msg += "  `sudo " + cmd + "` starts it, and its log says why it stopped."
		}
		addErr("daemon", msg)
	}

	latencies := make([]time.Duration, 0, samples)
	failures, inARow, last := 0, 0, ""
	for range samples {
		t0 := time.Now()
		resp, err := client.Get(base + "/healthz")
		if resp != nil {
			resp.Body.Close()
		}
		var ue *url.Error
		switch {
		case err == nil && resp.StatusCode == http.StatusOK:
			latencies = append(latencies, time.Since(t0))
			inARow = 0
			continue
		case err == nil:
			last = "HTTP " + resp.Status
		case errors.Is(err, iofs.ErrPermission):
			// The socket is for the daemon and its web server.
			addSkip("daemon", fmt.Sprintf("not asked: %s is not open to %s.  `sudo unmask doctor` asks.", where, runsAs()))
			return
		case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, iofs.ErrNotExist):
			down("nothing listens there")
			return
		case errors.As(err, &ue):
			last = ue.Err.Error() // without the URL, which is made up
		default:
			last = err.Error()
		}
		failures++
		if inARow++; inARow == 3 {
			break
		}
	}
	if len(latencies) == 0 {
		down(last)
		return
	}
	if failures > 0 {
		addErr("daemon", fmt.Sprintf("%d of %d requests to %s failed, the last with: %s", failures, failures+len(latencies), where, last))
	}
	slices.Sort(latencies)
	ms := func(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000.0) }
	p95 := latencies[len(latencies)*95/100]
	times := fmt.Sprintf("%d answers from %s: p50=%s p95=%s max=%s",
		len(latencies), where, ms(latencies[len(latencies)/2]), ms(p95), ms(latencies[len(latencies)-1]))
	if p95 > slowP95 {
		addWarn("daemon response time", times+": p95 is over "+ms(slowP95)+", look at the load and the I/O wait of this host")
		return
	}
	addOK("daemon response time", times)
}
