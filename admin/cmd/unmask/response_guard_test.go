package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// rawAnswer sends one GET to srv over a connection of its own and returns
// what came back, byte for byte, up to the connection's close: the status
// line and the header block are what nginx's buffer has to hold, so the test
// reads them as nginx does, not through a client that has parsed them.
func rawAnswer(t *testing.T, srv *httptest.Server) (head, body string, ok bool) {
	t.Helper()
	c, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(c)
	head, body, ok = strings.Cut(string(raw), "\r\n\r\n")
	return head, body, ok
}

// quietLog keeps the guard's own lines (a panic's stack among them) out of
// the test output and hands them back.
func quietLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	was := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(was) })
	return &buf
}

// A handler that panics before it has written anything is answered 500.
// Left to net/http the connection closes with nothing sent, nginx answers
// 502, and the rendered fail-open took that 502 for a daemon that is down:
// on the challenge route the request was replayed to the site.
func TestResponseGuardAnswers500ForAPanic(t *testing.T) {
	logged := quietLog(t)
	srv := httptest.NewServer(withAccessLog(withResponseGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "_bv=half-made")
		w.Header().Set("Location", "/somewhere")
		panic("a fault in the handler")
	}))))
	defer srv.Close()
	head, body, ok := rawAnswer(t, srv)
	if !ok || !strings.HasPrefix(head, "HTTP/1.1 500 ") {
		t.Fatalf("a panicking handler was answered %q (nothing at all is nginx's 502), want a 500", head)
	}
	if !strings.Contains(body, "internal error") {
		t.Errorf("body = %q", body)
	}
	for _, kept := range []string{"Set-Cookie", "Location"} {
		if strings.Contains(head, kept+":") {
			t.Errorf("the 500 carries the %s the handler set on its way to the panic:\n%s", kept, head)
		}
	}
	if !strings.Contains(logged.String(), "PANIC serving GET /") || !strings.Contains(logged.String(), "response_guard_test.go") {
		t.Errorf("the panic is not logged with its stack:\n%s", logged.String())
	}
	// The access log's line says 500, the status that went out.
	if !strings.Contains(logged.String(), "GET / 500 ") {
		t.Errorf("the access log does not carry the 500:\n%s", logged.String())
	}
}

// Once the answer has begun there is nothing to replace: what was written
// goes out, and the client is not left with a connection closed on an
// answer nginx never saw the start of.
func TestResponseGuardSendsWhatAPanicInterrupted(t *testing.T) {
	quietLog(t)
	srv := httptest.NewServer(withResponseGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "half a page")
		panic("after the first write")
	})))
	defer srv.Close()
	head, body, ok := rawAnswer(t, srv)
	if !ok || !strings.HasPrefix(head, "HTTP/1.1 403 ") {
		t.Fatalf("answered %q, want the 403 the handler had begun", head)
	}
	if !strings.Contains(body, "half a page") {
		t.Errorf("body = %q, want what was written before the panic", body)
	}
}

// A response header nginx's default buffer cannot hold is not sent.  Each
// line a handler sets is counted as it goes on the wire, and the whole
// answer -- with the lines net/http adds -- stays inside one 4096-byte page.
func TestResponseGuardKeepsTheHeaderInsideNginxsBuffer(t *testing.T) {
	logged := quietLog(t)
	const page = 4096
	for _, c := range []struct {
		name   string
		header func(h http.Header)
		write  func(w http.ResponseWriter)
		want   string
	}{
		{"a redirect to a client's long address", func(h http.Header) { h.Set("Location", "/"+strings.Repeat("a", 5000)) },
			func(w http.ResponseWriter) { w.WriteHeader(http.StatusSeeOther) }, "500"},
		{"many lines that are long together", func(h http.Header) {
			for i := 0; i < 8; i++ {
				h.Add("Set-Cookie", fmt.Sprintf("c%d=%s", i, strings.Repeat("v", 600)))
			}
		}, func(w http.ResponseWriter) { _, _ = io.WriteString(w, "body") }, "500"},
		{"a long header and no write at all", func(h http.Header) { h.Set("X-Long", strings.Repeat("x", 6000)) },
			func(w http.ResponseWriter) {}, "500"},
		{"a long header sent by a flush", func(h http.Header) { h.Set("X-Long", strings.Repeat("x", 6000)) },
			func(w http.ResponseWriter) { w.(http.Flusher).Flush(); _, _ = io.WriteString(w, "data: 1\n\n") }, "500"},
		// The largest header that is let through: the lines the handler set
		// come to the limit exactly.
		{"a header at the limit", func(h http.Header) {
			h.Set("X-Fill", strings.Repeat("x", maxResponseHeaderBytes-len("X-Fill: \r\n")))
		}, func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusUnavailableForLegalReasons)
			_, _ = io.WriteString(w, "body")
		}, "451"},
		{"an ordinary answer", func(h http.Header) { h.Set("Content-Type", "text/html; charset=utf-8") },
			func(w http.ResponseWriter) { _, _ = io.WriteString(w, "<p>ok") }, "200"},
	} {
		srv := httptest.NewServer(withResponseGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.header(w.Header())
			c.write(w)
		})))
		head, body, ok := rawAnswer(t, srv)
		srv.Close()
		if !ok {
			t.Errorf("%s: no complete header came back", c.name)
			continue
		}
		if !strings.HasPrefix(head, "HTTP/1.1 "+c.want+" ") {
			t.Errorf("%s: answered %q, want %s", c.name, strings.SplitN(head, "\r\n", 2)[0], c.want)
		}
		if n := len(head) + len("\r\n\r\n"); n > page {
			t.Errorf("%s: the response header is %d bytes, more than the %d nginx reads it into", c.name, n, page)
		}
		if c.want == "500" {
			if strings.Contains(body, "body") || strings.Contains(body, "data:") {
				t.Errorf("%s: the handler's body went out under the 500: %q", c.name, body)
			}
			if strings.Contains(head, "X-Long") || strings.Contains(head, "Location") || strings.Contains(head, "Set-Cookie") {
				t.Errorf("%s: the 500 carries the handler's header lines", c.name)
			}
		}
	}
	if n := strings.Count(logged.String(), "not sent, answered 500: GET /"); n != 4 {
		t.Errorf("%d of the 4 refused headers are logged:\n%s", n, logged.String())
	}
	if !strings.Contains(logged.String(), "the longest line is Location") {
		t.Errorf("the log does not name the line that was too long:\n%s", logged.String())
	}
}

// The lines net/http writes on its own fit in what maxResponseHeaderBytes
// leaves of the page: the longest status line it has, a Content-Type it had
// to guess, chunked encoding, Connection: close.
func TestResponseGuardLeavesRoomForTheServersOwnLines(t *testing.T) {
	quietLog(t)
	srv := httptest.NewServer(withResponseGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Fill", strings.Repeat("x", maxResponseHeaderBytes-len("X-Fill: \r\n")))
		w.WriteHeader(http.StatusNetworkAuthenticationRequired) // the longest reason phrase
		w.(http.Flusher).Flush()                                // no length known: chunked
		_, _ = io.WriteString(w, "<!doctype html><p>guess me")
	})))
	defer srv.Close()
	head, _, ok := rawAnswer(t, srv)
	if !ok {
		t.Fatal("no complete header came back")
	}
	n := len(head) + len("\r\n\r\n")
	if n > 4096 {
		t.Fatalf("with the handler's lines at the limit the response header is %d bytes; nginx's buffer is 4096:\n%s", n,
			strings.Join(headerNames(head), ", "))
	}
	t.Logf("the header at the limit: %d bytes on the wire (%d of them net/http's own)", n, n-maxResponseHeaderBytes)
}

func headerNames(head string) []string {
	var names []string
	sc := bufio.NewScanner(strings.NewReader(head))
	for sc.Scan() {
		name, _, _ := strings.Cut(sc.Text(), ":")
		names = append(names, name)
	}
	return names
}

// The guard is transparent to what the streaming handlers need: a flush
// reaches the client before the handler returns, and the write deadline can
// still be moved through http.ResponseController.
func TestResponseGuardKeepsFlushAndDeadlines(t *testing.T) {
	release := make(chan struct{})
	var deadlineErr error
	srv := httptest.NewServer(withAccessLog(withResponseGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		deadlineErr = rc.SetWriteDeadline(time.Now().Add(time.Minute))
		_, _ = io.WriteString(w, "first\n")
		if err := rc.Flush(); err != nil {
			t.Errorf("Flush through the guard: %v", err)
		}
		<-release
		_, _ = io.WriteString(w, "second\n")
	}))))
	defer srv.Close()
	quietLog(t)
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || line != "first\n" {
		t.Fatalf("the flushed line did not arrive while the handler was still running: %q, %v", line, err)
	}
	close(release)
	if deadlineErr != nil {
		t.Errorf("SetWriteDeadline through the guard: %v", deadlineErr)
	}
}

// http.ErrAbortHandler is how a handler means to cut its answer short; the
// guard leaves it to net/http, which closes the connection and logs nothing.
func TestResponseGuardLeavesAnAbortToTheServer(t *testing.T) {
	logged := quietLog(t)
	srv := httptest.NewServer(withResponseGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	})))
	defer srv.Close()
	head, _, _ := rawAnswer(t, srv)
	if head != "" {
		t.Errorf("an aborted handler was answered %q, want the connection closed", head)
	}
	if strings.Contains(logged.String(), "PANIC serving") {
		t.Errorf("an abort is logged as a panic:\n%s", logged.String())
	}
}
