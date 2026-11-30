package main

import (
	"io"
	"log"
	"net/http"
	"runtime/debug"

	"github.com/unmask-sh/unmask/admin/internal/handlers"
)

// maxResponseHeaderBytes is the most the header lines a handler set may come
// to (each as it goes on the wire: name, ": ", value, CRLF).
//
// nginx reads an upstream's whole response header into one buffer,
// proxy_buffer_size -- one memory page, 4096 bytes, unless the site sets it --
// and a header that does not fit is not an answer to it: "upstream sent too
// big header", a 502 of nginx's own.  In native mode that 502 is what the
// rendered configuration takes for a daemon that is down, and on an nginx
// that cannot tell the two apart (older than 1.11.4; see
// nginxconf.DaemonDownTest) the request is replayed to the site with no
// challenge.  So the daemon keeps every answer inside the page: 4096 less
// the 256 bytes left for the lines net/http writes itself (the status line,
// Date, Content-Length or Transfer-Encoding, a Content-Type it had to guess,
// Connection: 177 bytes at their longest).
const maxResponseHeaderBytes = 4096 - 256

// withResponseGuard is around every route, and makes two promises nginx's
// reading of the daemon rests on -- that a daemon which is up answers, and
// that the answer is one nginx can read:
//
//   - A handler that panics is answered 500.  net/http recovers a handler's
//     panic by closing the connection with nothing sent, which is a 502 at
//     nginx: on the challenge route, the daemon-down replay -- a panic a
//     request can cause would have been a way past the challenge.  Once the
//     handler has begun its answer there is nothing to take back: what was
//     written is sent and the response ends there, short.
//
//   - A response header past maxResponseHeaderBytes is not sent: the answer
//     is a 500 in its place.  The handlers that repeat a client's value in a
//     header each hold it to a length of their own (a redirect back to the
//     Referer, the Privacy Pass challenge for the Host, the pass cookie), so
//     this is not reached by them; it is here for the header someone adds
//     next.
//
// Both are logged, with the request line: either is a fault to be fixed.
func withResponseGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g := &guardedWriter{ResponseWriter: w, r: r}
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if v == http.ErrAbortHandler {
				// A handler's own way to cut its answer short: net/http
				// closes the connection and logs nothing, as it always has.
				panic(v)
			}
			log.Printf("PANIC serving %s %s: %v\n%s", handlers.LogSafe(r.Method), handlers.LogSafe(r.URL.Path), v, debug.Stack())
			if g.begun {
				return
			}
			g.begun, g.replaced = true, true
			answerInPlace(w, http.StatusInternalServerError, "internal error\n")
		}()
		next.ServeHTTP(g, r)
		// A handler that returned without writing: net/http would send its
		// headers with a 200 of its own, past the check above.
		if !g.begun {
			g.WriteHeader(http.StatusOK)
		}
	})
}

// guardedWriter is the ResponseWriter a handler writes to under
// withResponseGuard.
type guardedWriter struct {
	http.ResponseWriter
	r *http.Request
	// begun: the status line is decided -- the handler's, or the 500 that
	// took its place.
	begun bool
	// replaced: the answer is the guard's 500; what the handler goes on to
	// write is dropped.
	replaced bool
}

func (g *guardedWriter) WriteHeader(code int) {
	if g.begun {
		if !g.replaced {
			g.ResponseWriter.WriteHeader(code) // net/http logs the second call, as it does without the guard
		}
		return
	}
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		g.ResponseWriter.WriteHeader(code) // informational: the answer is still to come
		return
	}
	g.begun = true
	if n, longest := headerLineBytes(g.Header()); n > maxResponseHeaderBytes {
		g.replaced = true
		log.Printf("response header of %d bytes (limit %d; the longest line is %s) not sent, answered 500: %s %s",
			n, maxResponseHeaderBytes, handlers.LogSafe(longest), handlers.LogSafe(g.r.Method), handlers.LogSafe(g.r.URL.Path))
		answerInPlace(g.ResponseWriter, http.StatusInternalServerError, "internal error\n")
		return
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *guardedWriter) Write(b []byte) (int, error) {
	if !g.begun {
		g.WriteHeader(http.StatusOK)
	}
	if g.replaced {
		return len(b), nil
	}
	return g.ResponseWriter.Write(b)
}

// Flush forwards the http.Flusher streaming handlers need (the events
// stream), through the same checks a Write makes: a flush sends the header.
func (g *guardedWriter) Flush() {
	if !g.begun {
		g.WriteHeader(http.StatusOK)
	}
	if g.replaced {
		return
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the connection for what the
// guard has no say in (the write deadline); a flush through the controller
// finds Flush above first.
func (g *guardedWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// headerLineBytes is the size of h on the wire, and the name of the line that
// takes the most of it.
func headerLineBytes(h http.Header) (total int, longest string) {
	most := 0
	for name, values := range h {
		for _, v := range values {
			n := len(name) + 2 + len(v) + 2
			total += n
			if n > most {
				most, longest = n, name
			}
		}
	}
	return total, longest
}

// answerInPlace sends a plain-text answer instead of whatever the handler
// had prepared: every header it set is dropped with it (a cookie set on the
// way to an answer that never went out is not the client's to keep).
func answerInPlace(w http.ResponseWriter, code int, body string) {
	h := w.Header()
	for name := range h {
		delete(h, name)
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}
