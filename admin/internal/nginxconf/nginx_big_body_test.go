package nginxconf

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestNginxChallengesAnUploadOfAnySize: a real nginx, the render, a site that
// takes 50 MB at one address and 2 MB at another, and a stand-in for the
// daemon that writes down what it is asked.
//
// nginx checks the size of a body in every location a request comes to.  An
// upload of 5 MB that the site takes is over the 4 MB of unmask's own
// location, and nginx's answer to that is a 413 the visitor reads as "the
// file is too large".  Held here, in both flows:
//
//   - the daemon is asked about it as about a smaller one, by its method, its
//     address and its original, and without the body; its answer goes out;
//   - what the site refuses for its size stays refused, and so does a body
//     over 4 MB sent to /unmask/ itself, with the daemon asked for neither;
//   - with the daemon down the site is not sent a form without its body.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxChallengesAnUploadOfAnySize(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	const small, large = 1 << 20, 5 << 20
	pass := "Cookie: _bv=" + mintPowPass(t, "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local", time.Now().Unix()) + "\r\n"
	for _, mode := range flows {
		t.Run("rate_compose_mode="+mode, func(t *testing.T) {
			d := newAskedDaemon(t)
			// A cap that counts the holders of a pass as well: two uploads
			// a minute.
			port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+mode+"\n"+
				"rate_limit:\n  zones:\n    - name: capped\n      requests_per_min: 1\n      burst: 1\n      challenge_mode: deny\n      path_patterns: ['^/capped/']\n",
				uploadLocations, d.port())
			check := func(what, answer, wantAnswer, wantAsked string) {
				t.Helper()
				if !strings.HasPrefix(answer, wantAnswer) {
					t.Errorf("%s: answered %.60q, want %q", what, answer, wantAnswer)
				}
				if asked := d.take(); asked != wantAsked {
					t.Errorf("%s: the daemon was asked %q, want %q", what, asked, wantAsked)
				}
			}
			send := func(target string, size int, hdr string) string {
				t.Helper()
				return sendUpload(t, port, target, size, hdr, false)
			}

			const challenge = "403 CHALLENGE"
			check("an upload the site takes", send("/photos/up?x=1", large, ""),
				challenge, "POST /unmask/challenge/ for /photos/up?x=1, 0 bytes")
			check("the same, sent in chunks", sendUpload(t, port, "/photos/up?x=1", large, "", true),
				challenge, "POST /unmask/challenge/ for /photos/up?x=1, 0 bytes")
			check("one under the limit", send("/photos/up?x=1", small, ""),
				challenge, fmt.Sprintf("POST /unmask/challenge/ for /photos/up?x=1, %d bytes", small))
			check("one the site itself refuses", send("/notes/up", large, ""), "413 ", "")
			check("the challenge's own address", send("/unmask/challenge/", large, ""), "413 ", "")
			check("another of the daemon's addresses", send("/unmask/api/verify", large, ""), "413 ", "")
			check("a visitor with a pass", send("/photos/up?x=1", large, pass), "200 SITE POST /photos/up x=1", "")

			// Over the cap, where the daemon says what the answer is.  In the
			// classic flow the request comes to it through an error_page of
			// its own (429), and nginx follows no second one: the 413 stays.
			for i := 0; i < 2; i++ {
				check("an upload under the cap", send("/capped/up", small, pass), "200 SITE", "")
			}
			if mode == "never" {
				check("one over the cap", send("/capped/up", large, pass), "413 ", "")
			} else {
				check("one over the cap", send("/capped/up", large, pass),
					challenge, "POST /unmask/_rl/capped/up for /capped/up, 0 bytes")
			}

			// The daemon goes away.  A small form is replayed to the site
			// (TestNginxFailsOpenOnlyForADaemonItCouldNotReach); the body of
			// this one is gone by the time nginx finds nobody to ask.
			d.Close()
			check("an upload with the daemon down", send("/photos/up?x=1", large, ""), "502 ", "")
		})
	}
}

// TestNginxVerifiesAnUploadOfAnySize: the same upload with a signature (Web
// Bot Auth) or a token (Privacy Pass), which nginx takes to the daemon ahead
// of the challenge, by a detour through two locations of unmask's own.  The
// server block's limit -- 1 MB unless the site says otherwise -- applies to
// neither: what is verified reaches the site, whose own limit is the one
// that counts, and what is not meets the challenge like any other upload --
// or, with the daemon down, reaches the site like any other form.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxVerifiesAnUploadOfAnySize(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	if nginxCode.Load() < 1_011_007 {
		// The maps of both features are volatile, a word nginx learned in
		// 1.11.7: an older one loads a configuration with neither.
		t.Log("nginx before 1.11.7 takes neither a signature nor a token")
		return
	}
	const large = 5 << 20
	for _, mode := range flows {
		for _, c := range []struct{ what, good, bad string }{
			{"a signature", "Signature-Input: sig1=();tag=\"good\"\r\nSignature: sig1=:AA==:\r\n", "Signature-Input: sig1=();tag=\"bad\"\r\nSignature: sig1=:AA==:\r\n"},
			{"a token", "Authorization: PrivateToken token=good\r\n", "Authorization: PrivateToken token=bad\r\n"},
		} {
			t.Run("rate_compose_mode="+mode+"/"+c.what, func(t *testing.T) {
				d := newAskedDaemon(t)
				port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+mode+"\n"+
					"  advanced_enabled: true\n  web_bot_auth:\n    enabled: true\n  privacy_pass:\n    enabled: true\n",
					uploadLocations, d.port())
				const check = "GET /unmask/api/check for "
				for _, r := range []struct{ what, target, hdr, answer, asked string }{
					{"verified", "/photos/up?x=1", c.good, "200 SITE POST /photos/up x=1", check + "/photos/up?x=1, 0 bytes"},
					{"verified, and over the site's own limit", "/notes/up", c.good, "413 ", check + "/notes/up, 0 bytes"},
					{"not verified", "/photos/up?x=1", c.bad, "403 CHALLENGE",
						check + "/photos/up?x=1, 0 bytes; POST /unmask/challenge/ for /photos/up?x=1, 0 bytes"},
				} {
					if got := sendUpload(t, port, r.target, large, r.hdr, false); !strings.HasPrefix(got, r.answer) {
						t.Errorf("%s: answered %.60q, want %q", r.what, got, r.answer)
					}
					if asked := d.take(); asked != r.asked {
						t.Errorf("%s: the daemon was asked %q, want %q", r.what, asked, r.asked)
					}
				}
				d.Close()
				const want = "200 SITE POST /photos/up x=1"
				if got := sendUpload(t, port, "/photos/up?x=1", 1<<10, c.good, false); !strings.HasPrefix(got, want) {
					t.Errorf("a small one with the daemon down: answered %.60q, want %q", got, want)
				}
			})
		}
	}
}

// uploadLocations: what the site takes, beside the "/" every test has.
const uploadLocations = `
        location /photos/ { client_max_body_size 50m; include DIR/protect.inc; try_files /__no_such_file__ @site; }
        location /capped/ { client_max_body_size 50m; include DIR/protect.inc; try_files /__no_such_file__ @site; }
        location /notes/  { client_max_body_size 2m;  include DIR/protect.inc; try_files /__no_such_file__ @site; }
`

// nginxFlows returns the nginx under test, its module and the values of
// nginx.rate_compose_mode it can run, and has the render follow its version.
// Without one it skips the test.
func nginxFlows(t *testing.T) (bin, mod string, flows []string) {
	t.Helper()
	bin, mod = os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	out, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -v: %v\n%s", bin, err, out)
	}
	composeOK, version, ok := parseNginxDryRun(string(out))
	if !ok {
		t.Fatalf("no version in %q", out)
	}
	was := nginxCode.Load()
	SetNginxVersion(version)
	t.Cleanup(func() { nginxCode.Store(was) })
	flows = []string{"never"}
	if composeOK {
		flows = append(flows, "always")
	}
	return bin, mod, flows
}

// askedDaemon stands in for the admin daemon: it writes down every request,
// refuses a visitor the way a challenge does, and at the address the
// detours ask vouches for what says "good".
type askedDaemon struct {
	*httptest.Server
	mu    sync.Mutex
	asked []string
}

func newAskedDaemon(t *testing.T) *askedDaemon {
	t.Helper()
	d := &askedDaemon{}
	d.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		d.mu.Lock()
		d.asked = append(d.asked, fmt.Sprintf("%s %s for %s, %d bytes", r.Method, r.URL.Path, r.Header.Get("X-Original-URI"), n))
		d.mu.Unlock()
		if r.URL.Path != "/unmask/api/check" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "CHALLENGE\n")
			return
		}
		switch {
		case strings.Contains(r.Header.Get("Signature-Input"), "good"):
			w.Header().Set("X-Unmask-Action", "pass")
			w.Header().Set("X-Unmask-Reason", "signed_agent:test")
		case strings.HasSuffix(r.Header.Get("Authorization"), "good"):
			w.Header().Set("X-Unmask-Action", "pass")
			w.Header().Set("X-Unmask-Reason", "privacy_pass:test")
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(d.Close)
	return d
}

func (d *askedDaemon) port() int { return d.Listener.Addr().(*net.TCPAddr).Port }

// take returns what the daemon was asked since the last call.
func (d *askedDaemon) take() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	asked := strings.Join(d.asked, "; ")
	d.asked = nil
	return asked
}

// sendUpload posts size bytes to target, hdr among its header lines, with the
// length said ahead or in chunks, and returns "<status> <body>".
func sendUpload(t *testing.T, port int, target string, size int, hdr string, chunked bool) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	// nginx answers while the body is still on its way, and a browser reads
	// that answer: so the body goes out beside the reading here too.
	go func() {
		w := bufio.NewWriter(c)
		framing := "Content-Length: " + strconv.Itoa(size)
		if chunked {
			framing = "Transfer-Encoding: chunked"
		}
		fmt.Fprintf(w, "POST %s HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n%s\r\n%s\r\n", target, framing, hdr)
		piece := bytes.Repeat([]byte("a"), 64<<10)
		for left := size; left > 0; left -= len(piece) {
			piece = piece[:min(left, len(piece))]
			if chunked {
				fmt.Fprintf(w, "%x\r\n%s\r\n", len(piece), piece)
			} else {
				_, _ = w.Write(piece)
			}
		}
		if chunked {
			_, _ = io.WriteString(w, "0\r\n\r\n")
		}
		_ = w.Flush()
	}()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return strconv.Itoa(resp.StatusCode) + " " + strings.TrimSpace(string(body))
}
