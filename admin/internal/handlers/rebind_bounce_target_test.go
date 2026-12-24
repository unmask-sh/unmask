package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A silent rebind sends the visitor to the page they asked for, whole.  It
// sent them to the first 200 bytes of its URL -- the length the event row
// keeps -- so a page with a longer query came back as another page, and a URL
// cut inside a percent escape as nginx's 400.  A redirect names the page; one
// whose address is too long for a header is named in the body of a page.
func TestRebindSendsTheVisitorToTheWholeURL(t *testing.T) {
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140 Safari/537.36"
	const ja4 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"
	// 190 bytes of path and query, then a percent-escaped character across
	// byte 200, then more.
	long := "/search?q=" + strings.Repeat("a", 180) + "%E3%81%82%E3%81%84&page=2&utm_source=" + strings.Repeat("s", 120)
	if len(long) < 300 {
		t.Fatalf("the test's URL is %d bytes; it has to be well past 200", len(long))
	}

	handOver := func(t *testing.T, orig string) *httptest.ResponseRecorder {
		t.Helper()
		h := newRebindTestHandler(t)
		req := httptest.NewRequest(http.MethodGet, "https://example.com/unmask/challenge/?_orig="+url.QueryEscape(orig), nil)
		req.Host = "example.com"
		req.Header.Set("X-Real-IP", "203.0.113.5")
		req.Header.Set("User-Agent", ua)
		req.Header.Set("X-Client-JA4", ja4)
		req.Header.Set("X-JA4-Verdict", "ok")
		req.AddCookie(&http.Cookie{Name: "_bvj", Value: cookies.IssueJValue("test-secret",
			cookies.FingerprintHash(ja4), cookies.FingerprintHash(ua),
			"linrebind0000000000000000", 0, "example.com", "captcha")})
		rr := httptest.NewRecorder()
		if !h.tryRebind(rr, req, "default", "bttest00.bounce") {
			t.Fatal("the rebind was refused; this test needs one that passes")
		}
		return rr
	}

	for _, page := range []string{long, "/" + strings.Repeat("a", locationMax-1)} {
		rr := handOver(t, page)
		if rr.Code != http.StatusTemporaryRedirect || rr.Header().Get("Location") != page {
			t.Errorf("a page of %d bytes: status %d, Location of %d bytes, want the 307 to the whole of it", len(page), rr.Code, len(rr.Header().Get("Location")))
		}
		if rr.Header().Get("Cache-Control") != "no-store" || rr.Header().Get("X-Unmask-Mode") != "rebind" {
			t.Errorf("a page of %d bytes: Cache-Control %q, X-Unmask-Mode %q", len(page), rr.Header().Get("Cache-Control"), rr.Header().Get("X-Unmask-Mode"))
		}
	}
	for _, page := range []string{"/" + strings.Repeat("a", locationMax), "/" + strings.Repeat("a", rebindOrigMax-1)} {
		rr := handOver(t, page)
		if rr.Code != http.StatusOK || rr.Header().Get("Location") != "" || bounceTargetOf(t, rr) != page {
			t.Errorf("a page of %d bytes: status %d, Location of %d bytes, want the page that names it in its body", len(page), rr.Code, len(rr.Header().Get("Location")))
		}
		if !strings.Contains(rr.Body.String(), `content="0; url=`) {
			t.Error("the bounce page's meta refresh names no URL")
		}
	}

	// Still never off this site, and nothing absurd echoed into the page.
	for _, orig := range []string{"https://evil.example/x", "//evil.example/x", `/\evil.example`, "/\t/evil.example", "/" + strings.Repeat("a", rebindOrigMax)} {
		rr := handOver(t, orig)
		if target := bounceTargetOf(t, rr); rr.Code != http.StatusOK || rr.Header().Get("Location") != "" || target != "" {
			t.Errorf("_orig=%.40q…: status %d, Location %.60q, the page names %.60q as its target, want none", orig, rr.Code, rr.Header().Get("Location"), target)
		}
	}
}

// Where a page does the handing over (an address too long for a redirect's
// header), it sends the browser on by a script, and the part of the address
// after "#" -- a section of the page, a single-page app's route -- is on the
// browser's side only: the script takes it along, or the visitor comes out at
// the top of the page, or on the app's first screen.  An address that differs
// from the bounce page's own only in that part would load nothing, so the
// entry takes another query first.  (What a browser makes of it:
// e2e/ui/fragment-kept.test.js.)
func TestTheBounceTakesTheFragmentAlong(t *testing.T) {
	h := newRebindTestHandler(t)
	h.SetSettings(settings.Settings{Secret: settings.Secret{BVSecret: "test-secret"}, Server: settings.Server{BasePath: "/unmask"}})
	for _, orig := range []string{"/app?tab=1", "/app", ""} {
		rr := httptest.NewRecorder()
		h.serveBounce(rr, orig, "rebind")
		body := rr.Body.String()
		at := 0
		for _, step := range []string{
			"h=location.hash",
			`t="/";h=""`, // the challenge's own address: no page's fragment
			`if(h){try{history.replaceState(history.state,"",t+(t.indexOf("?")<0?"?":"&"));t+=h}catch(e){}}`,
			"location.replace(t)",
		} {
			i := strings.Index(body[at:], step)
			if i < 0 {
				t.Fatalf("orig %q: the bounce page has no %q where it belongs: %s", orig, step, body)
			}
			at += i + len(step)
		}
	}
}
