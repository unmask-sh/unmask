package handlers

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/assets"
)

// A passed challenge leaves by stepping back to the entry the visitor arrived
// on, so the page they asked for keeps its referrer (challenge.js
// returnToArrival).  The server allows that only for a GET of a page whose
// original it knows: going back to a POST entry asks to resend the form, and
// a page with no original is a direct hit on the challenge.
func TestChallengeStepBackOnlyForAKnownGET(t *testing.T) {
	h := newTestHandler(t)
	for _, c := range []struct {
		name, method, target string
		want                 string
	}{
		{"a GET of a protected page", "GET", "/unmask/challenge/?_orig=%2Fnews%2F1%3Fp%3D2", "/*__STEP_BACK__*/1"},
		{"no original (a direct hit)", "GET", "/unmask/challenge/", "/*__STEP_BACK__*/0"},
		{"a POST", "POST", "/unmask/challenge/?_orig=%2Fform", "/*__STEP_BACK__*/0"},
	} {
		req := httptest.NewRequest(c.method, c.target, nil)
		req.Header.Set("Sec-Fetch-Dest", "document")
		w := httptest.NewRecorder()
		h.ServeChallenge(w, req)
		if body := w.Body.String(); !strings.Contains(body, c.want) {
			t.Errorf("%s: the page does not carry %s", c.name, c.want)
		}
	}
}

// A page left on screen by a download steps back by itself only when the
// browser counted the visit to the visitor: it says so on the request
// (Sec-Fetch-User: ?1), and the page is told in window.UNMASK.by_user.  A
// request without the header -- the refresh of the page before, a browser
// that sends none -- leaves the step to the visitor.
func TestChallengeSaysWhetherTheVisitorStartedTheVisit(t *testing.T) {
	h := newTestHandler(t)
	page, err := assets.Static.ReadFile("static/challenge.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "by_user: /*__BY_USER__*/0,") {
		t.Fatal("challenge.html no longer carries by_user: /*__BY_USER__*/0")
	}
	for _, c := range []struct {
		name, user string
		want       string
	}{
		{"a link the visitor followed", "?1", "by_user: /*__BY_USER__*/1,"},
		{"no word from the browser", "", "by_user: /*__BY_USER__*/0,"},
		{"a header that says no", "?0", "by_user: /*__BY_USER__*/0,"},
		{"a header that says something else", "1", "by_user: /*__BY_USER__*/0,"},
	} {
		req := httptest.NewRequest("GET", "/unmask/challenge/?_orig=%2Fdown%2Fa.zip", nil)
		req.Header.Set("Sec-Fetch-Dest", "document")
		if c.user != "" {
			req.Header.Set("Sec-Fetch-User", c.user)
		}
		w := httptest.NewRecorder()
		h.ServeChallenge(w, req)
		if body := w.Body.String(); !strings.Contains(body, c.want) {
			t.Errorf("%s: the page does not carry %s", c.name, c.want)
		}
	}
}

// The http side of a site that answers on https too: the page's script takes a
// name it cannot set in the cookie jar for a pass of the https side, and goes
// there (challenge.js passIsOnHttps).  A proxy that makes every cookie
// HttpOnly looks the same to it.  Only that one comes with the request, and
// the page says so.
func TestChallengeSaysWhetherTheRequestHadAPass(t *testing.T) {
	h := newTestHandler(t)
	for cookie, want := range map[string]string{
		"":                "bv_sent: /*__BV_SENT__*/0,",
		"_bvj=x; theme=1": "bv_sent: /*__BV_SENT__*/0,",
		"_bv=stale":       "bv_sent: /*__BV_SENT__*/1,",
	} {
		req := httptest.NewRequest("GET", "/unmask/challenge/?_orig=%2F", nil)
		req.Header.Set("Sec-Fetch-Dest", "document")
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		h.ServeChallenge(w, req)
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("with the cookies %q the page does not carry %s", cookie, want)
		}
	}
}

func TestBackRelayPage(t *testing.T) {
	h := newTestHandler(t)
	w := httptest.NewRecorder()
	h.ServeBackRelay(w, httptest.NewRequest("GET", "/unmask/static/back.html", nil))
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	for k, want := range map[string]string{
		"Content-Type":  "text/html; charset=utf-8",
		"Cache-Control": "no-store",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	if !strings.Contains(w.Header().Get("X-Robots-Tag"), "noindex") {
		t.Error("the relay must not be indexed")
	}
	if body := w.Body.String(); !strings.Contains(body, "history.back()") || !strings.Contains(body, "location.replace(to)") {
		t.Error("the relay must step back, and go to the page when it cannot")
	}
}

// The challenge page leaves its target in sessionStorage and the relay reads
// it back: the two must use one key, or the relay never steps back.
func TestStepBackKeySharedWithTheRelay(t *testing.T) {
	js, err := assets.Static.ReadFile("static/challenge.js")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := assets.Static.ReadFile("static/back.html")
	if err != nil {
		t.Fatal(err)
	}
	const key = `'unmask_back'`
	if !strings.Contains(string(js), "var KEY = "+key) || !strings.Contains(string(relay), "getItem("+key+")") {
		t.Errorf("challenge.js and back.html must both use %s", key)
	}
	if !strings.Contains(string(js), "location.replace('/unmask/static/back.html')") {
		t.Error("challenge.js must step through the relay the daemon serves")
	}
	// The fragment of the page's address, for a relay that cannot step back
	// and loads the address itself: under one name on each side as well.
	if !strings.Contains(string(js), "{ to: to, hash: location.hash, ") || !strings.Contains(string(relay), "to += mark.hash;") {
		t.Error("the mark no longer hands the relay the fragment of the page's address")
	}
}

// The address behind a pass can be a file: the browser hands it to its
// downloads and keeps on screen the page that asked for it, which went on
// saying the site was loading (challenge.js "leave" has the account).  The
// relay says what the challenge page hands it under "stay" in the mark, and
// keeps under "stayed" that it has said so: one name on each side, or the
// relay is a spinner again, and a reload of it fetches the file again.
//
// nginx says when the answer is a download, in a cookie both pages write and
// read under one name and in one form, which is the form http.inc answers
// (TestTheDownloadAnswerIsForThePagesOwnMark in nginxconf holds that side):
// the mark is eight characters, the answer "a." or "f." before them.
func TestStayedNoticeSharedWithTheRelay(t *testing.T) {
	jsb, err := assets.Static.ReadFile("static/challenge.js")
	if err != nil {
		t.Fatal(err)
	}
	relayb, err := assets.Static.ReadFile("static/back.html")
	if err != nil {
		t.Fatal(err)
	}
	js, relay := string(jsb), string(relayb)
	for _, want := range []string{
		"stay: stayNow()", // the mark carries the strings
		"msg: t.stayed, go: t.started, back: t.stayBack, again: t.stayAgain",
		"function showStayed(",
		// The mark and its answer.
		"document.cookie = '_bvd=' + v + ';path=/;max-age=' + age + ';SameSite=Lax';",
		"n = n.slice(0, 8);",
		"if (v === 'a.' + n || v === 'f.' + n) {",
		// A file's address does not step back: its entry would sit behind
		// the relay, for the Back button to fetch again.
		"if (fileLike(location.pathname)) return false;",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("challenge.js no longer has %q", want)
		}
	}
	for _, want := range []string{
		"mark.stay ", "mark.stayed", "mark.went", "stay.msg", "stay.go", "stay.back", "stay.again",
		"document.cookie = '_bvd=' + v + ';path=/;max-age=' + age + ';SameSite=Lax';",
		"id = id.slice(0, 8);",
		"if (v === 'a.' + id || v === 'f.' + id) {",
	} {
		if !strings.Contains(relay, want) {
			t.Errorf("back.html no longer reads %q", want)
		}
	}
	// Both pages step back by themselves on the same browsers, and no
	// others: a desktop Chromium, by the platform it names and the pointer
	// it has; and only for a visit the visitor started, which the challenge
	// page hands the relay as stay.by.
	for _, desktop := range []string{
		`ua.mobile === false && /^(?:Windows|macOS|Linux|Chrome OS|Chromium OS)$/.test(ua.platform || '') &&`,
		`window.matchMedia('(hover: hover) and (pointer: fine)').matches &&`,
	} {
		if !strings.Contains(js, desktop) || !strings.Contains(relay, desktop) {
			t.Errorf("challenge.js and back.html no longer hold the step back to %q", desktop)
		}
	}
	for _, want := range []string{
		"!!window.UNMASK && window.UNMASK.by_user === 1 &&",
		"by: (window.UNMASK && window.UNMASK.by_user === 1) ? 1 : 0,",
		"me.stepped = true;",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("challenge.js no longer has %q", want)
		}
	}
	for _, want := range []string{"!!stay && stay.by === 1 &&", "me.stepped = true;"} {
		if !strings.Contains(relay, want) {
			t.Errorf("back.html no longer has %q", want)
		}
	}
	// The page's own step taken, neither link takes another: the back link
	// and "Open it again" both stand behind the same check.
	if n := strings.Count(js, "if (dlStepped()) return;"); n != 2 {
		t.Errorf("challenge.js holds %d of its 2 links back once it has stepped", n)
	}
	if n := strings.Count(relay, "if (dl && dl.stepped) return;"); n != 2 {
		t.Errorf("back.html holds %d of its 2 links back once it has stepped", n)
	}
	// Every language says both lines: the one the clock gives, and the one
	// nginx's word gives.
	if a, b := strings.Count(js, ",stayed:'"), strings.Count(js, ",started:'"); a == 0 || a != b {
		t.Errorf("challenge.js has %d languages with the clock's line and %d with nginx's", a, b)
	}
}
