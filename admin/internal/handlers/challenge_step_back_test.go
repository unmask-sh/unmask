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
// a page with no original is a direct hit on the challenge or forward-auth,
// which is frozen.
func TestChallengeStepBackOnlyForAKnownGET(t *testing.T) {
	h := newTestHandler(t)
	for _, c := range []struct {
		name, method, target string
		want                 string
	}{
		{"a GET of a protected page", "GET", "/unmask/challenge/?_orig=%2Fnews%2F1%3Fp%3D2", "/*__STEP_BACK__*/1"},
		{"no original (forward-auth, a direct hit)", "GET", "/unmask/challenge/", "/*__STEP_BACK__*/0"},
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
}

// The address behind a pass can be a file: the browser hands it to its
// downloads and keeps on screen the page that asked for it, which went on
// saying the site was loading (challenge.js showStayed has the account).  The
// relay says what the challenge page hands it under "stay" in the mark, and
// keeps under "stayed" that it has said so: one name on each side, or the
// relay is a spinner again, and a reload of it fetches the file again.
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
		"msg: t.stayed, back: t.stayBack, again: t.stayAgain",
		"function showStayed(",
		// A file's address does not step back: its entry would sit behind
		// the relay, for the Back button to fetch again.
		"if (fileLike(location.pathname)) return false;",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("challenge.js no longer has %q", want)
		}
	}
	for _, want := range []string{"mark.stay ", "mark.stayed", "stay.msg", "stay.back", "stay.again"} {
		if !strings.Contains(relay, want) {
			t.Errorf("back.html no longer reads %q", want)
		}
	}
}
