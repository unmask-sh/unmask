package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

var pageThemeRe = regexp.MustCompile(`theme: /\*__THEME__\*/"([^"]*)"`)

// asked is a request as nginx's challenge route has it: target is what the
// daemon is asked for, original the address the visitor asked for.
func asked(method, target, original, dest string) *http.Request {
	r := httptest.NewRequest(method, "https://example.com"+target, nil)
	if method == http.MethodPost {
		r = httptest.NewRequest(method, "https://example.com"+target, strings.NewReader("a=1"))
	}
	r.Host = "example.com"
	r.Header.Set("X-Real-IP", "203.0.113.5")
	r.Header.Set("User-Agent", hdrTestUA)
	r.Header.Set("X-Client-JA4", hdrTestJA4)
	r.Header.Set("X-Original-Host", "example.com")
	r.Header.Set("X-Original-URI", original)
	r.Header.Set("Sec-Fetch-Dest", dest)
	r.Header.Set("Accept", map[string]string{"document": "text/html"}[dest])
	return r
}

func passHandler(t *testing.T) *Handler {
	h := newRebindTestHandler(t)
	h.SetSettings(settings.Settings{Secret: settings.Secret{BVSecret: "test-secret"}, Server: settings.Server{BasePath: "/unmask"}})
	return h
}

// The visitor's own query is on the challenge route behind _orig (nginx
// appends the page's arguments to the rewrite), and on the rate route as it
// was sent.  A page of the site that has an argument named like one of the
// challenge's switches is an ordinary page: its form is handed over in place
// and its challenge is the site's own, in the site's theme.
func TestAPagesOwnQueryIsNoSwitchOfTheChallenges(t *testing.T) {
	h := passHandler(t)
	for _, q := range []string{"_preview=1", "_test_ja4=1", "_force=x"} {
		page := "/cart?" + q
		if r := asked(http.MethodPost, "/unmask/challenge/?_orig="+url.QueryEscape("/cart"), "/cart", "document"); !h.bodyRebindEligible(r, "example.com") {
			t.Fatal("a plain page's form is not eligible; the test's premise is gone")
		}
		if r := asked(http.MethodPost, "/unmask/challenge/?_orig="+url.QueryEscape(page)+"&"+q, page, "document"); !h.bodyRebindEligible(r, "example.com") {
			t.Errorf("a form posted to %s is not handed over in place: the page's own argument was read as the challenge's", page)
		}
		if r := asked(http.MethodPost, "/unmask/challenge/?"+q, "/unmask/challenge/?"+q, "document"); h.bodyRebindEligible(r, "example.com") {
			t.Errorf("?%s said to the challenge page itself is not its switch any more", q)
		}
	}

	serve := func(target, original string) string {
		w := httptest.NewRecorder()
		h.ServeChallenge(w, asked(http.MethodGet, target, original, "document"))
		return w.Body.String()
	}
	theme := func(page string) string {
		m := pageThemeRe.FindStringSubmatch(page)
		if m == nil {
			t.Fatal("the page names no theme")
		}
		return m[1]
	}
	plain := theme(serve("/unmask/challenge/?_orig=%2Flist", "/list"))
	other := "dark"
	if plain == other {
		other = "light"
	}
	if got := theme(serve("/unmask/challenge/?theme="+other, "/unmask/challenge/?theme="+other)); got != other {
		t.Fatalf("the preview's ?theme=%s shows %q; the test's premise is gone", other, got)
	}
	for target, original := range map[string]string{
		"/unmask/challenge/?_orig=" + url.QueryEscape("/list?theme="+other) + "&theme=" + other: "/list?theme=" + other,
		"/unmask/_rl/list?theme=" + other: "/list?theme=" + other,
	} {
		if got := theme(serve(target, original)); got != plain {
			t.Errorf("%s: the challenge is in the theme %q its page's own argument names, want the site's %q", original, got, plain)
		}
	}
}
