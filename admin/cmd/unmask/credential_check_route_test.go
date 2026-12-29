package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The credential check (how nginx had a Web Bot Auth signature or a Privacy
// Pass token verified until 0.1.64, and still does until it is reloaded after
// the update) has one path.  It was forward-auth mode's decision endpoint, which
// acted on the X-Original-* headers of its caller, so the fronts kept
// visitors off it by naming that path; /api/{site}/check was a second one,
// which every front proxied through with the visitor's own headers.

func TestCredentialCheckIsRegisteredOnOnePath(t *testing.T) {
	s, _, mux := routeFixture(t)
	base := s.Server.BasePath
	var got []string
	for _, p := range routePatterns(t, mux) {
		if strings.HasSuffix(p, "/check") {
			got = append(got, p)
		}
	}
	want := []string{"GET " + base + "/api/check", "POST " + base + "/api/check"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("routes ending in /check:\n  %s\nwant only:\n  %s\n(a second path to the check is one the fronts do not block)",
			strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestCredentialCheckAliasIsGone(t *testing.T) {
	s, h, mux := routeFixture(t)
	base := s.Server.BasePath
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, path := range []string{"/api/default/check", "/api/x/check", "/api/check/", "/api/check/x"} {
			req := httptest.NewRequest(method, base+path, nil)
			req.Header.Set("X-Original-IP", "203.0.113.222")
			req.Header.Set("X-Original-URI", "/wp-login.php")
			req.Header.Set("X-Original-Host", "www.example.com")
			if rec := serve(mux, req); rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: got %d, want 404", method, path, rec.Code)
			}
		}
	}
	// Nothing above reached a handler: the fixture starts without a ban,
	// and the address the headers named did not get one.
	var n int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n); err != nil {
		t.Fatalf("count bans: %v", err)
	}
	if n != 0 {
		t.Fatalf("a request to a path that is not the check left %d ban(s)", n)
	}
}

// A forward-auth configuration left behind still calls the path on every
// request it guards, and treats anything but a 2xx, 401 or 403 as an error:
// the packaged nginx one turns a 404 into a 500 for the visitor.  So the
// route answers it -- with a pass, as forward-auth mode is gone -- and
// bans, records and counts nothing for the trap the headers name.
func TestCheckAnswersALeftoverForwardAuthConfigWithAPass(t *testing.T) {
	s, h, mux := routeFixture(t)
	base := s.Server.BasePath
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, base+"/api/check", nil)
		req.Header.Set("X-Original-IP", "203.0.113.222")
		req.Header.Set("X-Original-URI", "/wp-login.php")
		req.Header.Set("X-Original-Host", "www.example.com")
		req.Header.Set("X-Original-UA", "curl/8.0")
		rec := serve(mux, req)
		if rec.Code != http.StatusOK || rec.Header().Get("X-Unmask-Action") != "pass" {
			t.Errorf("%s: %d, X-Unmask-Action %q; want 200 and pass", method, rec.Code, rec.Header().Get("X-Unmask-Action"))
		}
	}
	for _, table := range []string{"unmask_ban", "unmask_event"} {
		var n int
		if err := h.DB.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if n != 0 {
			t.Errorf("the check left %d row(s) in %s", n, table)
		}
	}
}
