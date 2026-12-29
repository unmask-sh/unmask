package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// vouchingHandler: Web Bot Auth and Privacy Pass on, on an nginx that asks
// about them, with an agent whose signatures are allowed and an issuer whose
// tokens are trusted.
func vouchingHandler(t *testing.T) (*Handler, *signingAgent, *tokenIssuer) {
	t.Helper()
	h := newTestHandler(t)
	a, wv := newSigningAgent(t)
	ti, pv := newTokenIssuer(t)
	h.WebBotAuth, h.PrivacyPass = wv, pv
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Nginx.RateComposeMode = "always"
		s.Nginx.AdvancedEnabled = true
		s.Nginx.WebBotAuth.Enabled = true
		s.Nginx.WebBotAuth.AllowedOperators = []string{a.operator}
		s.Nginx.PrivacyPass.Enabled = true
	})
	return h, a, ti
}

// askedAbout: a request for the page /article/1 of checkHost as server.inc
// hands it to the daemon at addr, one of its own addresses, where a gate has
// sent it.  kinds is what nginx wants verified.
func askedAbout(t *testing.T, addr, kinds string, headers http.Header) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = checkHost
	for name, value := range map[string]string{
		"X-Original-URI": "/article/1", "X-Original-Host": checkHost, "X-Original-Method": http.MethodGet,
		"X-Original-IP": "203.0.113.50", "X-Real-IP": "203.0.113.50", "X-Banned": "0", "Accept": "text/html",
	} {
		r.Header.Set(name, value)
	}
	for name := range headers {
		r.Header.Set(name, headers.Get(name))
	}
	if kinds != "" {
		r.Header.Set(credentialHeader, kinds)
	}
	return r
}

// The answer to nginx about a credential that verifies is one line for nginx,
// and nothing nginx would take over into the site's own answer.  The rest gets
// what a request without a credential gets, and says nothing to nginx.
//
// Asked over a connection: net/http puts headers of its own on an answer.
func TestTheDaemonVouchesForWhatVerifies(t *testing.T) {
	h, a, ti := vouchingHandler(t)
	recorded := 0
	prev := events.OnInsert
	events.OnInsert = func(*events.Event) { recorded++ }
	t.Cleanup(func() { events.OnInsert = prev })
	mux := http.NewServeMux()
	mux.HandleFunc("/unmask/challenge/", h.ServeChallengeOrJSON)
	mux.HandleFunc("/unmask/_deny/", h.ServeAxisDeny)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	signature := func(host, nonce string) http.Header {
		r := httptest.NewRequest(http.MethodGet, "/article/1", nil)
		a.sign(r, host, nonce)
		return r.Header
	}
	token := func(host string) http.Header {
		return http.Header{"Authorization": {ti.authorization(t, host)}}
	}
	both := func(x, y http.Header) http.Header {
		z := x.Clone()
		for name := range y {
			z.Set(name, y.Get(name))
		}
		return z
	}
	for _, path := range []string{"/unmask/challenge/", "/unmask/_deny/article/1"} {
		n := path // a nonce is good for one of the two
		for _, c := range []struct {
			what, kinds string
			headers     http.Header
			to          string
		}{
			{"a signature", "signed", signature(checkHost, n+"1"), vouchedSigned},
			{"a token", "token", token(checkHost), vouchedToken},
			{"both", "signed,token", both(signature(checkHost, n+"2"), token(checkHost)), vouchedSigned},
			{"both, the token alone good", "signed,token", both(signature("other.example.com", n+"3"), token(checkHost)), vouchedToken},
			{"a signature for another site", "signed", signature("other.example.com", n+"4"), ""},
			{"a token for another site", "token", token("other.example.com"), ""},
			{"a good token, and nginx asks about the signature alone", "signed", both(signature("other.example.com", n+"5"), token(checkHost)), ""},
			{"a good signature, and nginx asks about the token alone", "token", signature(checkHost, n+"6"), ""},
			{"both good, and nginx asks about neither", "", both(signature(checkHost, n+"7"), token(checkHost)), ""},
			{"a word nginx does not use", "Signed, tokens", both(signature(checkHost, n+"8"), token(checkHost)), ""},
			{"nothing, and nginx asks", "signed,token", nil, ""},
		} {
			recorded = 0
			res, err := http.DefaultTransport.RoundTrip(askedAbout(t, srv.URL+path, c.kinds, c.headers))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if got := res.Header.Get("X-Accel-Redirect"); got != c.to {
				t.Errorf("%s, %s: nginx is sent to %q, want %q", path, c.what, got, c.to)
			}
			if c.to == "" {
				if res.StatusCode/100 != 4 || !strings.Contains(string(body), "<html") || res.Header.Get("Content-Type") == "" {
					t.Errorf("%s, %s: %d, %.60q; want the page anybody else gets", path, c.what, res.StatusCode, body)
				}
				continue
			}
			var names []string
			for name := range res.Header {
				names = append(names, name)
			}
			slices.Sort(names)
			if !slices.Equal(names, []string{"Content-Length", "Date", "X-Accel-Redirect"}) {
				t.Errorf("%s, %s: the answer has the headers %v", path, c.what, names)
			}
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("%s, %s: %d for an nginx that does not go on, want 403", path, c.what, res.StatusCode)
			}
			if recorded != 0 {
				t.Errorf("%s, %s: %d events for a request nobody stopped", path, c.what, recorded)
			}
		}
	}
}

// Who does not get as far as being asked about spends nothing: a banned
// client, and a request from an nginx that is not told to ask, which lets the
// header a client wrote itself through to here.
func TestACredentialNobodyMayAskAboutIsLeftUnspent(t *testing.T) {
	h, a, ti := vouchingHandler(t)
	headers := func() http.Header {
		r := httptest.NewRequest(http.MethodGet, "/article/1", nil)
		a.sign(r, checkHost, "nonce-unspent")
		r.Header.Set("Authorization", ti.authorization(t, checkHost))
		return r.Header
	}()
	sentOn := func() string {
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, askedAbout(t, "/unmask/challenge/", "signed,token", headers))
		return w.Header().Get("X-Accel-Redirect")
	}
	headers.Set("X-Banned", "1")
	if to := sentOn(); to != "" {
		t.Errorf("a banned client is sent to %s", to)
	}
	headers.Set("X-Banned", "0")
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Nginx.RateComposeMode = "never" })
	if to := sentOn(); to != "" {
		t.Errorf("an nginx without the location is sent to %s", to)
	}
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Nginx.RateComposeMode = "always" })
	for _, want := range []string{vouchedSigned, vouchedToken, ""} {
		if to := sentOn(); to != want {
			t.Errorf("sent to %q, want %q: the signature was still good, then the token, then neither", to, want)
		}
	}
}

// The names on both sides: nginx answers a redirect to a location it does not
// have with a 500.
func TestServerIncHasTheLocationsTheDaemonNames(t *testing.T) {
	b, err := os.ReadFile("../nginxconf/templates/server.inc.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{vouchedSigned, vouchedToken} {
		if strings.Count(string(b), "\nlocation "+name+" {\n") != 1 {
			t.Errorf("server.inc has no location %s", name)
		}
	}
	if !strings.Contains(string(b), "proxy_set_header   "+credentialHeader+" $unmask_credential;") {
		t.Errorf("server.inc does not send %s", credentialHeader)
	}
}

// A token is minted for the answer that offers it: none is offered where nginx
// would not ask about the one that comes back.
func TestNoTokenIsOfferedWhereNobodyAsksAboutIt(t *testing.T) {
	h, _, _ := vouchingHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Nginx.PrivacyPass.Issuers = []settings.PrivacyPassIssuer{{Name: "issuer.example", Key: rsassaPSSSPKIForTest(t)}}
	})
	for mode, want := range map[string]int{"always": http.StatusUnauthorized, "never": http.StatusForbidden} {
		h.updateSettingsInMemory(func(s *settings.Settings) { s.Nginx.RateComposeMode = mode })
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, askedAbout(t, "/unmask/challenge/", "", nil))
		if offered := w.Header().Get("WWW-Authenticate") != ""; w.Code != want || offered != (want == http.StatusUnauthorized) {
			t.Errorf("rate_compose_mode %s: %d, a token offered: %v", mode, w.Code, offered)
		}
	}
}
