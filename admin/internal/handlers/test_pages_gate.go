package handlers

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The gate of the public test pages (/unmask/test/...): the operator publishes
// them, for everyone or behind a password (HTTP Basic Auth), and with or
// without the choice of a site.
//
// The page of a chosen site (/unmask/test/site/{site}/) shows that site's
// settings, and what the page calls is answered by them: the CAPTCHA's kind and
// threshold (/unmask/api/{site}/verify), the logo.  All of it is behind the
// same gate (testSiteOverride) -- the page was open without the password, and
// its calls were judged by the site they named, the one with the weakest
// CAPTCHA if a client liked.

// testPages is how the public test pages stand to a request.
type testPages int

const (
	testPagesClosed testPages = iota // off, or behind a password of which this host has only the mask
	testPagesLocked                  // on, and the request does not carry the password
	testPagesOpen
)

// publicTestPages reports how the public test pages of the host r came to
// stand to it, and that host's settings.
func (h *Handler) publicTestPages(r *http.Request) (testPages, settings.ChallengeValues) {
	ch := h.cfg().Challenge.Resolve(siteFromRequest(r))
	if !ch.IsPublicTestPages() || ch.TestPagesClosed() {
		return testPagesClosed, ch
	}
	pw := strings.TrimSpace(ch.PublicTestPagesPassword)
	if pw == "" {
		return testPagesOpen, ch
	}
	// Constant-time compare so a remote attacker cannot probe the password
	// one byte at a time by timing responses.
	if _, got, ok := r.BasicAuth(); ok && subtle.ConstantTimeCompare([]byte(got), []byte(pw)) == 1 {
		return testPagesOpen, ch
	}
	return testPagesLocked, ch
}

// PublicTestGate: gate for the public side (/unmask/test/*).  Returns 404
// unless settings.Challenge.PublicTestPages is true.  When the per-site
// PublicTestPagesPassword is also set, the request must additionally carry
// HTTP Basic Auth whose password matches (username is ignored).  Not used
// on the admin side (/unmask/admin/test/*).
func (h *Handler) PublicTestGate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch state, _ := h.publicTestPages(r); state {
		case testPagesClosed:
			http.NotFound(w, r)
		case testPagesLocked:
			w.Header().Set("WWW-Authenticate", `Basic realm="unmask test pages", charset="UTF-8"`)
			http.Error(w, "auth required", http.StatusUnauthorized)
		default:
			next(w, r)
		}
	}
}

// SiteTestGate is PublicTestGate for the page of a chosen site
// (/unmask/test/site/{site}/).  The admin's test page and the settings previews
// open it too: an admin session passes.  Where the public pages offer no choice
// of a site there is no such page.
func (h *Handler) SiteTestGate(next http.HandlerFunc) http.HandlerFunc {
	public := h.PublicTestGate(func(w http.ResponseWriter, r *http.Request) {
		_, ch := h.publicTestPages(r)
		if !ch.IsPublicTestPagesSitePicker() {
			http.NotFound(w, r)
			return
		}
		h.giveTestPass(w, r, ch)
		next(w, r)
	})
	return func(w http.ResponseWriter, r *http.Request) {
		if h.hasAdminSession(r) {
			next(w, r)
			return
		}
		public(w, r)
	}
}

// The test pass: a browser sends the password it was given for /unmask/test/ to
// what is under that path, and not to /unmask/api/{site}/ and
// /unmask/branding/{site}/, which the page calls.  So the page of a chosen site
// brings a cookie that says its reader had the password: "<exp>.<sig>", signed
// over the host and the password, good for an hour from the last page and for
// those calls alone -- the pages themselves ask for the password.
const (
	testPassCookie  = "unmask_test_pages"
	testPassTTL     = time.Hour
	testPassKeyInfo = "unmask test pages v1" // among the keys derived from admin_secret (sessionKeyInfo)
)

// testPassSig signs a test pass for the host site; "" with no key to sign with.
func (h *Handler) testPassSig(site, password, exp string) string {
	secret := h.adminSecret()
	if secret == "" {
		return ""
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, testPassKeyInfo, sha256.Size)
	if err != nil {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(exp + "|" + site + "|" + password))
	return hex.EncodeToString(m.Sum(nil))
}

// giveTestPass sets the cookie, where there is a password to have had.
func (h *Handler) giveTestPass(w http.ResponseWriter, r *http.Request, ch settings.ChallengeValues) {
	pw := strings.TrimSpace(ch.PublicTestPagesPassword)
	if pw == "" {
		return
	}
	exp := strconv.FormatInt(time.Now().Add(testPassTTL).Unix(), 10)
	sig := h.testPassSig(siteFromRequest(r), pw, exp)
	if sig == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     testPassCookie,
		Value:    exp + "." + sig,
		Path:     adminCookiePath(h.basePath()),
		MaxAge:   int(testPassTTL.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteStrictMode,
	})
}

// hasTestPass reports whether r carries a test pass for its host and the
// password of ch, that host's settings.
func (h *Handler) hasTestPass(r *http.Request, ch settings.ChallengeValues) bool {
	c, err := r.Cookie(testPassCookie)
	if err != nil {
		return false
	}
	exp, sig, ok := strings.Cut(c.Value, ".")
	if !ok || sig == "" {
		return false
	}
	want := h.testPassSig(siteFromRequest(r), strings.TrimSpace(ch.PublicTestPagesPassword), exp)
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return false
	}
	at, err := strconv.ParseInt(exp, 10, 64)
	return err == nil && time.Now().Unix() <= at
}
