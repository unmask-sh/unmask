package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

// A challenge raised by the operator's own UA rule has to say so.  Native
// nginx fires it off $is_challenge_target and forwards no header, so the serve
// event recorded force_reason=none -- the hunt log showed the rule working and
// could not say that a rule was involved, let alone which axis.  The admin
// already resolves the match (it picks the chain from it), so the reason is
// there to be recorded.
func TestBlackListChallengeNamesItsAxis(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	cur.Nginx.ChallengeTargets.Extra = []string{"X11; Linux x86_64"}
	cur.Nginx.ChallengeTargets.ExtraAction = []string{"captcha_only"}
	h.SetSettings(cur)

	const farmUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
	const plainUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"

	serve := func(ua string, hdr map[string]string) string {
		req := httptest.NewRequest(http.MethodGet, "/unmask/challenge/?u=%2F", nil)
		req.Header.Set("User-Agent", ua)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeChallenge(rr, req)
		m := regexp.MustCompile(`/\*__CAPTCHA_FORCE__\*/"([a-z_]*)"`).FindStringSubmatch(rr.Body.String())
		if m == nil {
			t.Fatalf("no force reason in the served page (status %d)", rr.Code)
		}
		return m[1]
	}

	if got := serve(farmUA, nil); got != "ua_target" {
		t.Errorf("a black-listed UA served force_reason=%q, want ua_target", got)
	}
	if got := serve(plainUA, nil); got == "ua_target" {
		t.Error("a UA that matches nothing was attributed to the black list")
	}
	// A more specific axis keeps its own reason: the black list is the
	// fallback attribution, not an override.
	if got := serve(farmUA, map[string]string{"X-Banned": "1"}); got != "banned" {
		t.Errorf("a banned client on a black-listed UA reported %q, want banned", got)
	}
	if got := serve(farmUA, map[string]string{"X-Honeypot-Hit": "1"}); got != "honeypot" {
		t.Errorf("a honeypot trip on a black-listed UA reported %q, want honeypot", got)
	}
}

// A challenge the site's default posture raised (the Operating-mode buckets
// challenge every no-match request out of the box) is not a per-visitor rule
// hit.  The first install running that posture at scale (2026-08-04) had its
// whole hunt log reading "ua_target" because the attribution keyed on "is a
// challenge candidate" rather than "matched a pattern" -- every bystander was
// painted as a black-list match and the rows the label exists for were
// indistinguishable from the crowd.
func TestDefaultPostureChallengeIsNotAUARuleHit(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	cur.Nginx.ChallengeTargets.DefaultAction = "captcha_only"
	cur.Nginx.ChallengeTargets.Extra = []string{"X11; Linux x86_64"}
	h.SetSettings(cur)

	const farmUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
	const plainUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"

	serve := func(ua string) (reason, chain string) {
		req := httptest.NewRequest(http.MethodGet, "/unmask/challenge/?u=%2F", nil)
		req.Header.Set("User-Agent", ua)
		rr := httptest.NewRecorder()
		h.ServeChallenge(rr, req)
		body := rr.Body.String()
		m := regexp.MustCompile(`/\*__CAPTCHA_FORCE__\*/"([a-z_]*)"`).FindStringSubmatch(body)
		c := regexp.MustCompile(`/\*__CHMODE__\*/"([a-z_]*)"`).FindStringSubmatch(body)
		if m == nil || c == nil {
			t.Fatalf("no force reason / chain in the served page (status %d)", rr.Code)
		}
		return m[1], c[1]
	}

	// An unmatched UA challenged by the posture alone: no rule attribution,
	// and the chain is the Operating-mode bucket's (pow_only default), not the
	// black-list DefaultAction.
	reason, chain := serve(plainUA)
	if reason == "ua_target" {
		t.Errorf("the default posture attributed an unmatched UA as ua_target (reason=%q)", reason)
	}
	if chain != "pow_only" {
		t.Errorf("posture chain = %q, want pow_only (the bucket action, not the black-list default)", chain)
	}
	// A listed UA keeps both: the label and the black-list chain.
	reason, chain = serve(farmUA)
	if reason != "ua_target" {
		t.Errorf("a black-listed UA served force_reason=%q, want ua_target", reason)
	}
	if chain != "captcha_only" {
		t.Errorf("black-list chain = %q, want captcha_only (DefaultAction)", chain)
	}
}

// The reason is only useful if it can be filtered for.
func TestHuntOffersTheUATargetReason(t *testing.T) {
	b, err := os.ReadFile("../../assets/templates/hunt.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `<option value="ua_target"`) {
		t.Error("the hunt force-reason filter has no ua_target option, so the rows cannot be found")
	}
}

// Naming the axis must not decide whether the roaming rebind runs.  The rebind
// gate reads "no forced reason", so filling force_reason in before it turned a
// silent re-bind for a visitor who had merely changed IP into a fresh
// challenge -- e2e 21 and 42 caught it as expected=200 actual=403.
func TestAListedUAIsReboundAsAnyOther(t *testing.T) {
	h := passHandler(t)
	s := *h.cfg()
	s.Nginx.ChallengeTargets.Extra = []string{regexp.QuoteMeta(hdrTestUA)}
	s.Nginx.ChallengeTargets.DefaultAction = "pow_only" // the grade of the pass below
	h.SetSettings(s)
	page := func() *http.Request {
		return asked(http.MethodGet, "/unmask/challenge/?_orig="+url.QueryEscape("/cart"), "/cart", "document")
	}
	w := httptest.NewRecorder()
	h.ServeChallenge(w, page())
	if !strings.Contains(w.Body.String(), `/*__CAPTCHA_FORCE__*/"ua_target"`) {
		t.Fatal("the UA is on the list and the challenge does not say so; the test's premise is gone")
	}
	w = httptest.NewRecorder()
	h.ServeChallenge(w, withRoamingPass(page(), "listed-ua"))
	if to := bounceTargetOf(t, w); to != "/cart" {
		t.Errorf("a visitor with a pass from another address is handed over to %q, want /cart", to)
	}
}

// What names itself first keeps the reason: a header or an age that does not
// fit says more than the operator's own UA row, which is the last asked.
func TestAMoreSpecificAxisWinsOverAListedUA(t *testing.T) {
	h := passHandler(t)
	s := *h.cfg()
	s.Global.StaleBrowserChallenge = true
	h.SetSettings(s)
	r := asked(http.MethodGet, "/unmask/challenge/", "/cart", "document")
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0.0.0 Safari/537.36")
	if !staleBrowserFiresForServe(r, h.cfg().Global) {
		t.Fatal("Chrome 60 is no old browser; the test's premise is gone")
	}
	if axis, _ := h.axisReason(r, "example.com", true); axis != "stale" {
		t.Errorf("an old browser with a listed UA is recorded under %q, want stale", axis)
	}
}
