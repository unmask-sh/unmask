package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/captcha"
	"github.com/unmask-sh/unmask/admin/internal/cloudherd"
	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

const (
	herdUA      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	herdOtherUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	herdHost    = "shop.example.com"
)

// herdHandler is a handler that tells two networks apart: 203.0.113.0/24 is
// Alibaba Cloud's, 198.51.100.0/24 is nobody's in the catalog.
func herdHandler(t *testing.T, set func(*settings.Settings)) *Handler {
	t.Helper()
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "203.0.113.0/24:SG:45102,198.51.100.0/24:JP:64500")
	h := installedHandler(t)
	h.IPGeo = ipgeo.Open("", "")
	h.CloudHerds = cloudherd.New()
	h.Notices = notice.New(h.DB)
	s := h.snapshotSettings()
	s.Server.BasePath = "/unmask"
	s.Secret.CaptchaSecretBase = "test-base"
	if set != nil {
		set(&s)
	}
	h.SetSettings(s)
	return h
}

// herdVisit is what a visitor asks for, the way nginx hands it on.
type herdVisit struct {
	ip, ua, method, target, uri string
	header                      map[string]string
}

func (v herdVisit) ask(h *Handler) *httptest.ResponseRecorder {
	or := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	r := httptest.NewRequest(or(v.method, http.MethodGet), "http://"+herdHost+or(v.target, "/unmask/challenge/"), nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Real-IP", v.ip)
	r.Header.Set("X-Original-Host", herdHost)
	r.Header.Set("X-Original-URI", or(v.uri, "/item/1"))
	r.Header.Set("User-Agent", or(v.ua, herdUA))
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Sec-Fetch-Dest", "document")
	for k, val := range v.header {
		if val == "" {
			r.Header.Del(k)
			continue
		}
		r.Header.Set(k, val)
	}
	w := httptest.NewRecorder()
	h.ServeChallengeOrJSON(w, r)
	return w
}

// page is the reason, the entry behind it and the chain of the page served.
func (v herdVisit) page(t *testing.T, h *Handler) (reason, entry, chain string) {
	t.Helper()
	body := v.ask(h).Body.String()
	if !strings.Contains(body, challengeMarker) {
		t.Fatalf("no challenge page for %+v: %.200s", v, body)
	}
	return injectedString(t, body, "/*__CAPTCHA_FORCE__*/"), injectedString(t, body, "/*__FORCE_RULE__*/"), injectedString(t, body, "/*__CHMODE__*/")
}

const challengeMarker = "/*__CAPTCHA_FORCE__*/"

func herdIP(i int) string { return "203.0.113." + strconv.Itoa(i) }

// from has n addresses of the provider send v's request, one each.
func (v herdVisit) from(h *Handler, first, n int) {
	for i := range n {
		v.ip = herdIP(first + i)
		v.ask(h)
	}
}

// counted has n addresses of the provider counted with the browser, beside the
// pages: a test's own visitors come on top of them.
func counted(w *cloudherd.Watch, ua string, first, n int) {
	for i := range n {
		w.See(cloudherd.Visit{Provider: "alibaba", ASN: 45102, UA: ua, Addr: netip.MustParseAddr(herdIP(first + i))}, time.Now())
	}
}

// The sixtieth address a cloud sends the same browser from meets a CAPTCHA,
// and so does every one after it; the browser elsewhere and another browser
// there do not.  The operator is told once, and the events name the cloud.
func TestAHerdFromACloudGetsACaptcha(t *testing.T) {
	h := herdHandler(t, nil)
	for i := 1; i < cloudherd.MinAddresses; i++ {
		reason, _, chain := herdVisit{ip: herdIP(i)}.page(t, h)
		if reason != "none" || chain != settings.RateChallengePoWOnly {
			t.Fatalf("address %d: %s, %s; want a plain page", i, reason, chain)
		}
	}
	for i := cloudherd.MinAddresses; i < cloudherd.MinAddresses+3; i++ {
		reason, entry, chain := herdVisit{ip: herdIP(i)}.page(t, h)
		if reason != "cloud_herd" || entry != "alibaba" || chain != settings.RateChallengePoWThenCaptcha {
			t.Fatalf("address %d: %s (%s), %s; want cloud_herd (alibaba) and a CAPTCHA behind the proof of work", i, reason, entry, chain)
		}
	}
	// One of the first comes back.
	if reason, _, _ := (herdVisit{ip: herdIP(1)}).page(t, h); reason != "cloud_herd" {
		t.Errorf("an address counted before: %s", reason)
	}
	if reason, _, chain := (herdVisit{ip: herdIP(1), ua: herdOtherUA}).page(t, h); reason != "none" || chain != settings.RateChallengePoWOnly {
		t.Errorf("another browser there: %s, %s", reason, chain)
	}
	if reason, _, chain := (herdVisit{ip: "198.51.100.7"}).page(t, h); reason != "none" || chain != settings.RateChallengePoWOnly {
		t.Errorf("the browser elsewhere: %s, %s", reason, chain)
	}

	// Written beside the request: every page of this test first.
	waitFor(t, "the events", 10*time.Second, func() bool {
		return herdEvents(t, h, "phase = 'serve'") == cloudherd.MinAddresses+5
	})
	if n := herdEvents(t, h, `phase = 'serve' AND json_extract(payload_json, '$.force_reason') = 'cloud_herd'
		AND json_extract(payload_json, '$.force_rule') = 'alibaba'`); n != 4 {
		t.Errorf("%d events under cloud_herd, want 4", n)
	}
	told := waitForHerdNotice(t, h)
	if len(told) != 1 {
		t.Fatalf("%d notices, want one", len(told))
	}
	e := told[0]
	if e.Str("provider") != "alibaba" || e.Str("ua") != herdUA || e.Int("addresses") != cloudherd.MinAddresses || e.Int("from_outside") != 0 {
		t.Errorf("the notice says %+v", e.Detail)
	}
	for _, lang := range []i18n.Lang{i18n.LangJA, i18n.LangEN} {
		title, body, href := noticeText(e, lang, "/unmask")
		if !strings.Contains(title, "Alibaba Cloud") || !strings.Contains(body, "Chrome 158") || !strings.Contains(body, "60") ||
			strings.Contains(title+body, "%!") || href != "/unmask/admin/settings/asn/#cloud-herd" {
			t.Errorf("%s: %q / %q -> %s", lang, title, body, href)
		}
	}
	if !noticeKindKnown(notice.KindCloudHerd) {
		t.Error("the list has no filter for the notice")
	}
}

func herdEvents(t *testing.T, h *Handler, where string, args ...any) (n int) {
	t.Helper()
	if err := h.DB.QueryRow("SELECT COUNT(*) FROM unmask_event WHERE "+where, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// waitForHerdNotice: the notice is written beside the request.
func waitForHerdNotice(t *testing.T, h *Handler) []notice.Entry {
	t.Helper()
	var got []notice.Entry
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		var err error
		if got, err = h.Notices.List(context.Background(), 0, notice.KindCloudHerd, 10, 0); err != nil {
			t.Fatal(err)
		}
		if len(got) > 0 {
			break
		}
	}
	return got
}

// People arrive from a search or by a link; a browser some of them use there
// is no herd however many come with it.
func TestPeopleAtACloudAreNoHerd(t *testing.T) {
	h := herdHandler(t, nil)
	for i := 1; i <= 120; i++ {
		v := herdVisit{ip: herdIP(i)}
		if i%10 == 1 {
			v.header = map[string]string{"Referer": "https://www.google.com/"}
		}
		if reason, _, chain := v.page(t, h); reason != "none" || chain != settings.RateChallengePoWOnly {
			t.Fatalf("visitor %d: %s, %s", i, reason, chain)
		}
	}
}

// A link from another of the operator's sites is no visit from outside, where
// that one is on the list of sites, whichever way Hosts are accepted.  Off the
// list it is any other site's.
func TestTheOperatorsOwnSitesAreNotOutside(t *testing.T) {
	const other = "blog.example.net"
	for _, c := range []struct {
		name  string
		sites settings.SiteAcceptanceConfig
		herd  bool
	}{
		{"on no list", settings.SiteAcceptanceConfig{}, false},
		{"listed", settings.SiteAcceptanceConfig{Defined: []string{other}}, true},
		{"listed, and only the listed accepted", settings.SiteAcceptanceConfig{Mode: settings.SiteModeDefined, Defined: []string{herdHost, other}}, true},
		{"a row that is switched off", settings.SiteAcceptanceConfig{Defined: []string{other}, DefinedDisabled: []bool{true}}, false},
	} {
		h := herdHandler(t, func(s *settings.Settings) { s.Sites = c.sites })
		herdVisit{header: map[string]string{"Referer": "https://" + other + "/post", "Sec-Fetch-Site": "cross-site"}}.from(h, 1, cloudherd.MinAddresses)
		if got := len(h.CloudHerds.Herds(time.Now())) == 1; got != c.herd {
			t.Errorf("%s: a herd %v, want %v", c.name, got, c.herd)
		}
	}
}

// Whose User-Agent the rule on herds judges: a browser's.  Not one that names a
// crawler, or says where to find who sends it; a sign out of such an address
// alone is no address.
func TestHerdableUA(t *testing.T) {
	for ua, want := range map[string]bool{
		herdUA:                              true,
		herdUA + " @":                       true,
		herdUA + " build@42":                true,
		herdUA + " x://y":                   true,
		herdUA + " (+https://example.org/)": false,
		herdUA + " HTTP://CRAWL.EXAMPLE.ORG/about":    false,
		herdUA + " (mailto:crawl@example.org)":        false,
		herdUA + " (contact: crawl.team@example.org)": false,
		herdUA + " (compatible; Googlebot/2.1)":       false,
		herdUA + " (compatible; ExampleSpider/1.0)":   false,
		// Named in the crawler list, by words a browser's name would not give away.
		herdUA + " DatadogSynthetics":                 false,
		herdUA + " PingdomTMS/0.8.5":                  false,
		herdUA + " Chrome-Lighthouse":                 false,
		herdUA + " Google Favicon":                    false,
		herdUA + strings.Repeat("x", cloudherd.MaxUA): false,
		"curl/8.4.0": false,
		"":           false,
	} {
		if got := herdableUA(ua); got != want {
			t.Errorf("herdableUA(%.160q) = %v, want %v", ua, got, want)
		}
	}
}

// Where the rule has no say: nobody is counted, and a herd found before is
// not asked.
func TestWhereTheRuleOnHerdsStepsAside(t *testing.T) {
	always := func(*Handler) {}
	for _, c := range []struct {
		name  string
		set   func(*settings.Settings)
		wire  func(*Handler)
		visit herdVisit
	}{
		{name: "switched off", set: func(s *settings.Settings) { s.Nginx.Asn.CloudHerdDisabled = true }},
		{name: "waiting for the operator's review", set: func(s *settings.Settings) {
			s.Nginx.UpgradeReviewPolicy = "review"
			s.Nginx.EnforcementReviewedVersion = "v0.1.63"
		}},
		{name: "a row on the AS number", set: func(s *settings.Settings) {
			s.Nginx.Asn.Rules = []settings.AsnRule{{ASN: 45102, Action: settings.GeoActionSkip, Enabled: true}}
		}},
		{name: "a row on the organization's preset", set: func(s *settings.Settings) {
			s.Nginx.Asn.Providers = []settings.AsnProviderSel{{ID: "alibaba", Action: settings.GeoActionSkip, Enabled: true}}
		}},
		{name: "a custom rule that asks this browser for the proof of work alone", set: func(s *settings.Settings) {
			s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.RateChallengePoWOnly, Conditions: []settings.CustomCondition{
				{Kind: settings.CustomCondHost, Values: []string{herdHost}}, {Kind: settings.CustomCondUA, Values: []string{"Chrome/158"}},
			}}}
		}, visit: herdVisit{header: map[string]string{"X-Unmask-Rule": "cr1", "X-Unmask-Rule-Action": settings.RateChallengePoWOnly}}},
		{name: "the admin's own test pages", visit: herdVisit{target: "/unmask/admin/test/force-pow?_force=pow"}},
		{name: "a site that is only watched", set: func(s *settings.Settings) { on := true; s.Challenge.Default.ObserveOnly = &on }},
		{name: "a crawler by its name", visit: herdVisit{ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; AcmeBot/1.0; +https://acme.example/bot) Chrome/158.0.0.0 Safari/537.36"}},
		{name: "one that says where it is from", visit: herdVisit{ua: herdUA + " ExampleEngine/1.0 (+https://engine.example/about)"}},
		{name: "one that leaves an address to write to", visit: herdVisit{ua: herdUA + " ExampleEngine/1.0 (crawl@engine.example)"}},
		{name: "no browser", visit: herdVisit{ua: "python-requests/2.32"}},
		{name: "an endless User-Agent", visit: herdVisit{ua: herdUA + strings.Repeat(" x", cloudherd.MaxUA/2)}},
		{name: "no database of networks", wire: func(h *Handler) { h.IPGeo = nil }},
		{name: "no watch", wire: func(h *Handler) { h.CloudHerds = nil }},
		{name: "an address no automatic ban goes on", wire: func(h *Handler) {
			h.BanMgr = ban.New(h.DB, "", time.Hour)
			h.BanMgr.SetSharedExit(func(ip string) (string, bool) { return "gateway", strings.HasPrefix(ip, "203.0.113.") })
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := herdHandler(t, c.set)
			w := h.CloudHerds
			if c.wire == nil {
				c.wire = always
			}
			c.wire(h)
			c.visit.ip = herdIP(200)
			ua := c.visit.ua
			if ua == "" {
				ua = herdUA
			}
			counted(w, ua, 1, cloudherd.MinAddresses-1)
			c.visit.from(h, 100, 3)
			if got := w.Herds(time.Now()); len(got) != 0 {
				t.Fatalf("counted all the same: %+v", got)
			}
			counted(w, ua, cloudherd.MinAddresses, 1)
			res := c.visit.ask(h)
			if strings.Contains(res.Body.String(), "cloud_herd") {
				t.Error("asked for a CAPTCHA all the same")
			}
		})
	}
}

// waysIn are the ways to a page of the challenge, with its proof of work, that
// a client can ask for as it likes: the site's own pages, whichever rule sent
// for the page, and unmask's addresses.
var waysIn = []struct {
	name  string
	visit herdVisit
	set   func(*settings.Settings)
}{
	{name: "a page of the site"},
	{name: "a form sent", visit: herdVisit{method: http.MethodPost}},
	{name: "the challenge's own address", visit: herdVisit{uri: "/unmask/challenge/"}},
	{name: "the same, spelled otherwise", visit: herdVisit{uri: "/unmask/%63hallenge/"}},
	{name: "the same, as the JSON answer names it", visit: herdVisit{uri: "/unmask/challenge/?_orig=%2Fitem%2F1", target: "/unmask/challenge/?_orig=%2Fitem%2F1"}},
	{name: "a preview", visit: herdVisit{uri: "/unmask/challenge/?_preview=1", target: "/unmask/challenge/?_preview=1"}},
	{name: "a test of the JA4 page", visit: herdVisit{uri: "/unmask/challenge/?_test_ja4=1", target: "/unmask/challenge/?_test_ja4=1"}},
	{name: "a public test page", visit: herdVisit{uri: "/unmask/test/force-pow", target: "/unmask/test/force-pow?_force=pow"}},
	{name: "the rate limit's address", visit: herdVisit{uri: "/unmask/_rl/x", target: "/unmask/_rl/x"}},
	{name: "the admin's login", visit: herdVisit{uri: "/unmask/admin/", header: map[string]string{"X-Protected-Mode": nginxconf.ProtectedModeCaptcha}}},
	{name: "a path that asks for the proof of work alone", visit: herdVisit{header: map[string]string{"X-Protected-Mode": nginxconf.ProtectedModePoW}}},
	{name: "a path exempt from the ASN filter", set: func(s *settings.Settings) {
		s.Nginx.Asn.ExemptPaths = []settings.BypassPath{{Path: "^/item/"}}
	}},
	{name: "a custom rule on a path", visit: herdVisit{header: map[string]string{"X-Unmask-Rule": "cr1", "X-Unmask-Rule-Action": settings.RateChallengePoWOnly}},
		set: func(s *settings.Settings) {
			s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.RateChallengePoWOnly, Conditions: []settings.CustomCondition{
				{Kind: settings.CustomCondPath, Values: []string{"^/item/"}}, {Kind: settings.CustomCondHost, Values: []string{herdHost}},
			}}}
		}},
	{name: "a custom rule on the host alone", visit: herdVisit{header: map[string]string{"X-Unmask-Rule": "cr1", "X-Unmask-Rule-Action": settings.RateChallengePoWOnly}},
		set: func(s *settings.Settings) {
			s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.RateChallengePoWOnly, Conditions: []settings.CustomCondition{
				{Kind: settings.CustomCondHost, Values: []string{herdHost}},
			}}}
		}},
	{name: "a custom rule for this network, on a path", visit: herdVisit{header: map[string]string{"X-Unmask-Rule": "cr1", "X-Unmask-Rule-Action": settings.RateChallengePoWOnly}},
		set: func(s *settings.Settings) {
			s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.RateChallengePoWOnly, Conditions: []settings.CustomCondition{
				{Kind: settings.CustomCondASN, Values: []string{"45102"}}, {Kind: settings.CustomCondPath, Values: []string{"^/item/"}},
			}}}
		}},
	{name: "a custom rule that counts this network", visit: herdVisit{header: map[string]string{"X-Unmask-Rule": "cr1", "X-Unmask-Rule-Action": settings.CustomRuleMonitor}},
		set: rateRuleForTheNetwork},
	{name: "that rule's answer to too many requests, with none made",
		visit: herdVisit{uri: "/unmask/_rl/x", target: "/unmask/_rl/x", header: map[string]string{"X-Unmask-Rule": "cr1",
			"X-Unmask-Rule-Action": settings.CustomRuleMonitor, "X-Unmask-Rule-Rate-Action": settings.RateChallengePoWOnly}},
		set: rateRuleForTheNetwork},
	{name: "a mode that asks for a CAPTCHA already", set: func(s *settings.Settings) { s.Global.KnownBrowserAction = settings.RateChallengePoWThenCaptcha }},
}

// rateRuleForTheNetwork: beside counting them, a limit on the requests of the
// herds' provider, answered with the proof of work.
func rateRuleForTheNetwork(s *settings.Settings) {
	s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.CustomRuleMonitor, RatePerMin: 30, RateAction: settings.RateChallengePoWOnly,
		Conditions: []settings.CustomCondition{{Kind: settings.CustomCondASN, Values: []string{"45102"}}}}}
}

// Whichever way they come, the visitors of a herd are counted: a crawler that
// takes its proof of work from one address or another is found all the same.
// And once it is, no page there is for it carries a proof of work that opens
// the site: a pass is good for all of it, wherever it was earned.
func TestThereIsNoWayRoundTheRuleOnHerds(t *testing.T) {
	for _, c := range waysIn {
		t.Run(c.name, func(t *testing.T) {
			h := herdHandler(t, func(s *settings.Settings) {
				s.Challenge.Default.PowDifficulty = 8
				if c.set != nil {
					c.set(s)
				}
			})
			counted(h.CloudHerds, herdUA, 1, cloudherd.MinAddresses-2)
			c.visit.from(h, 100, 1)
			if got := h.CloudHerds.Herds(time.Now()); len(got) != 0 {
				t.Fatalf("a herd already: %+v", got)
			}
			c.visit.ip = herdIP(101)
			for range 2 { // the visit it is found by, and one after it
				body := c.visit.ask(h).Body.String()
				if !strings.Contains(body, challengeMarker) {
					t.Fatalf("no page: %.200s", body)
				}
				if got := h.CloudHerds.Herds(time.Now()); len(got) != 1 {
					t.Fatalf("%d herds with its two visitors, want one", len(got))
				}
				if _, _, pass := solvePage(t, h, body, c.visit.ip); pass {
					t.Errorf("the proof of work of its page is a pass")
				}
				// A test page shows the chain it was told to.
				chain := injectedString(t, body, "/*__CHMODE__*/")
				if told := strings.Contains(c.visit.target, "_force="); !told && !chainEndsInCaptcha(chain) {
					t.Errorf("the page runs %s, with no CAPTCHA", chain)
				}
			}
		})
	}
}

// solvePage solves the proof of work of a page that was served: the entry of
// a pass cookie, the second the page was issued at, and whether that entry is a
// pass by itself.
func solvePage(t *testing.T, h *Handler, body, ip string) (proof string, issued int64, pass bool) {
	t.Helper()
	ch := h.cfg().Challenge.Default
	diff := ch.ResolvedPowDifficulty()
	mi, ms := servedIssuedRE.FindStringSubmatch(body), servedSeedRE.FindStringSubmatch(body)
	if mi == nil || ms == nil {
		t.Fatal("the page carries no seed")
	}
	issued, err := strconv.ParseInt(mi[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	var plain []string
	for _, sig := range cookies.SigHashes { // the verifier tries each
		plain = append(plain, cookies.PowSeedH(sig, h.cfg().Secret.BVSecret, ip, herdHost, issued))
	}
	for n := int64(0); ; n++ {
		if powZeroBits(ms[1], n) < diff {
			continue
		}
		// One nonce in a few hundred solves a plain seed too.
		if !slices.Contains(plain, ms[1]) && slices.ContainsFunc(plain, func(seed string) bool { return powZeroBits(seed, n) >= diff }) {
			continue
		}
		proof = fmt.Sprintf("%d.pow2.%s.0", issued, strconv.FormatInt(n, 36))
		return proof, issued, cookies.Verify(proof, h.cfg().Secret.BVSecret, ip, herdHost,
			ch.PowCookieValidSecondsResolved(), ch.CaptchaCookieValidSecondsResolved(), diff)
	}
}

// An answer with no page in it has no proof of work to give: it counts for
// nothing, and one of a herd is told as much there too.
func TestWhatIsNoPageDoesNotCount(t *testing.T) {
	for name, visit := range map[string]herdVisit{
		"HEAD":    {method: http.MethodHead},
		"a fetch": {header: map[string]string{"Sec-Fetch-Dest": "empty", "Accept": "*/*"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := herdHandler(t, nil)
			counted(h.CloudHerds, herdUA, 1, cloudherd.MinAddresses-1)
			visit.from(h, 100, 3)
			if got := h.CloudHerds.Herds(time.Now()); len(got) != 0 {
				t.Fatalf("counted: %+v", got)
			}
			counted(h.CloudHerds, herdUA, cloudherd.MinAddresses, 1)
			visit.ip = herdIP(200)
			visit.ask(h)
			waitFor(t, "the event of the last request", 10*time.Second, func() bool {
				return herdEvents(t, h, "ip_address = ? AND json_extract(payload_json, '$.force_reason') = 'cloud_herd'", events.PackIP(visit.ip)) > 0
			})
		})
	}
}

// A pass of the proof of work alone is not carried to another address of a
// herd, whether it was earned before the herd was found or not: one solve would
// open sixteen of them.  One of a CAPTCHA is, as ever.
func TestAProofOfWorkIsNotCarriedInAHerd(t *testing.T) {
	const ja4 = "t13d1516h2_8daaf6152771_b0da82dd1658"
	for _, c := range []struct {
		grade string
		herd  bool
		want  bool
	}{
		{"pow", false, true},
		{"pow", true, false},
		{"captcha", true, true},
	} {
		t.Run(fmt.Sprintf("%s, herd %v", c.grade, c.herd), func(t *testing.T) {
			h := herdHandler(t, func(s *settings.Settings) { s.Challenge.Default.PowDifficulty = bvjTestDifficulty })
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "https://"+herdHost+"/unmask/api/bvj", nil)
			r.Header.Set("X-Real-IP", herdIP(1))
			r.Header.Set("User-Agent", herdUA)
			r.Header.Set("X-Client-JA4", ja4)
			h.mintBVJ(w, r, herdIP(1), herdHost, c.grade, "a-pass")
			bvj := setCookie(w, "_bvj")
			if bvj == "" {
				t.Fatal("no credential")
			}
			addresses := func() int {
				if hs := h.CloudHerds.Herds(time.Now()); len(hs) == 1 {
					return hs[0].Addresses
				}
				return 0
			}
			n := cloudherd.MinAddresses - 1
			if c.herd {
				n = 60
			}
			counted(h.CloudHerds, herdUA, 1, n)
			want := addresses()
			res := herdVisit{ip: herdIP(100), header: map[string]string{"X-Client-JA4": ja4, "Cookie": "_bvj=" + bvj}}.ask(h)
			carried := res.Code == http.StatusTemporaryRedirect && setCookie(res, "_bv") != ""
			if carried != c.want {
				t.Fatalf("carried: %v (%d), want %v", carried, res.Code, c.want)
			}
			// Asked for the CAPTCHA otherwise, and counted as the visitor it is.
			// Where it is carried there is no page, and one browser that moves
			// about is not many.
			if !carried {
				want++
				if got := injectedString(t, res.Body.String(), "/*__CHMODE__*/"); got != settings.RateChallengePoWThenCaptcha {
					t.Errorf("the page runs %s", got)
				}
			}
			if got := addresses(); got != want {
				t.Errorf("%d addresses counted, want %d", got, want)
			}
		})
	}
}

// A page part refused is told what the page would be.
func TestTheJSONAnswerForAHerd(t *testing.T) {
	const captcha = settings.RateChallengeCaptchaOnly
	for want, sets := range map[string][]func(*settings.Settings){
		"cloud_herd": {nil, func(s *settings.Settings) { s.Nginx.Asn.DefaultAction = captcha }},
		"asn": {func(s *settings.Settings) {
			s.Nginx.Asn.Rules = []settings.AsnRule{{ASN: 45102, Action: captcha, Enabled: true}}
		}},
	} {
		for i, set := range sets {
			h := herdHandler(t, set)
			counted(h.CloudHerds, herdUA, 1, 60)
			w := herdVisit{ip: herdIP(61), header: map[string]string{"Sec-Fetch-Dest": "empty", "Accept": "*/*"}}.ask(h)
			var out struct {
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("%d %.200s", w.Code, w.Body.String())
			}
			if out.Reason != want {
				t.Errorf("reason %q, want %s (%d)", out.Reason, want, i)
			}
		}
	}
}

// Whatever sent for the page, one of a herd gets a chain that ends in a
// CAPTCHA.  It is recorded under the herd when the CAPTCHA is there for that,
// and under the rule that sent for the page where it had ended in one anyway.
// A filter's default action is no such rule, whatever it asks for.
func TestTheChainAndTheReasonOfAHerdsPage(t *testing.T) {
	const (
		pow     = settings.RateChallengePoWOnly
		captcha = settings.RateChallengeCaptchaOnly
		both    = settings.RateChallengePoWThenCaptcha
	)
	country := func(action string) func(*settings.Settings) {
		return func(s *settings.Settings) {
			s.Nginx.Geo.Rules = []settings.GeoRule{{Country: "SG", Action: action, Enabled: true}}
		}
	}
	rule := func(action string) (herdVisit, func(*settings.Settings)) {
		return herdVisit{header: map[string]string{"X-Unmask-Rule": "cr1", "X-Unmask-Rule-Action": action}}, func(s *settings.Settings) {
			s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: action, Conditions: []settings.CustomCondition{
				{Kind: settings.CustomCondUA, Values: []string{"Chrome/158"}},
			}}}
		}
	}
	proofAlone, setProofAlone := rule(pow)
	captchaFirst, setCaptchaFirst := rule(captcha)
	for _, c := range []struct {
		name          string
		set           func(*settings.Settings)
		visit         herdVisit
		reason, chain string
	}{
		{name: "nothing else", reason: "cloud_herd", chain: both},
		{name: "the operating mode asks for a CAPTCHA already", reason: "cloud_herd", chain: captcha,
			set: func(s *settings.Settings) { s.Global.KnownBrowserAction = captcha }},
		{name: "the UA filter", reason: "cloud_herd", chain: both, set: func(s *settings.Settings) {
			s.Nginx.ChallengeTargets.Extra = []string{"Chrome/158"}
			s.Nginx.ChallengeTargets.ExtraAction = []string{pow}
		}},
		{name: "the UA filter, where the country filter's default asks for a CAPTCHA", reason: "ua_target", chain: both,
			visit: herdVisit{header: map[string]string{"X-Unmask-Needs-Captcha": "1"}}, set: func(s *settings.Settings) {
				s.Nginx.ChallengeTargets.Extra = []string{"Chrome/158"}
				s.Nginx.ChallengeTargets.ExtraAction = []string{pow}
				s.Nginx.Geo.DefaultAction = captcha
			}},
		{name: "the country filter, for the proof of work", reason: "cloud_herd", chain: both, set: country(pow)},
		{name: "the country filter, for a CAPTCHA", reason: "geo", chain: captcha, set: country(captcha)},
		{name: "the country filter's default, for the proof of work", reason: "cloud_herd", chain: both,
			set: func(s *settings.Settings) { s.Nginx.Geo.DefaultAction = pow }},
		{name: "the country filter's default, for a CAPTCHA", reason: "cloud_herd", chain: captcha,
			set: func(s *settings.Settings) { s.Nginx.Geo.DefaultAction = captcha }},
		{name: "the ASN filter's default, for a CAPTCHA", reason: "cloud_herd", chain: captcha,
			set: func(s *settings.Settings) { s.Nginx.Asn.DefaultAction = captcha }},
		{name: "a protected path, for the proof of work", visit: herdVisit{header: map[string]string{"X-Protected-Mode": nginxconf.ProtectedModePoW}}, reason: "cloud_herd", chain: both},
		{name: "a protected path, for a CAPTCHA", visit: herdVisit{header: map[string]string{"X-Protected-Mode": nginxconf.ProtectedModeCaptcha}}, reason: "protected", chain: captcha},
		{name: "a trap, for the proof of work", visit: herdVisit{header: map[string]string{"X-Honeypot-Hit": "1"}}, reason: "cloud_herd", chain: both,
			set: func(s *settings.Settings) { s.Nginx.Honeypot.DefaultAction = pow }},
		{name: "a rate limit, for the proof of work", visit: herdVisit{target: "/unmask/_rl/item/1"}, reason: "cloud_herd", chain: both,
			set: func(s *settings.Settings) { s.RateLimit.Default.ChallengeMode = pow }},
		{name: "a rate limit, for a CAPTCHA", visit: herdVisit{target: "/unmask/_rl/item/1"}, reason: "rate_limit", chain: captcha,
			set: func(s *settings.Settings) { s.RateLimit.Default.ChallengeMode = captcha }},
		{name: "a custom rule that names the browser, for the proof of work", visit: proofAlone, set: setProofAlone, reason: "custom_rule", chain: pow},
		{name: "the same, for a CAPTCHA", visit: captchaFirst, set: setCaptchaFirst, reason: "custom_rule", chain: captcha},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := herdHandler(t, c.set)
			counted(h.CloudHerds, herdUA, 1, 60)
			c.visit.ip = herdIP(100)
			if reason, _, chain := c.visit.page(t, h); reason != c.reason || chain != c.chain {
				t.Errorf("%s, %s; want %s, %s", reason, chain, c.reason, c.chain)
			}
		})
	}
}

// The proof of work of a herd's page is no pass: nginx knows nothing of herds,
// and a client that solved it for itself would have gone in without the
// CAPTCHA.  The verify of that CAPTCHA takes it.  A plain page's is one, as
// ever.
func TestTheProofOfAHerdsPageIsNoPass(t *testing.T) {
	h := herdHandler(t, func(s *settings.Settings) { s.Challenge.Default.PowDifficulty = 8 })
	solve := func(ip string) (proof string, issued int64, pass bool) {
		t.Helper()
		return solvePage(t, h, herdVisit{ip: ip}.ask(h).Body.String(), ip)
	}
	if _, _, pass := solve(herdIP(1)); !pass {
		t.Fatal("a plain page's proof is no pass")
	}
	counted(h.CloudHerds, herdUA, 2, 60)
	proof, issued, pass := solve(herdIP(100))
	if pass {
		t.Error("the proof of a herd's page is a pass")
	}
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify", nil)
	if !h.powProofFor(req, proof, issued, herdIP(100), herdHost, "default") {
		t.Error("the verify does not take the proof the page asked for")
	}
	others := 0
	for n := range 8 { // one nonce in 64 does for another visitor as well
		if h.powProofFor(req, proof, issued, herdIP(101+n), herdHost, "default") {
			others++
		}
	}
	if others > 4 {
		t.Errorf("it takes the proof for %d of eight other visitors", others)
	}
}

// From the page to the cookie: the CAPTCHA of a herd's page is passed with the
// page's own proof, and refused without one.
func TestAHerdsCaptchaIsVerified(t *testing.T) {
	h := herdHandler(t, func(s *settings.Settings) { s.Challenge.Default.PowDifficulty = 8 })
	const ip = "203.0.113.100"
	issued := time.Now().Add(-5 * time.Second)
	ct := captcha.IssueToken("test-base", issued, captcha.Binding{Key: ip, Host: herdHost, Chain: settings.RateChallengePoWThenCaptcha})
	proof := solvePoW(t, h, ip, cookies.CaptchaLegHost(herdHost), issued.Unix(), 8)
	hdr := map[string]string{"X-Original-Host": herdHost, "User-Agent": herdUA}
	if rr := postSignal(t, h, ip, ct, "", hdr); rr.Code != http.StatusForbidden {
		t.Errorf("without the proof: %d %s", rr.Code, rr.Body.String())
	}
	if rr := postSignal(t, h, ip, ct, proof, hdr); rr.Code != http.StatusOK || bvKindOf(rr) == "" {
		t.Errorf("with it: %d %s", rr.Code, rr.Body.String())
	}
}

// The beacons of a herd's page keep the cloud it was served under, and none
// that is not in the catalog.
func TestTheBeaconKeepsTheCloud(t *testing.T) {
	h := herdHandler(t, nil)
	r := httptest.NewRequest(http.MethodPost, "/unmask/api/debug", nil)
	for echoed, want := range map[string]string{"alibaba": "alibaba", "no-such-cloud": "", "": ""} {
		if got, byDefault := h.beaconForceEntry(r, map[string]any{"force_reason": "cloud_herd", "force_rule": echoed}, "", "default"); got != want || byDefault {
			t.Errorf("echoed %q: kept %q (a tab's default: %v), want %q", echoed, got, byDefault, want)
		}
	}
}

// A visitor from outside: what the browser says of where it comes from.
func TestFromOutside(t *testing.T) {
	own := []string{"shop.example.com", "blog.example.net", "news.example.org:8443"}
	for _, c := range []struct {
		site, referer, fetch string
		want                 bool
	}{
		{want: false}, // typed in, or a bookmark
		{fetch: "none", want: false},
		{fetch: "cross-site", want: true}, // a site that keeps its Referer back
		{fetch: "Cross-Site", want: true},
		{fetch: "same-origin", want: false},
		{referer: "https://www.google.com/", want: true},
		{referer: "https://www.google.com/", fetch: "cross-site", want: true},
		{referer: "android-app://com.google.android.googlequicksearchbox/", want: true},
		{referer: "https://shop.example.com/list?page=2", want: false},
		{referer: "https://SHOP.example.com:443/list", want: false},
		{referer: "https://www.shop.example.com/", want: false},
		{site: "www.shop.example.com", referer: "https://shop.example.com/", want: false},
		{referer: "https://blog.example.net/post", want: false}, // another of the operator's
		{referer: "https://blog.example.net/post", fetch: "cross-site", want: false},
		{referer: "https://news.example.org/", want: false},
		{referer: "https://img.example.com/", want: true}, // not one the operator listed
		{referer: "https://img.example.com/", fetch: "same-site", want: false},
		{referer: "https://www.google.com/", fetch: "same-origin", want: false}, // the browser's own word
		{referer: "not a url", want: false},
		{referer: "/relative", want: false},
		{referer: "https://", fetch: "cross-site", want: true},
		{referer: "https://[::1", want: false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if c.referer != "" {
			r.Header.Set("Referer", c.referer)
		}
		if c.fetch != "" {
			r.Header.Set("Sec-Fetch-Site", c.fetch)
		}
		site := c.site
		if site == "" {
			site = herdHost
		}
		if got := fromOutside(r, site, own); got != c.want {
			t.Errorf("%s from %q (%s): %v, want %v", site, c.referer, c.fetch, got, c.want)
		}
	}
}

// The ASN tab: the switch, and who is asked now, with a way to their events
// and to a rule that refuses them.
func TestTheAsnTabListsTheHerds(t *testing.T) {
	h := herdHandler(t, nil)
	for _, lang := range []string{"ja", "en"} {
		body := settingsTab(t, h, "asn", lang)
		if !strings.Contains(body, `id="cloud-herd"`) || !strings.Contains(body, `name="cloud_herd" value="1" checked`) {
			t.Errorf("%s: no switch, or not on", lang)
		}
		if !strings.Contains(body, i18n.T(i18n.Lang(lang), "settings.asn.herd.none")) || strings.Contains(body, `class="settings-preset herd-table"`) {
			t.Errorf("%s: a list, though there is nobody", lang)
		}
	}
	herdVisit{}.from(h, 1, 60)
	for _, lang := range []string{"ja", "en"} {
		body := settingsTab(t, h, "asn", lang)
		_, table, ok := strings.Cut(body, `<table class="settings-preset herd-table">`)
		if !ok {
			t.Fatalf("%s: no list", lang)
		}
		table, _, _ = strings.Cut(table, "</table>")
		for _, want := range []string{"Alibaba Cloud", "AS45102", "Chrome 158", herdUA, `<td class="num">60</td>`, `<td class="num">0</td>`} {
			if !strings.Contains(table, want) {
				t.Errorf("%s: the list lacks %q:\n%s", lang, want, table)
			}
		}
		if strings.Contains(table, "settings.asn.") || strings.Contains(table, "%!") {
			t.Errorf("%s: a text is missing:\n%s", lang, table)
		}
	}
	rows := h.cloudHerdList(i18n.LangEN).Rows
	if len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	q, err := url.ParseQuery(strings.TrimPrefix(rows[0].Hunt, "?"))
	if err != nil || q.Get("force_reason") != "cloud_herd" || q.Get("ua") != herdUA || q.Get("range") != "24h" {
		t.Errorf("the hunt's query is %q", rows[0].Hunt)
	}
	// The rule it proposes: both conditions, as the card reads them.
	q, err = url.ParseQuery(strings.TrimPrefix(rows[0].Deny, "?"))
	if err != nil {
		t.Fatal(err)
	}
	card := customRuleDraft(q, i18n.LangEN, "")
	if card == nil {
		t.Fatalf("no draft from %q", rows[0].Deny)
	}
	rule := card.CustomRule
	if err := settings.NormalizeCustomRule(&rule); err != nil {
		t.Fatalf("the save would refuse it: %v", err)
	}
	if rule.Action != settings.GeoActionDeny || len(rule.Conditions) != 2 || rule.Label == "" {
		t.Fatalf("the draft is %+v", rule)
	}
	company, ua := rule.Conditions[0], rule.Conditions[1]
	if company.Kind != settings.CustomCondHosting || len(company.Values) != 1 || company.Values[0] != "alibaba" {
		t.Errorf("on the company: %+v", company)
	}
	if ua.Kind != settings.CustomCondUA || len(ua.Values) != 1 || !matchedRegex("~*"+ua.Values[0], herdUA) || matchedRegex("~*"+ua.Values[0], herdOtherUA) {
		t.Errorf("on the browser: %+v", ua)
	}

	// A row of the tab for the provider, or for each of its networks that they
	// came from, has their visitors from then on.
	for name, c := range map[string]struct {
		set  func(*settings.AsnConfig)
		rows int
	}{
		"the provider":            {func(a *settings.AsnConfig) { a.Providers = []settings.AsnProviderSel{{ID: "alibaba", Enabled: true}} }, 0},
		"the provider, unticked":  {func(a *settings.AsnConfig) { a.Providers = []settings.AsnProviderSel{{ID: "alibaba"}} }, 1},
		"another provider":        {func(a *settings.AsnConfig) { a.Providers = []settings.AsnProviderSel{{ID: "ovh", Enabled: true}} }, 1},
		"the network":             {func(a *settings.AsnConfig) { a.Rules = []settings.AsnRule{{ASN: 45102, Enabled: true}} }, 0},
		"the network, turned off": {func(a *settings.AsnConfig) { a.Rules = []settings.AsnRule{{ASN: 45102}} }, 1},
		"another network":         {func(a *settings.AsnConfig) { a.Rules = []settings.AsnRule{{ASN: 37963, Enabled: true}} }, 1},
	} {
		s := h.snapshotSettings()
		c.set(&s.Nginx.Asn)
		h.SetSettings(s)
		if got := len(h.cloudHerdList(i18n.LangEN).Rows); got != c.rows {
			t.Errorf("a row for %s: %d listed, want %d", name, got, c.rows)
		}
		s.Nginx.Asn.Providers, s.Nginx.Asn.Rules = nil, nil
		h.SetSettings(s)
	}

	// Off: the list goes with it.
	s := h.snapshotSettings()
	s.Nginx.Asn.CloudHerdDisabled = true
	h.SetSettings(s)
	body := settingsTab(t, h, "asn", "en")
	if strings.Contains(body, "herd-table\">") || !strings.Contains(body, `name="cloud_herd" value="1" >`) {
		t.Error("switched off: still a list, or still ticked")
	}
	// On, and no database of networks.
	s.Nginx.Asn.CloudHerdDisabled = false
	h.SetSettings(s)
	h.IPGeo = nil
	if body = settingsTab(t, h, "asn", "en"); !strings.Contains(body, `id="cloud-herd-rests"`) || strings.Contains(body, "herd-table\">") {
		t.Error("without a database: not said, or a list")
	}
	if n := len(h.cloudHerdList(i18n.LangEN).Rows); n != 0 {
		t.Errorf("without a database: %d listed, though nobody is asked", n)
	}
}

// Somebody with sixty of a cloud's addresses can make a herd of any
// User-Agent they like.  The tab lists the last hundred and says how many more
// there are, and the notices of an hour are one row, with the latest.
func TestHerdsByTheHundred(t *testing.T) {
	h := herdHandler(t, nil)
	now := time.Now()
	ua := func(n int) string { return strings.Replace(herdUA, "158.0.0.0", fmt.Sprintf("158.0.%d.0", n), 1) }
	const n = cloudHerdRowsMax + 7
	for i := range n {
		for a := range cloudherd.MinAddresses {
			found, _ := h.CloudHerds.See(cloudherd.Visit{Provider: "alibaba", ASN: 45102, UA: ua(i), Addr: netip.MustParseAddr(herdIP(1 + a))}, now.Add(time.Duration(i)*time.Millisecond))
			if found != nil && i < 3 {
				found.Since = time.Date(2026, 12, 24, 2, 10*i, 0, 0, time.UTC)
				h.noticeCloudHerd(*found, "Alibaba Cloud")
				waitFor(t, "the notice", 10*time.Second, func() bool {
					got, err := h.Notices.List(context.Background(), 0, notice.KindCloudHerd, 10, 0)
					return err == nil && len(got) == 1 && got[0].Events == i+1
				})
			}
		}
	}
	list := h.cloudHerdList(i18n.LangEN)
	if len(list.Rows) != cloudHerdRowsMax || list.More != 7 || list.Rows[0].UA != ua(n-1) {
		t.Fatalf("%d rows and %d more, the first %q; want %d and 7, the last found first", len(list.Rows), list.More, list.Rows[0].UA, cloudHerdRowsMax)
	}
	for _, lang := range []string{"ja", "en"} {
		if body := settingsTab(t, h, "asn", lang); !strings.Contains(body, i18n.Tf(i18n.Lang(lang), "settings.asn.herd.more", 7)) {
			t.Errorf("%s: the tab does not say that there are more", lang)
		}
	}
	e := waitForHerdNotice(t, h)[0]
	if e.Str("ua") != ua(2) {
		t.Errorf("the row has %q, want the latest", e.Str("ua"))
	}
	for _, lang := range []i18n.Lang{i18n.LangJA, i18n.LangEN} {
		title, body, _ := noticeText(e, lang, "/unmask")
		if !strings.Contains(title, "3") || !strings.Contains(body, "Alibaba Cloud") || !strings.Contains(body, "Chrome 158") || strings.Contains(title+body, "%!") {
			t.Errorf("%s: %q / %q", lang, title, body)
		}
	}
	// The next hour's are a row of their own.
	h.noticeCloudHerd(cloudherd.Herd{Provider: "alibaba", UA: ua(3), Since: time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC), Addresses: 60}, "Alibaba Cloud")
	waitFor(t, "the next hour's", 10*time.Second, func() bool {
		got, err := h.Notices.List(context.Background(), 0, notice.KindCloudHerd, 10, 0)
		return err == nil && len(got) == 2
	})
}

// Waiting for the operator's review: ticked, marked, and nobody asked.
func TestTheRuleOnHerdsWaitsForTheReview(t *testing.T) {
	h := herdHandler(t, func(s *settings.Settings) {
		s.Nginx.UpgradeReviewPolicy = "review"
		s.Nginx.EnforcementReviewedVersion = "v0.1.63"
	})
	_, card, _ := strings.Cut(settingsTab(t, h, "asn", "en"), `id="cloud-herd"`)
	card, _, _ = strings.Cut(card, `card-badge preset`)
	if !strings.Contains(card, "checked") || !strings.Contains(card, "held-mark") {
		t.Errorf("not marked as waiting:\n%s", card)
	}
}

// The form: a clear box turns the rule off, and the rest of the filter's rows
// have nothing to do with it.
func TestTheSwitchOfTheRuleOnHerds(t *testing.T) {
	for box, off := range map[string]bool{"1": false, "": true} {
		c := settings.AsnConfig{CloudHerdDisabled: !off}
		form := url.Values{"asn_default_action": {"skip"}}
		if box != "" {
			form.Set("cloud_herd", box)
		}
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=asn", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := applyAsnForm(&c, r, i18n.LangEN); err != nil {
			t.Fatal(err)
		}
		if c.CloudHerdDisabled != off {
			t.Errorf("box %q: disabled %v, want %v", box, c.CloudHerdDisabled, off)
		}
		if c.InUse() {
			t.Errorf("box %q: the filter counts as in use", box)
		}
	}
}

// The texts name the numbers the rule goes by.
func TestTheTextsOfTheRuleNameItsNumbers(t *testing.T) {
	const (
		least, percent = cloudherd.MinAddresses, cloudherd.FoundPercent
		freed          = least * cloudherd.FreedPercent / 100
	)
	hours, days := int(cloudherd.Window.Hours()), int(cloudherd.Hold.Hours())/24
	// mayBeOutside: how many of so many may have been sent from outside.
	mayBeOutside := func(addresses int) int { return addresses*percent/100 - cloudherd.FoundMargin }
	if mayBeOutside(least) != 0 {
		t.Fatalf("of %d, %d may come from outside", least, mayBeOutside(least))
	}
	for lang, words := range map[i18n.Lang]struct{ note, help []string }{
		i18n.LangJA: {
			note: []string{fmt.Sprintf("%d 時間に %d アドレス以上", hours, least), fmt.Sprintf("多くても %d%%", percent)},
			help: []string{fmt.Sprintf("%d 時間に %d アドレス以上", hours, least),
				fmt.Sprintf("%d アドレスなら 0、100 アドレスなら %d まで、200 アドレスなら %d まで", least, mayBeOutside(100), mayBeOutside(200)), fmt.Sprintf("もっと多くても %d%% まで", percent),
				fmt.Sprintf("%d 日たつと", days), fmt.Sprintf("IPv6 は /%d を", cloudherd.IPv6Bits),
				fmt.Sprintf("%d%% (%d アドレスに満たないときは %d アドレス) を超えた", cloudherd.FreedPercent, least, freed)},
		},
		i18n.LangEN: {
			note: []string{fmt.Sprintf("%d or more of a provider's addresses within %d hours", least, hours), fmt.Sprintf("%d%% at most", percent)},
			help: []string{fmt.Sprintf("%d or more addresses came within %d hours", least, hours),
				fmt.Sprintf("none of %d, up to %d of 100, up to %d of 200, and never more than %d%%", least, mayBeOutside(100), mayBeOutside(200), percent),
				fmt.Sprintf("%d days after", days), fmt.Sprintf("An IPv6 /%d counts", cloudherd.IPv6Bits),
				fmt.Sprintf("more than %d%% come from outside (with fewer than %d addresses in the day, more than %d)", cloudherd.FreedPercent, least, freed)},
		},
	} {
		for _, w := range words.note {
			if !strings.Contains(i18n.T(lang, "settings.asn.herd.note"), w) {
				t.Errorf("%s: the note does not say %q", lang, w)
			}
		}
		for _, w := range words.help {
			if !strings.Contains(i18n.T(lang, "settings.asn.herd.help"), w) {
				t.Errorf("%s: the help does not say %q", lang, w)
			}
		}
	}
}

// A script that answers the CAPTCHA's arithmetic without typing gets the pass
// of a proof of work, and where a CAPTCHA is asked for, nginx sends it back to
// the page: a pass not honoured, which is what the breaker looks for.  A herd's
// is none, whether the operating mode asks or a filter's default does.
func TestTheBreakerLeavesOutAHerdsLesserPass(t *testing.T) {
	const captcha = settings.RateChallengeCaptchaOnly
	for _, c := range []struct {
		asks string
		set  func(*settings.Settings)
	}{
		{"the operating mode", func(s *settings.Settings) { s.Global.KnownBrowserAction = captcha }},
		{"the ASN filter's default", func(s *settings.Settings) { s.Nginx.Asn.DefaultAction = captcha }},
		{"the country filter's default", func(s *settings.Settings) { s.Nginx.Geo.DefaultAction = captcha }},
	} {
		for ips, want := range map[string]int{"203.0.113.%d": 0, "198.51.100.%d": 6} {
			h := herdHandler(t, c.set)
			counted(h.CloudHerds, herdUA, 101, 60)
			for i := 1; i <= 6; i++ {
				ip := fmt.Sprintf(ips, i)
				v := herdVisit{ip: ip}
				reason, entry, _ := v.page(t, h)
				for _, phase := range []string{"load", "bv_captcha_only"} {
					body, _ := json.Marshal(map[string]any{"phase": phase, "orig_path": "/item/1", "force_reason": reason, "force_rule": entry,
						"bt": issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)})
					r := httptest.NewRequest(http.MethodPost, "http://"+herdHost+"/unmask/api/debug", bytes.NewReader(body))
					r.Header.Set("Content-Type", "application/json")
					r.Header.Set("User-Agent", herdUA)
					r.Header.Set("X-Real-IP", ip)
					r.Header.Set("X-Original-Host", herdHost)
					if phase != "load" {
						r.AddCookie(&http.Cookie{Name: "_bv", Value: cookies.IssueValueH(h.sigHash(), h.cfg().Secret.BVSecret, ip, herdHost, "pow")})
					}
					w := httptest.NewRecorder()
					if h.DebugBeacon(w, r); w.Code != http.StatusOK {
						t.Fatalf("%s from %s: %d %s", phase, ip, w.Code, w.Body.String())
					}
				}
				v.page(t, h)
			}
			waitFor(t, "the events", 10*time.Second, func() bool { return herdEvents(t, h, "phase = 'serve'") == 12 })
			if n := herdEvents(t, h, `phase = 'bv_captcha_only' AND json_extract(payload_json, '$.pass_verified') = 1`); n != 6 {
				t.Fatalf("%d passes the daemon vouches for, want 6", n)
			}
			if r := obStuck(t, h); r.Rechallenged != want {
				t.Errorf("%s asks, %s: %d sent back with their pass, want %d", c.asks, ips, r.Rechallenged, want)
			}
		}
	}
}

// A herd fails the CAPTCHA by the dozen, as it should: the over-block breaker
// leaves out what the daemon marks as one's.  What a page says of itself is no
// such mark: the same answers refused elsewhere open it, whatever they claim,
// and one of a herd is left out under another reason too.
func TestTheBreakerLeavesOutAHerd(t *testing.T) {
	for _, c := range []struct {
		name, ip, claim string
		herd            bool
	}{
		{"a herd", "203.0.113.%d", `"force_reason":"cloud_herd","force_rule":"alibaba"`, true},
		{"a herd, on a protected path", "203.0.113.%d", `"force_reason":"protected"`, true},
		{"elsewhere, claiming to be one", "198.51.100.%d", `"force_reason":"cloud_herd","force_rule":"alibaba","herd":1`, false},
	} {
		h := herdHandler(t, nil)
		counted(h.CloudHerds, herdUA, 101, 60)
		for i := 1; i <= 6; i++ {
			ip := fmt.Sprintf(c.ip, i)
			bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
			beacon := func(phase string) {
				t.Helper()
				req := httptest.NewRequest(http.MethodPost, "/unmask/api/debug", strings.NewReader(
					`{"phase":"`+phase+`","flags":0,"reload_count":0,"orig_path":"/a",`+c.claim+`,"bt":"`+bt+`"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("User-Agent", herdUA)
				req.Header.Set("X-Real-IP", ip)
				rr := httptest.NewRecorder()
				if h.DebugBeacon(rr, req); rr.Code != http.StatusOK {
					t.Fatalf("%s from %s: %d %s", phase, ip, rr.Code, rr.Body.String())
				}
			}
			beacon("load")
			obVerifyRefused(t, h, ip, bt)
			beacon("verify_ng")
		}
		want := 6
		if c.herd {
			want = 0
		}
		if r := obStuck(t, h); r.Stuck != want || r.Loaders != want {
			t.Errorf("%s: %d stuck of %d, want %d of %d", c.name, r.Stuck, r.Loaders, want, want)
		}
		h.checkOverBlock(context.Background(), true)
		if got := h.overBlockTripped.Load(); got == c.herd {
			t.Errorf("%s: the breaker open: %v", c.name, got)
		}
		// A report is no visit: a herd's beacons come by the dozen.
		if hs := h.CloudHerds.Herds(time.Now()); len(hs) != 1 || hs[0].Addresses != 60 {
			t.Errorf("%s: counted as visits: %+v", c.name, hs)
		}
	}
}
