package handlers

import (
	"crypto/sha256"
	"fmt"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

const signJA4 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"

// signHandler is a handler with the automatic bans' engine as the daemon
// builds it and the rules set by the test.  Both graces -- the pass rule's
// and the /bvj record's -- end when the test ends them (the trigger
// returned is the pass rule's).
func signHandler(t *testing.T, set func(*settings.AutoBanConfig)) (*Handler, *noBans, *graceTrigger) {
	t.Helper()
	signs, records := &graceTrigger{}, &graceTrigger{}
	savedSigns, savedRecords := passSignsAfter, passTraceAfter
	passSignsAfter, passTraceAfter = signs.after, records.after
	t.Cleanup(func() { passSignsAfter, passTraceAfter = savedSigns, savedRecords })
	h := passTraceHandler(t)
	s := *h.cfg()
	set(&s.AutoBan)
	h.SetSettings(s)
	bans := &noBans{}
	h.AutoBan = autoban.New(bans,
		autoban.NewProbe4xx(h.AutoBanProbe4xx),
		autoban.NewProbeAPI(h.AutoBanProbeAPI),
		autoban.NewPassNoPage(h.AutoBanPassNoPage),
		autoban.NewPassRate(h.AutoBanPassRate))
	h.AutoBanLog = true
	return h, bans, signs
}

// browserMarks is what a browser of today puts on a page's script's POST;
// refererOnly what the ones from before it did (no Origin on a same-origin
// POST, no Sec-Fetch-Site at all).
func browserMarks(host string) map[string]string {
	return map[string]string{"Origin": "https://" + host, "Sec-Fetch-Site": "same-origin", "Referer": "https://" + host + "/some/page"}
}

func refererOnly(host string) map[string]string {
	return map[string]string{"Referer": "https://" + host + "/some/page"}
}

// dressedUp is what a program that copies a browser's navigation headers
// sends with every request: no word of a page.
var dressedUp = map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"}

// signBVJ is the page's call for the roaming credential, with what a
// browser puts on it or without.
func signBVJ(h *Handler, ip, host, bv string, browser bool) *httptest.ResponseRecorder {
	if browser {
		return signBVJWith(h, ip, host, bv, browserMarks(host))
	}
	return signBVJWith(h, ip, host, bv, nil)
}

func signBVJWith(h *Handler, ip, host, bv string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "https://"+host+"/unmask/api/bvj", strings.NewReader("{}"))
	r.Host = host
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Real-IP", ip)
	r.Header.Set("X-Client-JA4", signJA4)
	r.Header.Set("User-Agent", "Mozilla/5.0 test")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if bv != "" {
		r.AddCookie(&http.Cookie{Name: "_bv", Value: bv})
	}
	rr := httptest.NewRecorder()
	h.IssueBVJ(rr, r)
	return rr
}

// signReport is the page's pass beacon, likewise (a browser's with the
// Origin alone).
func signReport(h *Handler, ip, host, bv string, browser bool) *httptest.ResponseRecorder {
	if browser {
		return signReportWith(h, ip, host, bv, map[string]string{"Origin": "https://" + host})
	}
	return signReportWith(h, ip, host, bv, nil)
}

func signReportWith(h *Handler, ip, host, bv string, hdr map[string]string) *httptest.ResponseRecorder {
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	r := httptest.NewRequest(http.MethodPost, "https://"+host+"/unmask/api/debug",
		strings.NewReader(`{"phase":"bv_pow_only","flags":0,"reload_count":0,"ua":"x","req_origin":1,"req_sfs":"same-origin","bt":"`+bt+`"}`))
	r.Host = host
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Real-IP", ip)
	r.Header.Set("X-Client-JA4", signJA4)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	r.AddCookie(&http.Cookie{Name: "_bv", Value: bv})
	rr := httptest.NewRecorder()
	h.DebugBeacon(rr, r)
	return rr
}

// signLog is the access log's first sight of a pass, as the reader reports
// it: the line names the pass and carries the cookie, and its request said
// nothing of a page.  signLogSaid is a line whose request said a page sent
// it, as a browser's does.
func signLog(t *testing.T, h *Handler, ip, host, bv string) {
	t.Helper()
	signLogLine(t, h, ip, host, bv, false)
}

func signLogSaid(t *testing.T, h *Handler, ip, host, bv string) {
	t.Helper()
	signLogLine(t, h, ip, host, bv, true)
}

func signLogLine(t *testing.T, h *Handler, ip, host, bv string, said bool) {
	t.Helper()
	id := h.PassIdentity(bv, ip, host)
	if id == "" {
		t.Fatalf("the pass %q does not verify for %s on %s", bv, ip, host)
	}
	h.ObservePass(nginxlog.PassSeen{IP: ip, JA4: signJA4, Site: host, Host: host, Kind: "pow", ID: id, BV: bv, UA: "Mozilla/5.0 test", Said: said})
}

var (
	servedIssuedRE = regexp.MustCompile(`/\*__ISSUED_AT__\*/(\d+)`)
	servedSeedRE   = regexp.MustCompile(`/\*__POW_SEED__\*/"([0-9a-f]+)"`)
)

// solveServed asks the daemon for a challenge page as ip and solves the
// proof-of-work it carries: the pass a browser at that page would mint.
func solveServed(t *testing.T, h *Handler, ip, host string) string {
	t.Helper()
	rr := askPage(t, h, ip, "/unmask/challenge/", map[string]string{"Host": host, "X-Client-JA4": signJA4, "X-Unmask-Local-Port": "443"})
	body := rr.Body.String()
	mi, ms := servedIssuedRE.FindStringSubmatch(body), servedSeedRE.FindStringSubmatch(body)
	if mi == nil || ms == nil {
		t.Fatalf("the page served (%d) carries no seed", rr.Code)
	}
	issued, err := strconv.ParseInt(mi[1], 10, 64)
	if err != nil {
		t.Fatalf("the page served is dated %q", mi[1])
	}
	return solveSeed(t, h, ip, host, ms[1], issued)
}

// servedPass has the daemon hand ip a page for host, issued then -- the seed
// goes to servedSeed, as ServeChallenge gives it -- and is the pass a
// browser makes of that page.
func servedPass(t *testing.T, h *Handler, ip, host string, issued int64) string {
	t.Helper()
	seed := cookies.PowSeed(h.cfg().Secret.BVSecret, ip, host, issued)
	h.servedSeed(seed)
	return solveSeed(t, h, ip, host, seed, issued)
}

// solveSeed is the pass a browser makes of seed, which a page for ip on host
// carried, issued then: the first nonce that clears the tests' difficulty
// and leaves the pass named after that seed.  The verifier names a pass by
// the first seed its nonce clears, SHA-256's before SHA-1's
// (cookies.SigHashes), and the tests' daemon hands out SHA-1's: at eight
// bits one nonce in 256 found for the page's seed clears the other as well,
// and the pass then went by the name of a seed no page had carried -- in
// whichever second the clock made it so.  Such a nonce is passed over.
func solveSeed(t *testing.T, h *Handler, ip, host, seed string, issued int64) string {
	t.Helper()
	for nonce := int64(0); nonce < 1<<24; nonce++ {
		sum := sha256.Sum256([]byte(seed + ":" + strconv.FormatInt(nonce, 10)))
		n := 0
		for _, b := range sum {
			if b != 0 {
				n += bits.LeadingZeros8(b)
				break
			}
			n += 8
		}
		if n < bvjTestDifficulty {
			continue
		}
		bv := strconv.FormatInt(issued, 10) + ".pow2." + strconv.FormatInt(nonce, 36) + ".0"
		if h.PassIdentity(bv, ip, host) == seed[:cookies.PassIDLen] {
			return bv
		}
	}
	t.Fatal("no nonce clears the difficulty for this seed alone")
	return ""
}

func observing(count int) settings.AutoBanCountConfig {
	return settings.AutoBanCountConfig{AutoBanRule: settings.AutoBanRule{Mode: settings.AutoBanObserve}, Count: count}
}

func tripsOf(h *Handler, rule string) []autoban.Trip { return h.AutoBan.Trips(rule, 0) }

// toldTo is how many things the rule has been told of since it was switched
// on: what it counted, whether or not anyone reached the number.
func toldTo(h *Handler, rule string) uint64 {
	for _, r := range h.AutoBan.Rules() {
		if r.ID == rule {
			return r.Stats.Seen
		}
	}
	return 0
}

// A browser's solve is not counted: the page's call for the credential, or
// its report, carries what a browser puts on a script's POST (an Origin, or
// from an older one a Referer), and the request it moves on with says a
// page sent it.  Any one of them vouches for the pass, whichever trace comes
// first and whatever else comes bare.  A program's solves are counted: the
// call with no mark, the report with none, or neither and a request that
// says nothing of a page -- or says "none", as a program dressed as a
// browser does with every request.
func TestPassNoPageCountsThePassesNoBrowserVouchedFor(t *testing.T) {
	h, _, grace := signHandler(t, func(a *settings.AutoBanConfig) { a.PassNoPage = observing(3) })
	const host = "example.com"
	secret := h.cfg().Secret.BVSecret
	now := time.Now().Unix()
	pass := func(ip string, i int) string { return powPassAt(t, secret, ip, host, now-int64(i)) }

	// A browser: every order of the traces, and one marked trace is enough.
	// The last three are a browser from before the Origin went on every
	// POST, and one whose two calls reached another daemon than served the
	// page: what this one has is the log's line, and the line is marked.
	const browser = "198.51.100.10"
	for i, order := range []string{"bvj", "report", "bare-bvj-then-report", "log-then-bvj", "bvj-then-bare-report",
		"older-bvj", "older-report", "calls-elsewhere"} {
		bv := servedPass(t, h, browser, host, now-int64(i))
		switch order {
		case "bvj":
			signBVJ(h, browser, host, bv, true)
		case "report":
			signReport(h, browser, host, bv, true)
		case "bare-bvj-then-report":
			signBVJ(h, browser, host, bv, false)
			signReport(h, browser, host, bv, true)
		case "log-then-bvj":
			signLog(t, h, browser, host, bv)
			signBVJ(h, browser, host, bv, true)
		case "bvj-then-bare-report":
			signBVJ(h, browser, host, bv, true)
			signReport(h, browser, host, bv, false)
		case "older-bvj":
			signBVJWith(h, browser, host, bv, refererOnly(host))
		case "older-report":
			signReportWith(h, browser, host, bv, refererOnly(host))
		case "calls-elsewhere":
			signLogSaid(t, h, browser, host, bv)
		}
		signLog(t, h, browser, host, bv)
	}
	grace.fire()
	// Not one of them was told to the rule: below the number is not enough.
	if n := toldTo(h, autoban.PassNoPageID); n != 0 {
		t.Fatalf("%d of a browser's passes were counted", n)
	}
	if got := tripsOf(h, autoban.PassNoPageID); len(got) != 0 {
		t.Fatalf("a browser's passes were counted: %+v", got)
	}

	// A program that calls for the credential with no mark of a page: bare,
	// or dressed in the headers of a browser's navigation.
	const bare = "198.51.100.11"
	for i := 0; i < 3; i++ {
		bv := pass(bare, i)
		hdr := map[string]string(nil)
		if i == 2 {
			hdr = dressedUp
		}
		if rr := signBVJWith(h, bare, host, bv, hdr); rr.Code != http.StatusOK {
			t.Fatalf("bvj answered %d %s", rr.Code, rr.Body.String())
		}
		signBVJ(h, bare, host, bv, false) // the same pass again is the same pass
		if n := grace.fire(); n != 1 {
			t.Fatalf("pass %d scheduled %d judgements, want 1", i, n)
		}
	}
	got := tripsOf(h, autoban.PassNoPageID)
	if len(got) != 1 || got[0].IP != bare || got[0].Count != 3 || strings.Join(got[0].Samples, ",") != passBareBVJ {
		t.Fatalf("findings %+v, want the bare caller once, 3 passes", got)
	}

	// One that sends the report without it, and one that sends nothing: the
	// log shows its pass, and the page was this daemon's.
	const silent = "198.51.100.12"
	signReport(h, silent, host, pass(silent, 0), false)
	for i := 1; i < 3; i++ {
		signLog(t, h, silent, host, servedPass(t, h, silent, host, now-int64(i)))
	}
	grace.fire()
	got = tripsOf(h, autoban.PassNoPageID)
	if len(got) != 2 || got[0].IP != silent || strings.Join(got[0].Samples, ",") != passBareLog+","+passBareReport {
		t.Fatalf("findings %+v, want the silent client named for its report and its passes the log alone showed", got)
	}

	// A mark that comes after the grace has had its say changes nothing: the
	// pass was counted, and is not counted again.
	late := pass(bare, 0)
	signBVJ(h, bare, host, late, true)
	signBVJ(h, bare, host, late, false)
	if n := grace.fire(); n != 0 {
		t.Errorf("%d judgements scheduled for a pass already judged", n)
	}
	if got := tripsOf(h, autoban.PassNoPageID); len(got) != 2 {
		t.Errorf("findings %+v after a late mark, want the two as they were", got)
	}
}

// What a full table could not keep may have been a pass's marked trace, and
// its bare one, coming once there is room again, would look like a
// program's.  So the rule counts nothing from the moment a trace finds no
// room until every pass that was fresh then is fresh no longer -- and counts
// again after.
func TestPassSignsCountNothingWhileTheTableHadNoRoom(t *testing.T) {
	saved := passSignsMax
	passSignsMax = 2
	t.Cleanup(func() { passSignsMax = saved })
	var p passSigns
	t0 := time.Now()
	// Two browsers' passes: marks have reached the daemon, on a call and
	// through the log, and the table is full.
	p.note(1, passByBVJ, true, true, t0)
	p.note(3, passByLog, true, true, t0.Add(10*time.Minute))
	// A third browser solves a page served here; its marked call finds no
	// room.
	p.serve(2, t0.Add(5*time.Minute))
	lost := t0.Add(15 * time.Minute)
	if first, judge := p.note(2, passByBVJ, true, true, lost); !first || judge {
		t.Fatalf("a trace the table had no room for: first=%v judge=%v, want a first sight and no grace", first, judge)
	}
	// The oldest pass goes at the next sweep, and the third's request shows in
	// the log with nothing said of a page.
	at := t0.Add(passSignsKeep + 90*time.Second)
	if _, judge := p.note(2, passByLog, false, true, at); !judge {
		t.Fatal("no grace for the log's trace of a page served here (the test's times are off)")
	}
	if sample, count := p.judge(2, at.Add(passSignGrace)); count {
		t.Fatalf("counted as %q a pass whose marked trace the full table had dropped", sample)
	}
	// Past the time any pass fresh at the loss can still turn up, the rule
	// counts again.
	clear := lost.Add(passSignsKeep + time.Second)
	p.serve(4, clear)
	if _, judge := p.note(4, passByLog, false, true, clear); !judge {
		t.Fatal("no grace for a pass after the pause")
	}
	if sample, count := p.judge(4, clear.Add(passSignGrace)); !count || sample != passBareLog {
		t.Fatalf("after the pause: sample %q count %v, want the pass counted as the log showed it", sample, count)
	}
}

// The log's trace counts only for a page this daemon served: of a pass whose
// seed it did not hand out -- another node's page, a page from before a
// restart -- it cannot say the page was silent.  Served through the real
// page, the pass a browser would mint is one of this daemon's.
func TestPassNoPageTakesTheLogOnlyForPagesServedHere(t *testing.T) {
	h, _, grace := signHandler(t, func(a *settings.AutoBanConfig) { a.PassNoPage = observing(2) })
	const host = "example.com"
	secret := h.cfg().Secret.BVSecret
	now := time.Now().Unix()
	// A browser's marks reach this daemon, on its calls and through the log
	// (see the next test).
	signBVJ(h, "198.51.100.1", host, powPassAt(t, secret, "198.51.100.1", host, now), true)
	signLogSaid(t, h, "198.51.100.1", host, powPassAt(t, secret, "198.51.100.1", host, now))

	const elsewhere = "198.51.100.20"
	for i := 0; i < 5; i++ {
		signLog(t, h, elsewhere, host, powPassAt(t, secret, elsewhere, host, now-int64(i)))
	}
	if n := grace.fire(); n != 0 {
		t.Fatalf("%d judgements were scheduled for passes of pages served elsewhere", n)
	}

	const here = "198.51.100.21"
	seen := map[string]bool{}
	for len(seen) < 2 {
		bv := solveServed(t, h, here, host)
		if seen[bv] {
			time.Sleep(200 * time.Millisecond) // a page per second: the seed is dated by it
			continue
		}
		seen[bv] = true
		signLog(t, h, here, host, bv)
	}
	grace.fire()
	got := tripsOf(h, autoban.PassNoPageID)
	if len(got) != 1 || got[0].IP != here || got[0].Count != 2 || strings.Join(got[0].Samples, ",") != passBareLog {
		t.Fatalf("findings %+v, want the client of the pages served here", got)
	}
}

// Until a request that says a page sent it has reached the daemon, the rule
// counts nothing: behind a proxy that takes the headers off, every visitor's
// pass would look like a program's.  The page says so while it lasts.
func TestPassNoPageCountsNothingWhileNoMarkArrives(t *testing.T) {
	h, _, grace := signHandler(t, func(a *settings.AutoBanConfig) { a.PassNoPage = observing(2) })
	const host, ip = "example.com", "198.51.100.30"
	secret := h.cfg().Secret.BVSecret
	now := time.Now().Unix()
	for i := 0; i < 4; i++ {
		signBVJ(h, ip, host, powPassAt(t, secret, ip, host, now-int64(i)), false)
	}
	grace.fire()
	if got := tripsOf(h, autoban.PassNoPageID); len(got) != 0 {
		t.Fatalf("with no mark ever seen, the rule named %+v", got)
	}
	if body := autoBanGet(t, h); !strings.Contains(body, `id="ab-no-mark"`) {
		t.Error("the page does not say that no mark has arrived")
	}
	signBVJ(h, "198.51.100.31", host, powPassAt(t, secret, "198.51.100.31", host, now), true)
	for i := 4; i < 6; i++ {
		signBVJ(h, ip, host, powPassAt(t, secret, ip, host, now-int64(i)), false)
	}
	grace.fire()
	if got := tripsOf(h, autoban.PassNoPageID); len(got) != 1 || got[0].IP != ip {
		t.Fatalf("with a mark arriving, findings %+v, want the bare caller", got)
	}
	if body := autoBanGet(t, h); strings.Contains(body, `id="ab-no-mark"`) {
		t.Error("the page still says no mark has arrived")
	}

	// The log's bare trace waits for a marked line of the log's own: where
	// nginx runs a configuration from before it logged what a request says
	// of itself, every line is bare, and a browser whose calls went to
	// another daemon would be counted.
	const quiet = "198.51.100.32"
	before := toldTo(h, autoban.PassNoPageID)
	for i := 0; i < 3; i++ {
		signLog(t, h, quiet, host, servedPass(t, h, quiet, host, now-int64(i)))
	}
	if n := grace.fire(); n != 0 || toldTo(h, autoban.PassNoPageID) != before {
		t.Fatalf("with no marked line ever seen in the log, %d judgements were scheduled for the log's bare traces", n)
	}
	signLogSaid(t, h, "198.51.100.31", host, powPassAt(t, secret, "198.51.100.31", host, now-1))
	for i := 3; i < 5; i++ {
		signLog(t, h, quiet, host, servedPass(t, h, quiet, host, now-int64(i)))
	}
	grace.fire()
	if n := toldTo(h, autoban.PassNoPageID) - before; n != 2 {
		t.Fatalf("with marked lines coming through the log, %d of the two bare ones were counted", n)
	}
}

// What the pass rules leave alone: a pass older than the fresh window (a
// first request of the day, a restart), a CAPTCHA pass and a re-bound one
// for the page rule, an address on the bypass list, a line with no cookie
// or with a cookie that is not the pass the line names.
func TestPassRulesLeaveAlone(t *testing.T) {
	h, _, grace := signHandler(t, func(a *settings.AutoBanConfig) {
		a.PassNoPage, a.PassRate = observing(2), observing(3)
	})
	s := *h.cfg()
	s.Nginx.BypassIPs = []string{"198.51.100.99"}
	h.SetSettings(s)
	const host = "example.com"
	secret := h.cfg().Secret.BVSecret
	now := time.Now().Unix()
	signBVJ(h, "198.51.100.1", host, powPassAt(t, secret, "198.51.100.1", host, now), true)
	grace.fire()

	// Old passes, in the log and at the endpoints.
	const old = "198.51.100.40"
	stale := now - int64(passTraceFresh/time.Second) - 60
	for i := 0; i < 5; i++ {
		bv := servedPass(t, h, old, host, stale-int64(i))
		signLog(t, h, old, host, bv)
		signBVJ(h, old, host, bv, false)
	}
	// A bypass address.
	const bypass = "198.51.100.99"
	for i := 0; i < 5; i++ {
		signBVJ(h, bypass, host, powPassAt(t, secret, bypass, host, now-int64(i)), false)
	}
	// Lines that carry no cookie, or another pass than the one they name.
	const odd = "198.51.100.41"
	for i := 0; i < 5; i++ {
		bv := powPassAt(t, secret, odd, host, now-int64(i))
		h.ObservePass(nginxlog.PassSeen{IP: odd, JA4: signJA4, Site: host, Host: host, Kind: "pow", ID: fmt.Sprintf("%016x", i)})
		h.ObservePass(nginxlog.PassSeen{IP: odd, JA4: signJA4, Site: host, Host: host, Kind: "pow", ID: fmt.Sprintf("%016x", i), BV: bv})
	}
	if n := grace.fire(); n != 0 {
		t.Errorf("%d judgements scheduled for passes the rules leave alone", n)
	}
	// CAPTCHA passes, bare: the rate rule counts them, the page rule does not.
	const solver = "198.51.100.42"
	for i := 0; i < 3; i++ {
		h.notePass(passByBVJ, autoban.Client{IP: solver, JA4: signJA4, Site: host}, fmt.Sprintf("captcha-pass-%d", i), "captcha", false)
		h.notePass(passByLog, autoban.Client{IP: solver, JA4: signJA4, Site: host}, fmt.Sprintf("rebound-%d", i), "rebind", false)
	}
	if n := grace.fire(); n != 0 {
		t.Errorf("%d judgements scheduled for CAPTCHA passes", n)
	}
	if got := tripsOf(h, autoban.PassNoPageID); len(got) != 0 {
		t.Errorf("the page rule named %+v", got)
	}
	got := tripsOf(h, autoban.PassRateID)
	if len(got) != 1 || got[0].IP != solver || got[0].Count != 3 || strings.Join(got[0].Samples, ",") != "captcha" {
		t.Errorf("the rate rule's findings %+v, want the CAPTCHA solver alone", got)
	}
}

// The rate rule counts a pass once, whichever of its traces tells of it and
// however many do, and names the client at the number set -- a browser's
// passes like a program's: it counts solves, not how they look.
func TestPassRateCountsEachFreshPassOnce(t *testing.T) {
	h, bans, grace := signHandler(t, func(a *settings.AutoBanConfig) {
		a.PassRate = settings.AutoBanCountConfig{AutoBanRule: settings.AutoBanRule{Mode: settings.AutoBanBan}, Count: 4}
	})
	const host, ip = "example.com", "198.51.100.50"
	secret := h.cfg().Secret.BVSecret
	now := time.Now().Unix()
	for i := 0; i < 3; i++ {
		bv := powPassAt(t, secret, ip, host, now-int64(i))
		signReport(h, ip, host, bv, true)
		signBVJ(h, ip, host, bv, true)
		signLog(t, h, ip, host, bv)
		signLog(t, h, ip, host, bv)
	}
	if bans.placed != 0 {
		t.Fatalf("three passes, each told four times, placed %d bans", bans.placed)
	}
	signLog(t, h, ip, host, powPassAt(t, secret, ip, host, now-3)) // the fourth, seen in the log alone
	if bans.placed != 1 {
		t.Fatalf("%d bans at the number, want 1", bans.placed)
	}
	got := tripsOf(h, autoban.PassRateID)
	if len(got) != 1 || got[0].Count != 4 || got[0].Outcome != autoban.OutcomeBanned || strings.Join(got[0].Samples, ",") != "pow" {
		t.Fatalf("findings %+v", got)
	}
	if n := grace.fire(); n != 0 {
		t.Errorf("with the page rule off, %d judgements were scheduled", n)
	}
	// The page rule heard nothing: it is off.
	if got := tripsOf(h, autoban.PassNoPageID); len(got) != 0 {
		t.Errorf("a rule that is off named %+v", got)
	}
}

// With the roaming credential switched off, the page's call is still a
// trace of the pass while a pass rule runs, and is answered as before; with
// no rule running nothing is looked at.  The row the call writes says what
// the request carried of a page's script, in the daemon's own words.
func TestBVJCallIsATraceAndSaysWhatItCarried(t *testing.T) {
	h, _, grace := signHandler(t, func(a *settings.AutoBanConfig) { a.PassNoPage = observing(2) })
	s := *h.cfg()
	s.Rebind.Disabled = true
	h.SetSettings(s)
	const host, ip = "example.com", "198.51.100.60"
	secret := h.cfg().Secret.BVSecret
	now := time.Now().Unix()
	signBVJ(h, "198.51.100.1", host, powPassAt(t, secret, "198.51.100.1", host, now), true)
	for i := 0; i < 2; i++ {
		rr := signBVJ(h, ip, host, powPassAt(t, secret, ip, host, now-int64(i)), false)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"skip":"disabled"`) {
			t.Fatalf("with the credential off, the call answered %d %s", rr.Code, rr.Body.String())
		}
	}
	// No cookie at all: the same answer, nothing counted.
	if rr := signBVJ(h, ip, host, "", false); !strings.Contains(rr.Body.String(), `"skip":"disabled"`) {
		t.Errorf("with the credential off and no pass, the call answered %s", rr.Body.String())
	}
	grace.fire()
	if got := tripsOf(h, autoban.PassNoPageID); len(got) != 1 || got[0].IP != ip {
		t.Fatalf("findings %+v, want the bare caller", got)
	}
}

// The pass rows say what the request that proved the pass carried of a
// page's script -- the one place an operator reads that of a pass whose page
// reported nothing -- and the page's own word for those marks is dropped.
func TestPassRowsCarryTheRequestsMarks(t *testing.T) {
	records := &graceTrigger{}
	saved := passTraceAfter
	passTraceAfter = records.after
	t.Cleanup(func() { passTraceAfter = saved })
	h := passTraceHandler(t)
	const host = "example.com"
	secret := h.cfg().Secret.BVSecret
	now := time.Now().Unix()

	// The call's own row, bare and from a browser.
	signBVJ(h, "198.51.100.70", host, powPassAt(t, secret, "198.51.100.70", host, now), false)
	signBVJ(h, "198.51.100.71", host, powPassAt(t, secret, "198.51.100.71", host, now), true)
	records.fire()
	waitFor(t, "the bvj rows", 5*time.Second, func() bool { return countPassRows(t, h, "bv_pow_only", `%"trace":"bvj"%`) == 2 })
	if n := countPassRows(t, h, "bv_pow_only", `%"req_origin":0,"req_referer":0,"req_sfs":""%`); n != 1 {
		t.Errorf("%d rows say the bare call carried nothing, want 1", n)
	}
	if n := countPassRows(t, h, "bv_pow_only", `%"req_origin":1,"req_referer":1,"req_sfs":"same-origin"%`); n != 1 {
		t.Errorf("%d rows say what the browser's call carried, want 1", n)
	}

	// The page's report: its own word for the marks is dropped, and the
	// daemon says so only when it came with neither mark.
	signReport(h, "198.51.100.72", host, powPassAt(t, secret, "198.51.100.72", host, now), true)
	signReport(h, "198.51.100.73", host, powPassAt(t, secret, "198.51.100.73", host, now), false)
	waitFor(t, "the report rows", 5*time.Second, func() bool { return countPassRows(t, h, "bv_pow_only", "") == 4 })
	var withOrigin, bare string
	if err := h.DB.QueryRow(`SELECT payload_json FROM unmask_event WHERE phase = 'bv_pow_only' AND payload_json NOT LIKE '%"trace"%' AND payload_json NOT LIKE '%"req_origin":0%'`).Scan(&withOrigin); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(withOrigin, "req_origin") || strings.Contains(withOrigin, "req_sfs") {
		t.Errorf("a browser's report carries the page's word for the marks: %s", withOrigin)
	}
	if err := h.DB.QueryRow(`SELECT payload_json FROM unmask_event WHERE phase = 'bv_pow_only' AND payload_json NOT LIKE '%"trace"%' AND payload_json LIKE '%"req_origin":0%'`).Scan(&bare); err != nil {
		t.Fatalf("no report row says the Origin was missing: %v", err)
	}
	if strings.Contains(bare, "req_sfs") || !strings.Contains(bare, `"req_referer":0`) {
		t.Errorf("the bare report keeps the page's word, or does not say the Referer was missing too: %s", bare)
	}
}
