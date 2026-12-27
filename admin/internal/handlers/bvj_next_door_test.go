package handlers

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/assets"
	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

const (
	poolHost = "example.com"
	poolUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15"
	poolJA4  = "t13d2014h2_a09f3c656075_14788d8d241b"
)

func poolHandler(t *testing.T) *Handler {
	t.Helper()
	h := newRebindTestHandler(t) // rebind on, 16 per lineage, 10 an hour, no ASN database
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Challenge.Default.PowDifficulty = bvjTestDifficulty })
	return h
}

func poolRequest(method, path, ip, bv, bvj, body string) *http.Request {
	req := httptest.NewRequest(method, "https://"+poolHost+"/unmask"+path, strings.NewReader(body))
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("User-Agent", poolUA)
	req.Header.Set("X-Client-JA4", poolJA4)
	for _, c := range [][2]string{{"_bv", bv}, {"_bvj", bvj}} {
		if c[1] != "" {
			req.AddCookie(&http.Cookie{Name: c[0], Value: c[1]})
		}
	}
	return req
}

// askBVJ is the page's call for the roaming credential, from ip.  refused is
// what the page was told of the credential the browser has.
func askBVJ(h *Handler, ip, bv, bvj, seed string, refused int) (code int, credential, answer string) {
	b, _ := json.Marshal(map[string]any{"seed": seed, "refused": refused})
	req := poolRequest(http.MethodPost, "/api/bvj", ip, bv, bvj, string(b))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.IssueBVJ(rr, req)
	return rr.Code, setCookie(rr, "_bvj"), strings.TrimSpace(rr.Body.String())
}

// poolPage asks for a page nginx has sent to the challenge, by the route it
// sends it to.
func poolPage(h *Handler, route, ip, bv, bvj string) *httptest.ResponseRecorder {
	req := poolRequest(http.MethodGet, route, ip, bv, bvj, "")
	req.Header.Set("X-Unmask-Phase", "bv")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	rr := httptest.NewRecorder()
	h.ServeChallenge(rr, req)
	return rr
}

// TestAPassFromNextDoorEarnsTheCredential: the page's call for the roaming
// credential comes by another exit of the proxy than the page went out by, and
// is given it on the word of the seed: the daemon's MAC over the address the
// page was served to.  Nothing else opens it.
func TestAPassFromNextDoorEarnsTheCredential(t *testing.T) {
	h := poolHandler(t)
	sec := h.cfg().Secret.BVSecret
	const served, other = "198.51.100.7", "198.51.100.200"
	now := time.Now().Unix()
	seedFor := func(ip string, at int64) string { return cookies.PowSeed(sec, ip, poolHost, at) }
	bv := powPassAvoiding(t, sec, served, poolHost, []string{other, "198.51.100.8", "198.51.101.9", "192.0.2.4"}, nil)
	at := timeOfPass(t, bv)
	seed := seedFor(served, at)

	code, bvj, answer := askBVJ(h, other, bv, "", seed, 0)
	if code != http.StatusOK || bvj == "" {
		t.Fatalf("from next door: %d %s, want a credential", code, answer)
	}
	// The budget is the solve's, by whichever exit it is asked for.
	if _, home, _ := askBVJ(h, served, bv, "", seed, 0); home == "" || lineageOf(t, home) != lineageOf(t, bvj) {
		t.Errorf("lineages %q and %q, want one", bvj, home)
	}

	old := powPassAt(t, sec, served, poolHost, now-int64(passTraceFresh/time.Second)-60)
	unsolved := strconv.FormatInt(at, 10) + ".x~" // where the page's pass would be
	for _, c := range []struct{ name, ip, bv, seed string }{
		{"no seed: what the page before this one sent", other, bv, ""},
		{"a seed of nobody's", other, bv, strings.Repeat("0", len(seed))},
		{"a seed cut short", other, bv, seed[:16]},
		{"the seed of another address of the /24", other, bv, seedFor("198.51.100.8", at)},
		{"another /24", "198.51.101.9", bv, seed},
		{"another network", "192.0.2.4", bv, seed},
		{"a made-up answer to the right seed", other, strconv.FormatInt(at, 10) + ".pow2.0.0", seed},
		{"a pass of an hour ago", other, old, seedFor(served, timeOfPass(t, old))},
		{"the same, behind the seed of a page not solved", other, unsolved + old, seed},
		{"a CAPTCHA's pass, behind it", other, unsolved + cookies.IssueValue(sec, served, poolHost, "captcha"), seed},
		{"an entry that is no pass", other, "x", seed},
		{"an empty pass", other, "", seed},
	} {
		if c.name == "a made-up answer to the right seed" && cookies.Verify(c.bv, sec, served, poolHost, 604800, 1209600, bvjTestDifficulty) {
			continue // the one nonce in 256 that is the answer
		}
		if c.name == "a pass of an hour ago" && cookies.Verify(c.bv, sec, other, poolHost, 604800, 1209600, bvjTestDifficulty) {
			continue // the one in 256 that is an answer next door as well
		}
		if code, got, answer := askBVJ(h, c.ip, c.bv, "", c.seed, 0); code != http.StatusForbidden || got != "" {
			t.Errorf("%s: %d %s, want 403 and no credential", c.name, code, answer)
		}
	}
}

// TestOneSolveIsKeptOnceWhereItWasEarned: a solve at one exit is one row and
// one pass of that exit's daily budget, whichever exits the page's report and
// its call for the credential leave by, and whether the report comes at all.  A
// report from another network takes no row from it.
//
// A call from next door was given the credential and left no trace: solve at one
// address, ask from another, and every page after it rides on a re-bound pass,
// which is no solve and is not counted either.
func TestOneSolveIsKeptOnceWhereItWasEarned(t *testing.T) {
	const home, near, far, away = "198.51.100.7", "198.51.100.200", "198.51.100.90", "192.0.2.4"
	const verified, refused, byCall = `"pass_verified":1`, `"pass_refused":1`, `"trace":"bvj"`
	const quic = "q13d0310h3_55b375c5d22e_cd85d2d88918" // the report's connection is not the call's
	for _, c := range []struct {
		name, report, call string
		how                func(report, call, grace func())
		rowOf, mark        string
	}{
		{"both from the address the page went to", home, home, nil, home, verified},
		{"the call from next door", home, near, nil, home, verified},
		{"the report from next door", near, home, nil, near, refused},
		{"both", near, near, nil, near, refused},
		{"each from an exit of its own", far, near, nil, far, refused},
		{"the report from another network", away, home, nil, home, byCall},
		{"no report", "", home, nil, home, byCall},
		{"no report, and the call from next door", "", near, nil, home, byCall},
		{"the call first", home, near, func(report, call, grace func()) { call(); report(); grace() }, home, verified},
		{"the call first, the report from a third exit", far, near, func(report, call, grace func()) { call(); report(); grace() }, far, refused},
		{"the report when the call's row is written", far, near, func(report, call, grace func()) { call(); grace(); report() }, home, byCall},
		{"the call twice", "", near, func(report, call, grace func()) { call(); call(); grace(); call(); grace() }, home, byCall},
	} {
		h, grace := passTraceHandler(t), &graceTrigger{}
		saved := passTraceAfter
		passTraceAfter = grace.after
		h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), 0)
		sec := h.cfg().Secret.BVSecret
		bv := powPassAvoiding(t, sec, home, poolHost, []string{near, far, away}, nil)
		how := c.how
		if how == nil {
			how = func(report, call, grace func()) { report(); call(); grace() }
		}
		how(func() {
			if c.report != "" {
				if rr := passBeaconJA4(h, c.report, poolHost, quic, "bv_pow_only", bv); rr.Code != http.StatusOK {
					t.Errorf("%s: the report answered %d %s", c.name, rr.Code, rr.Body.String())
				}
			}
		}, func() {
			if code, got, answer := askBVJ(h, c.call, bv, "", cookies.PowSeed(sec, home, poolHost, timeOfPass(t, bv)), 0); code != http.StatusOK || got == "" {
				t.Errorf("%s: the call answered %d %s, want the credential", c.name, code, answer)
			}
		}, func() { grace.fire() })
		passTraceAfter = saved
		events.StopFlusher() // everything written
		want := 1
		if c.report == away {
			want = 2 // its own beside it
		}
		if n := countPassRows(t, h, "bv_pow_only", ""); n != want {
			t.Errorf("%s: %d rows, want %d", c.name, n, want)
		} else if p := passPayloadOf(t, h, c.rowOf); !strings.Contains(p, c.mark) {
			t.Errorf("%s: the row of %s says %s, want %s", c.name, c.rowOf, p, c.mark)
		}
		held := map[string]int{}
		h.solveBudget.mu.Lock()
		for client, c := range h.solveBudget.counts {
			held[client] = c.n
		}
		h.solveBudget.mu.Unlock()
		if len(held) != 1 || held[home+"|"+poolJA4]+held[home+"|"+quic] != 1 {
			t.Errorf("%s: the budget holds %v, want one pass of %s", c.name, held, home)
		}
	}
}

// TestAskingFromNextDoorIsNoWayRoundTheBans: solved at one address, asked for
// from another each time: what is over the number is the address of the solves.
func TestAskingFromNextDoorIsNoWayRoundTheBans(t *testing.T) {
	h, bans, _ := signHandler(t, func(a *settings.AutoBanConfig) {
		a.PassRate = settings.AutoBanCountConfig{AutoBanRule: settings.AutoBanRule{Mode: settings.AutoBanBan}, Count: 4}
	})
	records := &graceTrigger{}
	passTraceAfter = records.after // signHandler puts the daemon's back
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), 0)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.RateLimit.PassBudget.PerDay = 4 })
	sec := h.cfg().Secret.BVSecret
	const home = "198.51.100.7"
	now := time.Now().Unix()
	for i := 0; i < 5; i++ {
		at := now - int64(i)
		from := fmt.Sprintf("198.51.100.%d", 20+i)
		if code, got, answer := askBVJ(h, from, powPassAt(t, sec, home, poolHost, at), "", cookies.PowSeed(sec, home, poolHost, at), 0); code != http.StatusOK || got == "" {
			t.Fatalf("solve %d asked for from %s: %d %s", i, from, code, answer)
		}
	}
	if got := tripsOf(h, autoban.PassRateID); len(got) != 1 || got[0].IP != home || bans.placed != 1 {
		t.Errorf("the rule on solves names %+v (%d bans), want %s", got, bans.placed, home)
	}
	records.fire()
	if _, _, banned := h.BanMgr.IsBannedActionSource(t.Context(), home, poolJA4); !banned {
		t.Errorf("five solves at %s with a budget of four, asked for from its neighbours: no ban", home)
	}
	if _, _, banned := h.BanMgr.IsBannedActionSource(t.Context(), "198.51.100.20", poolJA4); banned {
		t.Error("the neighbour that asked is banned")
	}
}

// TestTheCallNamesTheSolveOfItsPage: the exit the call leaves by has been used
// before, and another pass is good there: an old one, or one that was carried
// to it.  What the page has just solved is what the credential stands for.
func TestTheCallNamesTheSolveOfItsPage(t *testing.T) {
	h := poolHandler(t)
	sec := h.cfg().Secret.BVSecret
	const served, other = "198.51.100.7", "198.51.100.200"
	now := time.Now().Unix()
	solved := powPassAt(t, sec, served, poolHost, now)
	want := cookies.LineageOf(sec, poolHost, passIDAt(t, h, solved, served))
	for name, there := range map[string]string{
		"an old pass":     powPassAt(t, sec, other, poolHost, now-7200),
		"a re-bound pass": cookies.IssueValue(sec, other, poolHost, "rebind"),
	} {
		code, got, answer := askBVJ(h, other, solved+"~"+there, "", cookies.PowSeed(sec, served, poolHost, now), 0)
		if code != http.StatusOK || got == "" {
			t.Errorf("%s at the calling exit: %d %s, want a credential", name, code, answer)
		} else if l := lineageOf(t, got); l != want {
			t.Errorf("%s at the calling exit: lineage %q, want %q, the solve's", name, l, want)
		}
	}
}

func passIDAt(t *testing.T, h *Handler, bv, ip string) string {
	t.Helper()
	_, _, id, _, ok := cookies.MatchingEntryID(bv, h.cfg().Secret.BVSecret, ip, poolHost, 604800, 1209600, bvjTestDifficulty)
	if !ok {
		t.Fatalf("%q is no pass at %s", bv, ip)
	}
	return id
}

// poolBrowser is a visitor's browser behind a proxy that gives each connection
// an exit of its own: a new address for what goes out side by side, and the
// connection of the answer before for what follows it.
type poolBrowser struct {
	t       *testing.T
	h       *Handler
	exits   int
	rnd     *rand.Rand
	bv, bvj string
	conn    string // the exit of the connection used last
	seeds   int    // challenge pages solved
	turns   int    // redirects followed
}

func (b *poolBrowser) exit() string { return fmt.Sprintf("198.51.100.%d", 1+b.rnd.Intn(b.exits)) }

var (
	pageSeed    = regexp.MustCompile(`/\*__POW_SEED__\*/"([0-9a-f]+)"`)
	pageIssued  = regexp.MustCompile(`/\*__ISSUED_AT__\*/"?([0-9]+)`)
	pageRefused = regexp.MustCompile(`/\*__BVJ_REFUSED__\*/([01])`)
)

// open asks for page until the site answers, as nginx and the browser do:
// a pass nginx takes goes through, anything else is the challenge route's.  At
// most limit requests for the page.
func (b *poolBrowser) open(page string, limit int) bool {
	b.t.Helper()
	sec := b.h.cfg().Secret.BVSecret
	b.conn = b.exit() // the last one was closed while the visitor read
	for i := 0; i < limit; i++ {
		if cookies.Verify(b.bv, sec, b.conn, poolHost, 604800, 1209600, bvjTestDifficulty) {
			return true
		}
		rr := poolPage(b.h, "/challenge/?_orig="+page, b.conn, b.bv, b.bvj)
		if rr.Code == http.StatusTemporaryRedirect {
			b.turns++
			b.bv = setCookie(rr, "_bv")
			continue // by the same connection: its answer is the last that came
		}
		html := rr.Body.String()
		seed, at, refused := pageSeed.FindStringSubmatch(html), pageIssued.FindStringSubmatch(html), pageRefused.FindStringSubmatch(html)
		if seed == nil || at == nil || refused == nil {
			b.t.Fatalf("neither a redirect nor a challenge page: %d", rr.Code)
		}
		b.seeds++
		issued, _ := strconv.ParseInt(at[1], 10, 64)
		b.bv = cookies.AppendEntry(b.bv, powPassAt(b.t, sec, b.conn, poolHost, issued), b.h.cfg().Rebind.MaxEntriesResolved())
		told, _ := strconv.Atoi(refused[1])
		if _, got, _ := askBVJ(b.h, b.exit(), b.bv, b.bvj, seed[1], told); got != "" {
			b.bvj = got
		}
		b.conn = b.exit() // one of the connections the page's calls went by
	}
	return false
}

// TestAVisitorBehindAPoolOfExitsGetsThrough: a class behind the school's web
// filter reads one page after another, and each is shown after one challenge at
// most.
//
// The page's call was refused whenever it left by another exit than the page
// had come by, which is nearly always: no credential, and a challenge that was
// solved and came back, once a second, until two connections happened to
// share an exit.  And a budget once spent stayed spent: each new solve was told
// that the credential in the browser was still good.
func TestAVisitorBehindAPoolOfExitsGetsThrough(t *testing.T) {
	const pages = 60
	for _, exits := range []int{254, 32, 8, 2} {
		h := poolHandler(t)
		b := &poolBrowser{t: t, h: h, exits: exits, rnd: rand.New(rand.NewSource(int64(exits)))}
		for i := 0; i < pages; i++ {
			before := b.seeds
			if !b.open(fmt.Sprintf("/luckyday/%d/", 2000+i), 12) {
				t.Fatalf("%d exits: page %d was not shown after 12 requests (%d challenges solved so far)", exits, i, b.seeds)
			}
			if n := b.seeds - before; n > 1 {
				t.Errorf("%d exits: page %d took %d challenges", exits, i, n)
			}
		}
		t.Logf("%d exits, %d pages: %d challenges, %d redirects", exits, pages, b.seeds, b.turns)
		// One solve is carried to ten other addresses an hour.
		if most := pages/h.cfg().Rebind.MaxRebindsPerHourResolved() + 1; b.seeds > most {
			t.Errorf("%d exits: %d pages took %d challenges, want at most %d", exits, pages, b.seeds, most)
		}
	}
}

// TestASolveTakesThePlaceOfACredentialThatDidNotHelp: the visitor holds a
// credential that is still valid, and was challenged all the same: its budget
// is used up.  The page says so, and what they have now solved is what the
// credential stands for from here on.
func TestASolveTakesThePlaceOfACredentialThatDidNotHelp(t *testing.T) {
	h := poolHandler(t)
	sec := h.cfg().Secret.BVSecret
	const home, away, third = "198.51.100.7", "203.0.113.9", "203.0.113.40"
	now := time.Now().Unix()
	const h3 = "q13d0312h3_55b375c5d22e_06cda9e17597"
	// Earned by a CAPTCHA, with both of the browser's fingerprints.
	held := cookies.IssueJValueAt(sec, cookies.FingerprintHash(h3)+"~"+cookies.FingerprintHash(poolJA4), cookies.FingerprintHash(poolUA),
		"0123456789abcdef01234567", 0, poolHost, "captcha", now-600)
	for i := 0; i < h.cfg().Rebind.MaxRebindsPerHourResolved(); i++ {
		if ok, err := db.RebindAllow(t.Context(), h.DB, lineageOf(t, held), poolHost, 16, 10, now); err != nil || !ok {
			t.Fatalf("slot %d: %v %v", i, ok, err)
		}
	}
	solved := powPassAt(t, sec, away, poolHost, now)
	seed := cookies.PowSeed(sec, away, poolHost, now)

	// The page was served for another reason than the credential's: it stays.
	if code, got, answer := askBVJ(h, away, solved, held, seed, 0); code != http.StatusOK || got != "" || !strings.Contains(answer, "present") {
		t.Errorf("not refused: %d %s (credential %q), want skip: present", code, answer, got)
	}
	// An old pass is not what this page was solved with.
	old := powPassAt(t, sec, away, poolHost, now-int64(passTraceFresh/time.Second)-60)
	if _, got, answer := askBVJ(h, away, old, held, "", 1); got != "" || !strings.Contains(answer, "present") {
		t.Errorf("an old pass: %s (credential %q), want skip: present", answer, got)
	}

	rr := poolPage(h, "/challenge/?_orig=/a", away, "", held)
	if rr.Code == http.StatusTemporaryRedirect || !strings.Contains(rr.Body.String(), "/*__BVJ_REFUSED__*/1") {
		t.Fatalf("the budget is used up: %d, want the challenge, and the page to say that the credential was refused", rr.Code)
	}
	code, got, answer := askBVJ(h, away, solved, held, seed, 1)
	if code != http.StatusOK || got == "" {
		t.Fatalf("refused: %d %s, want the credential of the new solve", code, answer)
	}
	cl, ok := cookies.ParseJValue(got, sec, poolHost, 604800)
	if !ok {
		t.Fatalf("no credential: %q", got)
	}
	if want := cookies.LineageOf(sec, poolHost, passIDAt(t, h, solved, away)); cl.Lineage != want {
		t.Errorf("lineage %q, want %q, the new solve's", cl.Lineage, want)
	}
	if cl.Kind != "pow" {
		t.Errorf("a proof of work took over a CAPTCHA's grade: %q", cl.Kind)
	}
	if !cl.JA4Matches(cookies.FingerprintHash(h3)) || !cl.JA4Matches(cookies.FingerprintHash(poolJA4)) || cl.Issued != now {
		t.Errorf("claims %+v, want both fingerprints and the new solve's time", cl)
	}
	if rr := poolPage(h, "/challenge/?_orig=/a", third, solved, got); rr.Code != http.StatusTemporaryRedirect {
		t.Errorf("at the next address: %d, want the page again with the pass re-bound", rr.Code)
	}
	// Asked for again it is the same one, and so is its budget.
	if _, again, _ := askBVJ(h, away, solved, got, seed, 1); again == "" || lineageOf(t, again) != cl.Lineage {
		t.Errorf("one solve, asked for twice: %q and %q", got, again)
	}
	// Its time is that of its own solve, also where the credential it takes the
	// place of is the younger one.
	younger := cookies.IssueJValueAt(sec, cookies.FingerprintHash(poolJA4), cookies.FingerprintHash(poolUA),
		"0123456789abcdef01234567", 0, poolHost, "pow", now)
	_, got, _ = askBVJ(h, away, powPassAt(t, sec, away, poolHost, now-300), younger, cookies.PowSeed(sec, away, poolHost, now-300), 1)
	if cl, ok := cookies.ParseJValue(got, sec, poolHost, 604800); !ok || cl.Issued != now-300 {
		t.Errorf("a solve of five minutes ago: %q, claims %+v, want its own time", got, cl)
	}
}

// TestTheCredentialMovesToTheNetworkOfTheNewSolve: at home by day and on the
// phone's network after.  A pass is not carried from one network to another,
// so the visitor solves once on the second, and the credential is good there
// from then on.  It used to stay the first network's, and each change of
// address on the second was a challenge.
func TestTheCredentialMovesToTheNetworkOfTheNewSolve(t *testing.T) {
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "198.51.100.0/24:JP:64500,203.0.113.0/24:JP:64501")
	h := poolHandler(t)
	h.IPGeo = ipgeo.Open("", "")
	t.Cleanup(func() { h.IPGeo.Close() })
	sec := h.cfg().Secret.BVSecret
	const home, phone, moved = "198.51.100.7", "203.0.113.9", "203.0.113.77"
	now := time.Now().Unix()
	_, bvj, _ := askBVJ(h, home, powPassAt(t, sec, home, poolHost, now-600), "", cookies.PowSeed(sec, home, poolHost, now-600), 0)
	if bvj == "" {
		t.Fatal("no credential at home")
	}
	rr := poolPage(h, "/challenge/?_orig=/a", phone, "", bvj)
	if !strings.Contains(rr.Body.String(), "/*__BVJ_REFUSED__*/1") {
		t.Fatalf("on the phone's network: %d, want the challenge, and the page to say that the credential was refused", rr.Code)
	}
	solved := powPassAt(t, sec, phone, poolHost, now)
	code, got, answer := askBVJ(h, phone, solved, bvj, cookies.PowSeed(sec, phone, poolHost, now), 1)
	if code != http.StatusOK || got == "" {
		t.Fatalf("solved on the phone's network: %d %s, want the credential of this network", code, answer)
	}
	if rr := poolPage(h, "/challenge/?_orig=/a", moved, solved, got); rr.Code != http.StatusTemporaryRedirect {
		t.Errorf("a new address of the phone's network: %d, want the page again with the pass re-bound", rr.Code)
	}
}

// TestChallengeSaysWhetherTheCredentialDidNotHelp: the page passes it on with
// its call, so it has to be so: the browser has a credential, and the gates
// were asked.
func TestChallengeSaysWhetherTheCredentialDidNotHelp(t *testing.T) {
	page, err := assets.Static.ReadFile("static/challenge.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "bvj_refused: /*__BVJ_REFUSED__*/0,") {
		t.Fatal("challenge.html no longer carries bvj_refused: /*__BVJ_REFUSED__*/0")
	}
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "198.51.100.0/24:JP:64500,203.0.113.0/24:JP:64501")
	h := poolHandler(t)
	h.IPGeo = ipgeo.Open("", "")
	t.Cleanup(func() { h.IPGeo.Close() })
	cred := func(host string) string {
		return cookies.IssueJValueAt(h.cfg().Secret.BVSecret, cookies.FingerprintHash(poolJA4), cookies.FingerprintHash(poolUA),
			"0123456789abcdef01234567", 64500, host, "pow", time.Now().Unix()-600)
	}
	const away = "203.0.113.9"
	for _, c := range []struct {
		name, bvj, route string
		change           func(*settings.Settings)
		want             string
	}{
		{"no credential", "", "/challenge/?_orig=/a", nil, "0"},
		{"one of another site", cred("other.example"), "/challenge/?_orig=/a", nil, "0"},
		{"one of another network", cred(poolHost), "/challenge/?_orig=/a", nil, "1"},
		{"the gates not asked: too many requests", cred(poolHost), "/_rl/a", nil, "0"},
		{"the feature switched off", cred(poolHost), "/challenge/?_orig=/a", func(s *settings.Settings) { s.Rebind.Disabled = true }, "0"},
	} {
		saved := *h.cfg()
		if c.change != nil {
			h.updateSettingsInMemory(c.change)
		}
		rr := poolPage(h, c.route, away, "", c.bvj)
		if m := pageRefused.FindStringSubmatch(rr.Body.String()); m == nil || m[1] != c.want {
			t.Errorf("%s: %d, bvj_refused %v, want %s", c.name, rr.Code, m, c.want)
		}
		h.SetSettings(saved)
	}

	// A form has been through the gates before it gets the page.  Not one whose
	// address is too long to send it to again: nobody asked them.
	for _, c := range []struct{ name, orig, want string }{
		{"a refused form", "/order", "1"},
		{"a form with a long address", "/order?q=" + strings.Repeat("x", locationMax), "0"},
	} {
		req := poolRequest(http.MethodPost, "/challenge/?_orig="+c.orig, away, "", cred(poolHost), "x=1")
		for k, v := range map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Referer": "https://" + poolHost + "/form",
			"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"} {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeChallengeOrJSON(rr, req)
		html := rr.Body.String()
		if m := pageRefused.FindStringSubmatch(html); !strings.Contains(html, formBackOn) || m == nil || m[1] != c.want {
			t.Errorf("%s: %d, bvj_refused %v, want the page that goes back to it, and %s", c.name, rr.Code, m, c.want)
		}
	}
}

// TestChallengeSaysWhetherThePassWasGoodHere: nginx sent the request to the
// challenge with a pass that this daemon holds good at its address.  The page
// gives up on that after a few solves, so nothing else may look like it: a
// visitor whose address moves gets in by going on.
func TestChallengeSaysWhetherThePassWasGoodHere(t *testing.T) {
	page, err := assets.Static.ReadFile("static/challenge.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "bv_good: /*__BV_GOOD__*/0,") {
		t.Fatal("challenge.html no longer carries bv_good: /*__BV_GOOD__*/0")
	}
	h := poolHandler(t)
	sec := h.cfg().Secret.BVSecret
	const here, before = "198.51.100.7", "198.51.100.200"
	now := time.Now().Unix()
	elsewhere := powPassAvoiding(t, sec, before, poolHost, []string{here}, nil)
	for name, c := range map[string]struct{ bv, want string }{
		"no cookie":                          {"", "0"},
		"a pass solved here":                 {powPassAt(t, sec, here, poolHost, now), "1"},
		"a CAPTCHA's":                        {cookies.IssueValue(sec, here, poolHost, "captcha"), "1"},
		"one handed over to this address":    {cookies.IssueValue(sec, here, poolHost, "rebind"), "1"},
		"solved here, and another one since": {elsewhere + "~" + powPassAt(t, sec, here, poolHost, now-5), "1"},
		"solved here ten days ago":           {powPassAt(t, sec, here, poolHost, now-10*86400), "0"},
		"solved at the address before":       {elsewhere, "0"},
		"not a pass":                         {"stale", "0"},
	} {
		rr := poolPage(h, "/challenge/?_orig=/a", here, c.bv, "")
		if want := "bv_good: /*__BV_GOOD__*/" + c.want + ","; !strings.Contains(rr.Body.String(), want) {
			t.Errorf("%s: %d, want the page to carry %s", name, rr.Code, want)
		}
	}
}
