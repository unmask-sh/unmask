package handlers

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// partOf is a request for a part of an open page, as nginx's challenge route
// has it, from a visitor whose address has changed since they passed.
func partOf(uri, ip, lineage string, hdr map[string]string) *http.Request {
	r := asked(http.MethodGet, "/unmask/challenge/?_orig="+url.QueryEscape(uri), uri, "image")
	r.Header.Set("X-Real-IP", ip)
	r.Header.Set("Sec-Fetch-Mode", "no-cors")
	r.Header.Set("Accept", "*/*")
	for k, v := range hdr {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	return withRoamingPass(r, lineage)
}

// spentOf is what a solve has used of its two budgets, the pages' and the
// parts'.
func spentOf(t *testing.T, h *Handler, lineage string) int {
	t.Helper()
	return countOf(t, h, lineage) + countOf(t, h, lineage+db.LineageParts)
}

// countOf is the count of one budget.
func countOf(t *testing.T, h *Handler, budget string) (n int) {
	t.Helper()
	if err := h.DB.QueryRowContext(context.Background(),
		"SELECT COALESCE(MAX(`count`), 0) FROM unmask_rebind_lineage WHERE lineage = ?", budget).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// recordRows notes the rows the daemon writes from here on.  of gives how many
// there are of a phase, from an address, with a reason ("" for any).
func recordRows(t *testing.T) (of func(phase, ip, reason string) int) {
	t.Helper()
	type row struct{ phase, ip, reason string }
	var mu sync.Mutex
	var rows []row
	prev := events.OnInsert
	events.OnInsert = func(e *events.Event) {
		reason, _ := e.Payload["reason"].(string)
		mu.Lock()
		defer mu.Unlock()
		rows = append(rows, row{e.Phase, string(e.IPPacked), reason})
	}
	t.Cleanup(func() { events.OnInsert = prev })
	return func(phase, ip, reason string) (n int) {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range rows {
			if r.phase == phase && r.ip == string(events.PackIP(ip)) && (reason == "" || r.reason == reason) {
				n++
			}
		}
		return n
	}
}

// A visitor's address changes while a page is open.  What the page asks for
// next -- pictures, scripts, a fetch, an event stream -- used to be refused
// until the visitor opened a page anew; a form or a fetch posted from the same
// page went through.  Each is handed over as they are: sent again, once, with
// the re-bound pass.
func TestThePartsOfAnOpenPageAreHandedOver(t *testing.T) {
	h := passHandler(t)
	for name, hdr := range map[string]map[string]string{
		"picture":      {},
		"script":       {"Sec-Fetch-Dest": "script"},
		"fetch":        {"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Accept": "application/json"},
		"event stream": {"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Accept": "text/event-stream"},
		"download":     {"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "no-cors"},
		"old browser":  {"Sec-Fetch-Dest": "", "Sec-Fetch-Mode": "cors"},
		// nginx names a rule that watches or limits a rate, with no action: the
		// request is under it, and nothing is asked of the visitor for it.
		"watched fetch": {"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "X-Unmask-Rule": "r1", "X-Unmask-Rule-Action": ""},
		// A rule that asks for the proof of work: the pass handed over is one.
		"picture under a rule": {"X-Unmask-Rule": "r1", "X-Unmask-Rule-Action": "pow_only"},
	} {
		uri := "/part/" + strings.ReplaceAll(name, " ", "-") + "?a=1&b=%E3%81%82"
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, partOf(uri, "203.0.113.5", "linparts000000000000000a", hdr))
		if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != uri || w.Header().Get("X-Unmask-Mode") != "rebind" {
			t.Errorf("%s: status %d, Location %q, mode %q; want it sent again to %s", name, w.Code, w.Header().Get("Location"), w.Header().Get("X-Unmask-Mode"), uri)
		}
		bv := setCookieNamed(w, "_bv")
		if !cookies.Verify(strings.SplitN(bv, "~", 2)[0], "test-secret", "203.0.113.5", "example.com", 604800, 1209600, 18) {
			t.Errorf("%s: handed %q, no pass for the new address", name, bv)
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control %q; a kept redirect to itself is a loop", name, cc)
		}
	}
	head := partOf("/part/size", "203.0.113.5", "linparts000000000000000a", nil)
	head.Method = http.MethodHead
	w := httptest.NewRecorder()
	h.ServeChallengeOrJSON(w, head)
	if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/part/size" {
		t.Errorf("HEAD: status %d, Location %q", w.Code, w.Header().Get("Location"))
	}
}

// All a page asks for at once is one change of address, and one of the hour's
// ten.  Counted by the request, ten pictures used the hour up and the next
// page met the challenge.
func TestAPageFullOfPicturesIsOneMove(t *testing.T) {
	h, rows := passHandler(t), recordRows(t)
	const lineage = "linalbum0000000000000000"
	var wg sync.WaitGroup
	passes := make(chan string, 60)
	for i := range cap(passes) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			uri := fmt.Sprintf("/album/%d.jpg", i)
			w := httptest.NewRecorder()
			h.ServeChallengeOrJSON(w, partOf(uri, "203.0.113.5", lineage, nil))
			if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != uri {
				t.Errorf("%s: status %d, Location %q", uri, w.Code, w.Header().Get("Location"))
			}
			passes <- setCookieNamed(w, "_bv")
		}()
	}
	wg.Wait()
	close(passes)
	seen := map[string]bool{}
	for p := range passes {
		seen[p] = true
	}
	if len(seen) != 1 {
		t.Errorf("the pictures were handed %d different passes, want one", len(seen))
	}
	// The page asked for next, and a form of it, are the same move ...
	w := httptest.NewRecorder()
	h.ServeChallengeOrJSON(w, withRoamingPass(asked(http.MethodGet, "/unmask/challenge/?_orig=%2Falbum", "/album", "document"), lineage))
	if w.Code != http.StatusTemporaryRedirect {
		t.Errorf("the page: status %d", w.Code)
	}
	if n := spentOf(t, h, lineage); n != 1 {
		t.Errorf("one change of address used %d of the budget, want 1", n)
	}
	if n := rows("bv_rebind", "203.0.113.5", ""); n != 1 {
		t.Errorf("one change of address is recorded %d times, want once", n)
	}
	// ... and the next address is the next one.
	h.ServeChallengeOrJSON(httptest.NewRecorder(), partOf("/album/1.jpg", "203.0.113.6", lineage, nil))
	if n := spentOf(t, h, lineage); n != 2 {
		t.Errorf("two changes of address used %d of the budget, want 2", n)
	}
	// An IPv6 pass is the network's (/64), and so is the move.
	for _, ip := range []string{"2001:db8:1:2::a", "2001:db8:1:2::b"} {
		h.ServeChallengeOrJSON(httptest.NewRecorder(), partOf("/album/1.jpg", ip, lineage, nil))
	}
	if n := spentOf(t, h, lineage); n != 3 {
		t.Errorf("two addresses of one IPv6 network used %d of the budget, want 1", n-2)
	}
}

// What a page asks for in the background is counted at addresses where no page
// is opened: a tab that asks every minute, on a phone that changes its own.
// The parts have a budget for it, half as high as the pages', and neither
// takes from the other.
func TestThePartsTakeNothingFromThePages(t *testing.T) {
	for name, c := range map[string]struct {
		rebind       settings.RebindConfig
		parts, pages int
	}{
		"as shipped, in an hour": {settings.RebindConfig{}, 5, 10},
		"as shipped, in all":     {settings.RebindConfig{MaxRebindsPerHour: 100}, 8, 16},
		"one an hour":            {settings.RebindConfig{MaxRebindsPerHour: 1}, 0, 1},
		"one in all":             {settings.RebindConfig{MaxRebinds: 1}, 0, 1},
	} {
		h, rows := passHandler(t), recordRows(t)
		cfg := *h.cfg()
		cfg.Rebind = c.rebind
		h.SetSettings(cfg)
		address := 0
		// letOn asks from one address after another until one is refused.
		letOn := func(lineage string, page bool) (n int) {
			t.Helper()
			for ; n < 40; n++ {
				address++
				ip := fmt.Sprintf("198.51.100.%d", address)
				r := partOf("/poll", ip, lineage, map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors"})
				if page { // another one each time: one URL has a count of its own
					uri := fmt.Sprintf("/page/%d", address)
					r = withRoamingPass(asked(http.MethodGet, "/unmask/challenge/?_orig="+url.QueryEscape(uri), uri, "document"), lineage)
					r.Header.Set("X-Real-IP", ip)
				}
				w := httptest.NewRecorder()
				h.ServeChallengeOrJSON(w, r)
				if w.Code == http.StatusTemporaryRedirect {
					continue
				}
				want := 0 // of a refused part there is no row
				if page {
					want = 1
				}
				if said := rows("bv_rebind_reject", ip, "cap"); said != want {
					t.Errorf("%s: %d rows say that the budget is used up (page: %v), want %d", name, said, page, want)
				}
				break
			}
			return n
		}
		for i, pagesFirst := range []bool{false, true} {
			lineage := fmt.Sprintf("linbudget%015d", i)
			got := map[bool]int{}
			for _, page := range []bool{pagesFirst, !pagesFirst} {
				got[page] = letOn(lineage, page)
			}
			if got[false] != c.parts || got[true] != c.pages {
				t.Errorf("%s (pages first: %v): parts let on at %d addresses and pages at %d, want %d and %d", name, pagesFirst, got[false], got[true], c.parts, c.pages)
			}
			if pages, parts := countOf(t, h, lineage), countOf(t, h, lineage+db.LineageParts); pages != c.pages || parts != c.parts {
				t.Errorf("%s (pages first: %v): counted %d pages and %d parts, want %d and %d", name, pagesFirst, pages, parts, c.pages, c.parts)
			}
		}
	}
}

// deadServer is a database server that takes a statement and never answers,
// as one that was cut off does.
type deadServer struct{}

func (deadServer) Connect(context.Context) (driver.Conn, error) { return deadServer{}, nil }
func (deadServer) Driver() driver.Driver                        { return nil }
func (deadServer) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("not here") }
func (deadServer) Close() error                                 { return nil }
func (deadServer) Begin() (driver.Tx, error)                    { return nil, errors.New("not here") }
func (deadServer) ExecContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// The requests of a move wait for the one that is counted.  With a database
// that does not answer they get the challenge after a while, and so does the
// visitor who asks again: without a bound of its own the call held them, and
// every request after them, until nginx gave up.
func TestADeadDatabaseHoldsNoMove(t *testing.T) {
	defer func(d time.Duration) { moveCountTimeout = d }(moveCountTimeout)
	moveCountTimeout = 50 * time.Millisecond
	pool := sql.OpenDB(deadServer{})
	defer pool.Close()
	h := passHandler(t)
	h.DB = &db.DB{DB: pool, Driver: db.DriverMariaDB}
	prev := events.OnInsert
	events.OnInsert = func(*events.Event) {}
	defer func() { events.OnInsert = prev }()

	start := time.Now()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			h.ServeChallengeOrJSON(w, partOf(fmt.Sprintf("/%d.png", i), "203.0.113.5", "lindead00000000000000000", nil))
			if w.Code != http.StatusForbidden {
				t.Errorf("picture %d: status %d, want the refusal", i, w.Code)
			}
		}()
	}
	wg.Wait()
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("answered after %v", took)
	}
}

// The request that is counted for the others may be the one its visitor gives
// up on: a page stopped half way, a tab closed.  Its call goes on for them.
func TestTheOthersOfAMoveGoOnWithoutTheFirst(t *testing.T) {
	const ip, lineage = "203.0.113.5", "linleft00000000000000000"
	h := passHandler(t)
	first := partOf("/first.png", ip, lineage, nil)
	gone, leave := context.WithCancel(first.Context())
	leave()
	w := httptest.NewRecorder()
	h.ServeChallengeOrJSON(w, first.WithContext(gone))
	if n := spentOf(t, h, lineage); n != 1 || w.Code != http.StatusTemporaryRedirect {
		t.Errorf("the first request of a move, its visitor gone: status %d and %d of the budget used; those waiting for it are told the same", w.Code, n)
	}
}

// A part the gates refuse gets the refusal it always had, and no row of its
// own about the pass: a page asks for dozens, and the next page asked for has
// that row.  A forced reason is no roaming, a WebSocket handshake follows no
// redirect, and an address too long to name in a header cannot be sent again.
func TestAPartThatIsNotHandedOver(t *testing.T) {
	const ip = "203.0.113.5"
	refused := func(name string, h *Handler, r *http.Request) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		if w.Code != http.StatusForbidden || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") ||
			w.Header().Get("Location") != "" || setCookieNamed(w, "_bv") != "" {
			t.Errorf("%s: status %d type %q Location %q; want the JSON refusal and no cookie", name, w.Code, w.Header().Get("Content-Type"), w.Header().Get("Location"))
		}
	}
	h, rows := passHandler(t), recordRows(t)
	const lineage = "linrefused00000000000000"
	stranger := partOf("/a.png", ip, lineage, nil)
	stranger.Header.Del("Cookie")
	refused("no pass at all", h, stranger)
	stale := partOf("/a.png", ip, lineage, nil)
	stale.Header.Set("Cookie", "_bv=stale")
	refused("a pass without the credential", h, stale)
	forged := partOf("/a.png", ip, lineage, nil)
	forged.Header.Set("Cookie", "_bv=stale; _bvj=1.2.3.4.5.6.7")
	refused("a forged credential", h, forged)
	refused("another browser", h, partOf("/a.png", ip, lineage, map[string]string{"User-Agent": "Mozilla/5.0 (Macintosh) Safari/605.1.15"}))
	refused("a WebSocket", h, partOf("/live", ip, lineage, map[string]string{"Sec-Fetch-Dest": "", "Sec-Fetch-Mode": "", "Accept": "", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}))
	refused("a WebSocket that names its mode", h, partOf("/live", ip, lineage, map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "websocket"}))
	refused("an address too long", h, partOf("/a.png?"+strings.Repeat("q", locationMax), ip, lineage, nil))
	for name, hdr := range map[string]map[string]string{
		"honeypot":  {"X-Honeypot-Hit": "1"},
		"banned":    {"X-Banned": "1"},
		"protected": {"X-Protected-Mode": "captcha"},
		"rule":      {"X-Unmask-Rule": "r1", "X-Unmask-Rule-Action": "captcha_only", "X-Unmask-Needs-Captcha": "1"},
		"bot":       {"X-JA4-Action": "bot"},
	} {
		refused(name, h, partOf("/a.png", ip, lineage, hdr))
	}
	if n := spentOf(t, h, lineage); n != 0 {
		t.Errorf("the refused parts used %d of the budget", n)
	}
	if n := rows("bv_rebind_reject", ip, ""); n != 0 {
		t.Errorf("the refused parts left %d rows about the pass, want none", n)
	}
	// The page asked for next has it.
	page := withRoamingPass(asked(http.MethodGet, "/unmask/challenge/?_orig=%2F", "/", "document"), lineage)
	page.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh) Safari/605.1.15")
	h.ServeChallengeOrJSON(httptest.NewRecorder(), page)
	if n := rows("bv_rebind_reject", ip, "ua_mismatch"); n != 1 {
		t.Errorf("the page refused for the same reason left %d rows about the pass, want one", n)
	}
}

// nginx has the last word on a pass.  When it sends a request here that brings
// a re-bound entry good for this address, it has refused one: another secret
// in a configuration it has not loaded, a tier that takes nothing but a
// CAPTCHA solved here.  Handing over another would send the browser round
// between the two; the challenge gets the visitor on.
func TestAPassNginxDoesNotTakeIsNotHandedOverAgain(t *testing.T) {
	const ip, lineage = "203.0.113.5", "linvain00000000000000000"
	h, rows := passHandler(t), recordRows(t)
	ask := func(target, original, bv string) *httptest.ResponseRecorder {
		r := withRoamingPass(asked(http.MethodGet, target, original, "document"), lineage)
		r.Header.Set("Cookie", strings.Replace(r.Header.Get("Cookie"), "_bv=stale", "_bv="+bv, 1))
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		return w
	}
	const routed = "/unmask/challenge/?_orig=%2Fpage"
	first := ask(routed, "/page", "stale")
	handed := setCookieNamed(first, "_bv")
	if first.Code != http.StatusTemporaryRedirect || handed == "" {
		t.Fatalf("precondition: status %d, cookie %q", first.Code, handed)
	}
	again := ask(routed, "/page", handed)
	if again.Code != http.StatusForbidden || again.Header().Get("X-Unmask-Mode") == "rebind" || !strings.HasPrefix(again.Header().Get("Content-Type"), "text/html") {
		t.Errorf("back with the pass it was handed: status %d mode %q, want the challenge page", again.Code, again.Header().Get("X-Unmask-Mode"))
	}
	if n := spentOf(t, h, lineage); n != 1 {
		t.Errorf("used %d of the budget, want 1", n)
	}
	if n := rows("bv_rebind_reject", ip, "not_taken"); n != 1 {
		t.Errorf("%d rows say that the pass was not taken, want one", n)
	}

	// The challenge opened at its own address: nginx refused nothing, and the
	// visitor goes on to the page they came from.
	own := "/unmask/challenge/?_orig=%2Fapi%2Fitems&_return=%2Fpage"
	if w := ask(own, own, handed); w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/page" {
		t.Errorf("the challenge at its own address: status %d, Location %q, want the way back to /page", w.Code, w.Header().Get("Location"))
	}
	// An entry handed over for another address says nothing about this one.
	other := cookies.IssueValue("test-secret", "198.51.100.77", "example.com", "rebind")
	if w := ask(routed, "/page", other); w.Code != http.StatusTemporaryRedirect {
		t.Errorf("with an entry of another address: status %d, want it handed over", w.Code)
	}
}

// A client that follows the redirect and does not keep the pass is back at the
// same URL at once.  It meets the challenge before a browser would give up on
// the redirects, and has used one change of address.
func TestAClientThatKeepsNoPassMeetsTheChallenge(t *testing.T) {
	const lineage = "linkeepsnone000000000000"
	h, rows := passHandler(t), recordRows(t)
	n := 0
	for ; n < 30; n++ {
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, withRoamingPass(asked(http.MethodGet, "/unmask/challenge/?_orig=%2Fpage", "/page", "document"), lineage))
		if w.Code == http.StatusTemporaryRedirect {
			continue
		}
		if w.Code != http.StatusForbidden || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Errorf("after %d redirects: status %d type %q, want the challenge page", n, w.Code, w.Header().Get("Content-Type"))
		}
		break
	}
	if n != moveAsksPerURL {
		t.Errorf("the challenge came after %d redirects, want %d", n, moveAsksPerURL)
	}
	if spent, said := spentOf(t, h, lineage), rows("bv_rebind_reject", "203.0.113.5", "not_taken"); spent != 1 || said != 1 {
		t.Errorf("used %d of the budget, and %d rows say that the pass was not taken; want 1 and 1", spent, said)
	}
}
