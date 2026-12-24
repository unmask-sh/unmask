package handlers

import (
	"context"
	"errors"
	"hash/maphash"
	"strconv"
	"sync"
	"testing"
	"time"
)

// The first request of a change of address is the one the budget is asked for,
// and the others are handed what it got: those that come while it is being
// asked, by waiting for the answer.
func TestAMoveIsCountedOnce(t *testing.T) {
	var ms moves
	var mu sync.Mutex
	counted, gate := 0, make(chan struct{})
	count := func() (string, error) {
		<-gate
		mu.Lock()
		defer mu.Unlock()
		counted++
		return "pass" + strconv.Itoa(counted), nil
	}
	const n = 40
	type got struct {
		pass string
		how  moveAnswer
	}
	answers := make(chan got, n)
	for i := range n {
		go func() {
			pass, how, err := ms.hand(context.Background(), moveAsk{solve: "solve", addr: "203.0.113.5", url: "GET /img/" + strconv.Itoa(i)}, count)
			if err != nil {
				t.Errorf("request %d: %v", i, err)
			}
			answers <- got{pass, how}
		}()
	}
	select {
	case a := <-answers:
		t.Fatalf("a request was answered (%v) before the budget was asked", a)
	case <-time.After(50 * time.Millisecond):
	}
	close(gate)
	first := 0
	for range n {
		a := <-answers
		if a.pass != "pass1" {
			t.Errorf("a request was handed %q, want the pass of the first", a.pass)
		}
		if a.how == moveCounted {
			first++
		} else if a.how != moveKnown {
			t.Errorf("a request was told %d", a.how)
		}
	}
	if counted != 1 || first != 1 {
		t.Errorf("the budget was asked %d times and %d requests were told they are the first, want one each", counted, first)
	}

	// Another address, and another solve at the same one, are moves of their own.
	for _, ask := range []moveAsk{{solve: "solve", addr: "203.0.113.6"}, {solve: "other", addr: "203.0.113.5"}} {
		if _, how, _ := ms.hand(context.Background(), ask, count); how != moveCounted {
			t.Errorf("%+v: told %d, want a move of its own", ask, how)
		}
	}
}

// A refusal is not kept: those waiting for it are refused with it, and the
// next request asks again (the hour may be over, the database free).
func TestARefusedMoveIsAskedAgain(t *testing.T) {
	var ms moves
	busy := errors.New("busy")
	for i, c := range []struct {
		pass string
		err  error
		how  moveAnswer
	}{{"", nil, moveRefused}, {"", busy, moveRefused}, {"pass", nil, moveCounted}, {"never asked", nil, moveKnown}} {
		pass, how, err := ms.hand(context.Background(), moveAsk{solve: "k"}, func() (string, error) { return c.pass, c.err })
		if how != c.how || !errors.Is(err, c.err) {
			t.Errorf("request %d: told %d (%v), want %d (%v)", i, how, err, c.how, c.err)
		}
		if want := map[moveAnswer]string{moveCounted: "pass", moveKnown: "pass"}[c.how]; pass != want {
			t.Errorf("request %d: handed %q, want %q", i, pass, want)
		}
	}
}

// The answer sends a browser back to the URL it has just asked for.  One that
// does not keep the pass comes round to it again and again, and the end of
// that has to be the challenge, not the browser's error page.
func TestAMoveEndsForAClientThatKeepsNoPass(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ms := moves{now: func() time.Time { return now }}
	counted := 0
	ask := func(a moveAsk) moveAnswer {
		_, how, _ := ms.hand(context.Background(), a, func() (string, error) { counted++; return "pass", nil })
		return how
	}
	// Browsers give up on a chain of redirects at 16 to 20.
	if moveAsksPerURL >= 16 {
		t.Errorf("the challenge comes after %d redirects: a browser has shown its error page by then", moveAsksPerURL)
	}
	for _, page := range []bool{true, false} {
		counted = 0
		a := moveAsk{solve: "k", addr: "203.0.113.5", url: "GET /list", page: page}
		for i := range moveAsksPerURL {
			if how := ask(a); (i == 0 && how != moveCounted) || (i > 0 && how != moveKnown) {
				t.Fatalf("page %v, request %d: told %d", page, i+1, how)
			}
		}
		if how := ask(a); how != moveInVain {
			t.Errorf("page %v, request %d: told %d, want it sent to the challenge", page, moveAsksPerURL+1, how)
		}
		// What else the page asks for is not held to the count of that URL.
		// (Two URLs may share a slot.  The seed is another in every run, and
		// one picture in 256 has the list's.)
		slot := func(url string) uint8 { return uint8(maphash.String(ms.seed, url)) }
		for i := range 60 {
			img := "GET /img/" + strconv.Itoa(i)
			if slot(img) == slot(a.url) {
				continue
			}
			if how := ask(moveAsk{solve: "k", addr: "203.0.113.5", url: img, part: true}); how != moveKnown {
				t.Errorf("page %v, picture %d: told %d", page, i, how)
			}
		}
		if counted != 1 {
			t.Errorf("page %v: the budget was asked %d times, want once", page, counted)
		}
		// A minute on, it is another move.
		now = now.Add(moveLasts + time.Second)
		if how := ask(a); how != moveCounted || counted != 2 {
			t.Errorf("page %v, after the move's end: told %d, the budget asked %d times; want a move of its own", page, how, counted)
		}
		now = now.Add(moveLasts + time.Second)
	}
}

// A browser that comes round by several addresses is at its error page after
// as many redirects as one with a single address: a page is counted for the
// solve.  What the browser shows no page for is counted for the move, as
// several addresses ask for one URL side by side.
func TestAPageAskedForFromSeveralAddressesIsCountedOnce(t *testing.T) {
	for _, page := range []bool{true, false} {
		var ms moves
		handed := 0
		for i := range 4 * moveAsksPerURL {
			_, how, _ := ms.hand(context.Background(), moveAsk{solve: "k", addr: strconv.Itoa(i % 4), url: "GET /", page: page},
				func() (string, error) { return "pass", nil })
			if how == moveInVain {
				break
			}
			handed++
		}
		if want := map[bool]int{true: moveAsksPerURL, false: 4 * moveAsksPerURL}[page]; handed != want {
			t.Errorf("page %v: sent back %d times from four addresses, want %d", page, handed, want)
		}
		// Another solve's visitor is another browser.
		if _, how, _ := ms.hand(context.Background(), moveAsk{solve: "other", url: "GET /", page: page},
			func() (string, error) { return "pass", nil }); how != moveCounted {
			t.Errorf("page %v: another solve is told %d", page, how)
		}
	}
}

// The parts of a page have a budget of their own.  A page asked for while one
// of them is being counted waits for that answer, and where it is no, asks for
// itself.  So does a part behind a page.
func TestAPageIsNotRefusedInItsPartsPlace(t *testing.T) {
	for _, c := range []struct {
		name        string
		first, next moveAsk
		how         moveAnswer
	}{
		{"a page behind its part", moveAsk{solve: "k", part: true}, moveAsk{solve: "k", page: true}, moveCounted},
		{"a posted fetch behind a part", moveAsk{solve: "k", part: true}, moveAsk{solve: "k"}, moveCounted},
		{"a part behind a part", moveAsk{solve: "k", part: true}, moveAsk{solve: "k", part: true}, moveRefused},
		{"a page behind a page", moveAsk{solve: "k", page: true}, moveAsk{solve: "k", page: true}, moveRefused},
		{"a part behind its page", moveAsk{solve: "k", page: true}, moveAsk{solve: "k", part: true}, moveCounted},
	} {
		var ms moves
		asked, gate, over := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(over)
			if _, how, _ := ms.hand(context.Background(), c.first, func() (string, error) { close(asked); <-gate; return "", nil }); how != moveRefused {
				t.Errorf("%s: the first was told %d", c.name, how)
			}
		}()
		<-asked
		answer := make(chan moveAnswer)
		go func() {
			_, how, _ := ms.hand(context.Background(), c.next, func() (string, error) { return "pass", nil })
			answer <- how
		}()
		select {
		case how := <-answer:
			t.Fatalf("%s: answered (%d) before the first was", c.name, how)
		case <-time.After(20 * time.Millisecond):
		}
		close(gate)
		<-over
		if how := <-answer; how != c.how {
			t.Errorf("%s: told %d, want %d", c.name, how, c.how)
		}
	}
	// A fault of the database is the same for both.
	var ms moves
	asked, gate := make(chan struct{}), make(chan struct{})
	go func() {
		_, _, _ = ms.hand(context.Background(), moveAsk{solve: "k", part: true}, func() (string, error) { close(asked); <-gate; return "", errors.New("busy") })
	}()
	<-asked
	time.AfterFunc(20*time.Millisecond, func() { close(gate) })
	if _, how, err := ms.hand(context.Background(), moveAsk{solve: "k", page: true}, func() (string, error) { return "pass", nil }); how == moveRefused && err == nil {
		t.Error("a page behind a part whose budget could not be asked was refused with no word of the fault")
	}
}

// What is kept is bounded.  Past the bound a request is counted by itself, and
// the room of the moves that are over is used again.
func TestTheMovesKeptAreBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ms := moves{now: func() time.Time { return now }}
	counted := 0
	ask := func(solve string) moveAnswer {
		_, how, _ := ms.hand(context.Background(), moveAsk{solve: solve, page: true}, func() (string, error) { counted++; return "pass", nil })
		return how
	}
	for i := range maxMoves {
		ask("k" + strconv.Itoa(i))
	}
	for range 3 {
		if how := ask("one more"); how != moveCounted {
			t.Errorf("past the bound: told %d, want each request counted", how)
		}
	}
	if len(ms.m) != maxMoves || len(ms.pages) != maxMoves || counted != maxMoves+3 {
		t.Errorf("%d moves and the pages of %d solves kept, %d counted; want %d, %d and %d", len(ms.m), len(ms.pages), counted, maxMoves, maxMoves, maxMoves+3)
	}
	now = now.Add(moveLasts + time.Second)
	if ask("a later one"); len(ms.m) != 1 || len(ms.pages) != 1 {
		t.Errorf("%d moves and the pages of %d solves kept once the others are over, want the new one alone", len(ms.m), len(ms.pages))
	}
}

// With as many solves asking for pages as are kept, one more that never sends
// its pass back is told so all the same.
func TestAPageIsCountedWithTheTableFull(t *testing.T) {
	var ms moves
	page := func(solve string) moveAsk { return moveAsk{solve: solve, url: "GET /", page: true} }
	for i := range maxMoves {
		ms.hand(context.Background(), page("k"+strconv.Itoa(i)), func() (string, error) { return "", nil })
	}
	if len(ms.m) != 0 || len(ms.pages) != maxMoves {
		t.Fatalf("%d moves and the pages of %d solves kept, want none and %d", len(ms.m), len(ms.pages), maxMoves)
	}
	handed := 0
	for ; handed <= moveAsksPerURL; handed++ {
		if _, how, _ := ms.hand(context.Background(), page("one more"), func() (string, error) { return "pass", nil }); how == moveInVain {
			break
		}
	}
	if handed != moveAsksPerURL || len(ms.pages) != maxMoves {
		t.Errorf("handed over %d times, with the pages of %d solves kept; want %d and %d", handed, len(ms.pages), moveAsksPerURL, maxMoves)
	}
}

// A visitor who gives up while the first request is being asked for is not
// kept waiting, and the move goes on without them.
func TestAMoveOutlivesAVisitorWhoLeft(t *testing.T) {
	var ms moves
	gate, asked := make(chan struct{}), make(chan struct{})
	first := make(chan string)
	go func() {
		pass, _, _ := ms.hand(context.Background(), moveAsk{solve: "k", url: "GET /"}, func() (string, error) { close(asked); <-gate; return "pass", nil })
		first <- pass
	}()
	<-asked
	ctx, leave := context.WithCancel(context.Background())
	leave()
	if pass, how, err := ms.hand(ctx, moveAsk{solve: "k", url: "GET /a.png"}, nil); pass != "" || how != moveRefused || !errors.Is(err, context.Canceled) {
		t.Errorf("a visitor who left: handed %q, told %d (%v)", pass, how, err)
	}
	close(gate)
	if pass := <-first; pass != "pass" {
		t.Errorf("the first request was handed %q", pass)
	}
	if pass, how, _ := ms.hand(context.Background(), moveAsk{solve: "k", url: "GET /b.png"}, nil); pass != "pass" || how != moveKnown {
		t.Errorf("the next request: handed %q, told %d", pass, how)
	}
}
