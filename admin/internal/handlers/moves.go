// One change of address, one count.
//
// A visitor whose address changed asks for more than one thing at a time: the
// page's pictures and its scripts' calls leave side by side, each with the
// pass of the address before.  All of them are one move.  The rebind budget
// (db.RebindAllow) is meant in moves -- the few of a phone on its way, the
// many of a stolen cookie spread over a proxy pool -- and counted by the
// request, ten pictures of one page used up the hour's.
//
// So the first request of a move is the one that is counted and recorded, and
// the others are handed the same pass for as long as the move lasts.  One that
// comes while the first is still being counted waits for that answer: asking
// for itself, it would take a slot of its own.
//
// Kept in memory, by each daemon for itself.  A move whose requests are spread
// over several nodes counts once on each, and a daemon that starts over counts
// it once more.  Nothing gets through that the budget would have stopped: what
// goes uncounted is a pass handed to an address that has just been given it.

package handlers

import (
	"context"
	"hash/maphash"
	"sync"
	"time"
)

const (
	// moveLasts: how long after the first answer a request from the same
	// address belongs to the same move.  The browser had sent it before that
	// answer reached it, which is a matter of seconds, and of some more on a
	// slow line.
	moveLasts = time.Minute

	// moveAsksPerURL: how many requests for one URL a move answers.  The
	// answer sends the browser to the URL it has just asked for, so a browser
	// that does not keep the pass is back at the same one at once.  It has to
	// meet the challenge before it gives up on the redirects, which browsers
	// do after 16 to 20 of them and show an error page.  And high enough for a
	// page whose calls all go to one URL, side by side.
	//
	// A page asked for is counted for the solve, whatever the address (a
	// browser with several exits, coming round by one and then another, was at
	// its error page first); what is not a page, by the move.
	moveAsksPerURL = 12

	// maxMoves bounds the memory.  Past it a request is counted by itself, as
	// each of them once was, and the pages of one solve make room for the
	// next one's.
	maxMoves = 1024

	// partShare: the parts of a page have a budget of their own, half as high
	// as the pages'.  A page that is refused is a challenge on the screen; a
	// part that is refused comes with the next page.  And parts spend where no
	// page would: a tab that asks every minute counts each address a phone
	// comes by, a page behind a proxy that picks an exit for each connection
	// several at once, and several nodes the parts of one page a time each.
	// On one budget they left the pages nothing, and the page opened next met
	// the challenge.
	partShare = 2
)

// moveCountTimeout bounds the call that counts.  It runs under no request's
// end (see rebind), and the others of the move wait for it.  A variable for
// the tests.
var moveCountTimeout = 5 * time.Second

// moves are the changes of address of the last minute.  The zero value is
// ready to use.
type moves struct {
	mu    sync.Mutex
	seed  maphash.Seed
	m     map[string]*move     // by solve and address
	pages map[string]*pageAsks // by solve
	now   func() time.Time     // a test's clock; nil is time.Now
}

type move struct {
	done  chan struct{} // closed once the first request has its answer
	part  bool          // the first request was for a page's part, counted as one
	pass  string        // the _bv entry handed over; "" when none was
	err   error         // why the budget could not be asked, if it could not
	until time.Time     // the move's end; zero while the first one is counted
	asks  urlAsks
}

// pageAsks are the pages one solve asked for within moveLasts.
type pageAsks struct {
	until time.Time
	asks  urlAsks
}

// urlAsks: how many requests each URL had, by its hash.
type urlAsks [256]uint8

// moveAsk is one request of a move.
type moveAsk struct {
	solve string // whose move it is (the lineage)
	addr  string // the address the pass is to be bound to
	url   string // what was asked for
	page  bool   // the browser shows the answer: a page, or a form's
	part  bool   // one of the parts of a page, which have a budget of their own
}

// moveAnswer is what a request of a move is told.
type moveAnswer int

const (
	moveCounted moveAnswer = iota // the first one: counted, and the one to record
	moveKnown                     // one more of a move already counted
	moveRefused                   // the budget is used up, or could not be asked (the error)
	moveInVain                    // the same URL too often: the pass does not stay with the client
)

// hand answers one request: the pass to hand over, "" for none.  count asks
// the budget and makes the pass; it runs for the first request of the move
// alone.
func (ms *moves) hand(ctx context.Context, ask moveAsk, count func() (string, error)) (string, moveAnswer, error) {
	ms.mu.Lock()
	if ms.m == nil {
		ms.m, ms.pages, ms.seed = make(map[string]*move), make(map[string]*pageAsks), maphash.MakeSeed()
	}
	slot := uint8(maphash.String(ms.seed, ask.url)) // of 256: see urlAsks
	inVain := ask.page && ms.pageInVain(ask.solve, slot)
	ms.mu.Unlock()
	if inVain {
		return "", moveInVain, nil
	}
	return ms.join(ctx, ask, slot, count)
}

// join is hand for a request that is not in vain by the solve's count.
func (ms *moves) join(ctx context.Context, ask moveAsk, slot uint8, count func() (string, error)) (string, moveAnswer, error) {
	key := ask.solve + " " + ask.addr
	ms.mu.Lock()
	now := ms.clock()
	mv := ms.m[key]
	if mv != nil && mv.over(now) {
		delete(ms.m, key)
		mv = nil
	}
	if mv != nil {
		if !ask.page && !mv.asks.take(slot) {
			ms.mu.Unlock()
			return "", moveInVain, nil
		}
		ms.mu.Unlock()
		select {
		case <-mv.done:
		case <-ctx.Done():
			return "", moveRefused, ctx.Err()
		}
		switch {
		case mv.pass != "":
			return mv.pass, moveKnown, nil
		case mv.err == nil && mv.part != ask.part:
			// Refused on the parts' budget, or on the pages'.  This request
			// has the other one.
			return ms.join(ctx, ask, slot, count)
		}
		return "", moveRefused, mv.err
	}
	if len(ms.m) >= maxMoves {
		for k, old := range ms.m {
			if old.over(now) {
				delete(ms.m, k)
			}
		}
	}
	mv = &move{done: make(chan struct{}), part: ask.part}
	if !ask.page {
		mv.asks.take(slot)
	}
	if len(ms.m) < maxMoves {
		ms.m[key] = mv
	}
	ms.mu.Unlock()

	defer func() {
		ms.mu.Lock()
		if mv.pass != "" {
			mv.until = ms.clock().Add(moveLasts)
		} else if ms.m[key] == mv {
			delete(ms.m, key) // the next request asks the budget again
		}
		ms.mu.Unlock()
		close(mv.done)
	}()
	mv.pass, mv.err = count()
	if mv.pass == "" {
		return "", moveRefused, mv.err
	}
	return mv.pass, moveCounted, nil
}

// pageInVain counts a page asked for, and reports whether the solve has asked
// for it too often already.  The caller holds mu.
func (ms *moves) pageInVain(solve string, slot uint8) bool {
	now := ms.clock()
	p := ms.pages[solve]
	if p == nil || now.After(p.until) {
		delete(ms.pages, solve)
		if len(ms.pages) >= maxMoves {
			for k, old := range ms.pages {
				if now.After(old.until) {
					delete(ms.pages, k)
				}
			}
		}
		// Nothing over: any other gives way, and its pages count from the
		// start.  Were this one not kept, a client that never sends its pass
		// back would be redirected without end.
		for k := range ms.pages {
			if len(ms.pages) < maxMoves {
				break
			}
			delete(ms.pages, k)
		}
		p = &pageAsks{until: now.Add(moveLasts)}
		ms.pages[solve] = p
	}
	return !p.asks.take(slot)
}

// take counts one more request for a URL, or reports that it had its share.
func (a *urlAsks) take(slot uint8) bool {
	if a[slot] >= moveAsksPerURL {
		return false
	}
	a[slot]++
	return true
}

// over reports whether the move is one of the past.  One still being counted
// never is.
func (mv *move) over(now time.Time) bool {
	return !mv.until.IsZero() && now.After(mv.until)
}

func (ms *moves) clock() time.Time {
	if ms.now != nil {
		return ms.now()
	}
	return time.Now()
}
