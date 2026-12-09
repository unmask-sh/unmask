package handlers

import (
	"net/http"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/evict"
)

// scoreStash keeps the CAPTCHA score each /verify computed, by the page's
// beacon token, for the beacon that reports the outcome.
//
// The verify answer used to carry the score, and the page echoed it on its
// verify_ng / bv_* beacon, which is where the hunt and the CAPTCHA failure
// ranking read it.  Saying the number back is an oracle: a script shaping a
// fabricated signal learns from each answer how close it is.  The page has no
// use for it, so the answer stops carrying it and the daemon writes what it
// computed on the beacon itself (DebugBeacon), which also makes the recorded
// score the daemon's rather than the page's word.
//
// In this process only: behind a balancer the beacon may reach another node
// than the verify did, and that beacon records no score -- the same bound the
// single-use proof-of-load token already lives with.  Entries live as long as
// a beacon token does and are swept as the stash is used; past scoreStashMax
// the oldest tenth goes rather than the stash grow.  (It used to start over,
// and whoever filled it took the refusal marks of everyone else's verifies
// with it.)
//
// verifyRefusals is the same stash for the other outcome the daemon knows
// first-hand: that its verify refused the page's answer, and from which
// address (limitAddr).  The page's verify_ng beacon carries the daemon's
// mark (verify_refused) only when the same address's verify was refused
// under the same beacon token; the over-block breaker counts a failure only
// by that mark (events.StuckVisitors).  A verify_ng beacon is otherwise the
// page's word, which anyone holding a beacon token can send from as many
// addresses as they have.
type btStash[V comparable] struct {
	mu sync.Mutex
	m  map[string]btEntry[V]
}

type btEntry[V comparable] struct {
	v  V
	at time.Time
}

// scoreStash: the CAPTCHA score of each verify, by beacon token.
type scoreStash = btStash[float64]

const scoreStashMax = 100000

// put remembers v for bt.  A bt longer than any beacon token is not kept.
// The refusals are put only under a token the daemon issued (a refusal
// takes no budget); a score only once the answer's budget was taken.
// Expired entries are swept when a new key lands at a multiple of 256: a
// held key does not change the size, and swept on every put of it, the
// table was walked each time.
func (s *btStash[V]) put(bt string, v V, now time.Time) {
	if bt == "" || len(bt) > 200 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]btEntry[V]{}
	}
	if _, held := s.m[bt]; !held && (len(s.m)%256 == 0 || len(s.m) >= scoreStashMax) {
		for k, e := range s.m {
			if now.Sub(e.at) > beaconTokenTTL {
				delete(s.m, k)
			}
		}
		if len(s.m) >= scoreStashMax {
			target := evict.Target(scoreStashMax)
			evict.Until(s.m, func(a, b btEntry[V]) bool { return a.at.Before(b.at) },
				func() bool { return len(s.m) <= target }, nil)
		}
	}
	s.m[bt] = btEntry[V]{v: v, at: now}
}

// get is the value put for bt, if one was and it is not older than a beacon
// token lives.
func (s *btStash[V]) get(bt string, now time.Time) (V, bool) {
	var zero V
	if bt == "" {
		return zero, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[bt]
	if !ok || now.Sub(e.at) > beaconTokenTTL {
		return zero, false
	}
	return e.v, true
}

// isCaptchaOutcomePhase: the beacons that report how a CAPTCHA verify went --
// a refusal, or the pass of a chain that ends in a CAPTCHA -- the ones the
// score belongs on.
func isCaptchaOutcomePhase(phase string) bool {
	switch phase {
	case "verify_ng", "bv_captcha_only", "bv_pow_then_captcha":
		return true
	}
	return false
}

// statusWriter remembers the status an answer was given, for the verify's
// record of its own refusals (VerifyJSON).
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}
