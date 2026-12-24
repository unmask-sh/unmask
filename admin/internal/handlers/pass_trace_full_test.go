package handlers

import (
	"strconv"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/evict"
)

// A window's beacon budget that counts as many addresses as it may still
// holds every count it has: an address over its limit stays over it, and an
// address the full window has not counted is let through uncounted.  The
// counts used to start over for everyone at the first address past the bound.
func TestPassTraceBudgetKeepsItsCountsWhenFull(t *testing.T) {
	var p passTrace
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	for i, want := range []bool{true, true, false} {
		if got := p.take("busy", "busy", 2, now); got != want {
			t.Fatalf("the busy address's take %d: %v, want %v (a limit of two)", i+1, got, want)
		}
	}
	for i := 0; len(p.budget) < passTraceAddrsMax; i++ {
		p.take("a"+strconv.Itoa(i), "a"+strconv.Itoa(i), 2, now)
	}
	if !p.take("new", "new", 2, now) || !p.takeQuiet("new2", 2, now) {
		t.Error("an address past the bound was refused")
	}
	if len(p.budget) != passTraceAddrsMax {
		t.Errorf("the budget counts %d addresses, want %d", len(p.budget), passTraceAddrsMax)
	}
	if p.take("busy", "busy", 2, now) {
		t.Error("the busy address's count started over when the table filled")
	}
	// The next window starts afresh, as before.
	if !p.take("busy", "busy", 2, now.Add(passTraceWindow+time.Second)) {
		t.Error("a new window kept the old counts")
	}
}

// The dropped counts, full, let the tenth go whose last drop is oldest.
func TestPassTraceDroppedLetsTheOldestGo(t *testing.T) {
	var p passTrace
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	for i := 0; i < passTraceAddrsMax; i++ {
		p.drop("a"+strconv.Itoa(i), now.Add(time.Duration(i)*time.Microsecond))
	}
	late := now.Add(time.Second)
	p.drop("fresh", late)
	if len(p.dropped) != evict.Target(passTraceAddrsMax)+1 {
		t.Errorf("%d dropped counts, want %d", len(p.dropped), evict.Target(passTraceAddrsMax)+1)
	}
	if n, _ := p.droppedFor("a0", late); n != 0 {
		t.Error("the oldest count stayed")
	}
	if n, _ := p.droppedFor("a"+strconv.Itoa(passTraceAddrsMax-1), late); n != 1 {
		t.Error("the newest count went")
	}
	if n, _ := p.droppedFor("fresh", late); n != 1 {
		t.Error("the new count was not kept")
	}
}

// A dropped count a day past its last drop is over: a new drop from the same
// address begins at one, and is not added to what was counted before.
func TestPassTraceDroppedStartsOverAfterADay(t *testing.T) {
	var p passTrace
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		p.drop("a", now)
	}
	p.drop("a", now.Add(passTraceDroppedKeep)) // the day is not over
	if n, _ := p.droppedFor("a", now.Add(passTraceDroppedKeep)); n != 6 {
		t.Errorf("%d dropped, want 6", n)
	}
	later := now.Add(2*passTraceDroppedKeep + time.Second)
	if n, _ := p.droppedFor("a", later); n != 0 {
		t.Errorf("%d dropped a day after the last, want 0", n)
	}
	p.drop("a", later)
	if n, _ := p.droppedFor("a", later); n != 1 {
		t.Errorf("%d dropped, want 1: the old count was carried on", n)
	}
}

// The passes remembered, full, let the oldest tenth go, and keep a /bvj issue
// still in its grace however old.
func TestPassTraceSeenKeepsTheNewestAndThePending(t *testing.T) {
	var p passTrace
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	at := func(i int) time.Time { return now.Add(time.Duration(i) * time.Microsecond) }
	if !p.bvjPass("k0", at(0)) {
		t.Fatal("the first pass's issue")
	}
	for i := 1; i < passTraceSeenMax; i++ {
		p.beaconPass("k"+strconv.Itoa(i), at(i))
	}
	if !p.beaconPass("new", at(passTraceSeenMax)) {
		t.Fatal("a new pass past the bound was not kept")
	}
	if len(p.seen) != evict.Target(passTraceSeenMax)+1 {
		t.Errorf("%d passes remembered, want %d", len(p.seen), evict.Target(passTraceSeenMax)+1)
	}
	if s := p.seen["k0"]; s == nil || !s.bvjPending {
		t.Error("the issue in its grace was let go")
	}
	if p.seen["k1"] != nil {
		t.Error("the oldest pass stayed")
	}
	if p.seen["k"+strconv.Itoa(passTraceSeenMax-1)] == nil {
		t.Error("the newest pass went")
	}
	// A pass still remembered is not recorded twice.
	if p.beaconPass("k"+strconv.Itoa(passTraceSeenMax-1), at(passTraceSeenMax+1)) {
		t.Error("a remembered pass was recorded again")
	}
}
