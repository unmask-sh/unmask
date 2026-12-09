package handlers

import (
	"strconv"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/evict"
)

// The verify stash, full, lets the oldest tenth go and keeps the rest: the
// refusal marks of the verifies made before a flood stand.  The stash used
// to start over at its bound.
func TestScoreStashFullLetsTheOldestGo(t *testing.T) {
	var s btStash[bool]
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	at := func(i int) time.Time { return now.Add(time.Duration(i) * time.Microsecond) }
	for i := 0; i < scoreStashMax; i++ {
		s.put("bt"+strconv.Itoa(i), true, at(i))
	}
	s.put("new", true, at(scoreStashMax))
	if len(s.m) != evict.Target(scoreStashMax)+1 {
		t.Errorf("the stash holds %d, want %d", len(s.m), evict.Target(scoreStashMax)+1)
	}
	late := at(scoreStashMax + 1)
	if _, ok := s.get("bt0", late); ok {
		t.Error("the oldest entry stayed")
	}
	for _, k := range []string{"bt" + strconv.Itoa(scoreStashMax-1), "bt" + strconv.Itoa(scoreStashMax/2), "new"} {
		if _, ok := s.get(k, late); !ok {
			t.Errorf("%s went", k)
		}
	}
}
