package evict

import "testing"

// Until deletes in rank order and stops as soon as there is enough room,
// telling gone of each entry it deleted.
func TestUntilDeletesInRankOrderAndStops(t *testing.T) {
	m := map[string]int{"a": 5, "b": 1, "c": 4, "d": 2, "e": 3}
	var gone []string
	Until(m, func(a, b int) bool { return a < b }, func() bool { return len(m) <= 3 }, func(k string, _ int) { gone = append(gone, k) })
	if len(m) != 3 || len(gone) != 2 || gone[0] != "b" || gone[1] != "d" {
		t.Errorf("left %v, deleted %v; want the two lowest (b, d) gone", m, gone)
	}
	for _, k := range []string{"a", "c", "e"} {
		if _, ok := m[k]; !ok {
			t.Errorf("%s deleted", k)
		}
	}
}

// With room enough already, nothing is deleted and the table is not walked.
func TestUntilWithRoomDoesNothing(t *testing.T) {
	m := map[int]int{1: 1, 2: 2}
	Until(m, func(a, b int) bool { panic("ranked a table with room") }, func() bool { return true }, nil)
	if len(m) != 2 {
		t.Errorf("table now %v", m)
	}
}

// Target is the bound less a tenth, and at least one less.
func TestTarget(t *testing.T) {
	for bound, want := range map[int]int{100000: 90000, 131072: 117965, 3: 2, 10: 9, 1: 0} {
		if got := Target(bound); got != want {
			t.Errorf("Target(%d) = %d, want %d", bound, got, want)
		}
	}
}
