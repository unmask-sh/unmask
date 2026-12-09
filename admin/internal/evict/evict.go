// Package evict makes room in a bounded in-memory table.
//
// A table that starts over when it is full lets whoever fills it erase what
// it holds: every client's count, every ban's quiet, every record of a token
// already spent.  So a full table gives up part of itself instead -- what
// matters least first, as each table defines it, and a share of the bound at
// once, so the next time it is full is that many insertions away and the
// walk over the table is paid for by them.
package evict

import "sort"

// Share is the part of a table's bound a full table frees: a tenth.
const Share = 10

// Target is the size a full table of bound comes down to: a tenth under
// it, and at least one under, so a small table has room for the entry that
// found it full.
func Target(bound int) int { return bound - max(1, bound/Share) }

// Until deletes entries of m, those that before ranks first going first,
// until enough reports true.  gone, when not nil, is told of each entry
// deleted (for a count the caller keeps beside the table).  It copies and
// sorts the whole table: a caller runs it when the table is full, with
// enough asking for a Target well under the bound.
func Until[K comparable, V any](m map[K]V, before func(a, b V) bool, enough func() bool, gone func(K, V)) {
	if enough() {
		return
	}
	type entry struct {
		k K
		v V
	}
	all := make([]entry, 0, len(m))
	for k, v := range m {
		all = append(all, entry{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return before(all[i].v, all[j].v) })
	for _, e := range all {
		if enough() {
			return
		}
		delete(m, e.k)
		if gone != nil {
			gone(e.k, e.v)
		}
	}
}
