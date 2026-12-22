package aiagents

import (
	"sort"
	"strconv"
	"strings"
)

// What the count is written down in: shared by the access-log reader, which
// writes it (nginxlog/ai_reads.go), and the page, which reads it.

// What stands behind a crawler's name on a request
// (unmask_ai_read_hourly.ident).
const (
	IdentRange = "range" // the address is on the list its company publishes
	IdentClaim = "claim" // there is no list to check the address against
	IdentOwn   = "own"   // Claude Code, on its user's own computer
	IdentSpoof = "spoof" // the company publishes its addresses; this is none of them
)

// HourReads is a page's reads in one UTC hour of a day.
type HourReads struct {
	Hour int // 0 to 23
	N    int
}

// AddHour adds n reads to the hour's count.
func AddHour(hs []HourReads, hour, n int) []HourReads {
	for i := range hs {
		if hs[i].Hour == hour {
			hs[i].N += n
			return hs
		}
	}
	return append(hs, HourReads{Hour: hour, N: n})
}

// ParseHours reads the hours of a row (unmask_ai_page_daily.hours): "13:2
// 15:1" is two reads in the hour from 13:00 and one in the hour from 15:00.
// What is not an hour and a count is left out.
func ParseHours(s string) []HourReads {
	var out []HourReads
	for _, f := range strings.Fields(s) {
		h, n, ok := strings.Cut(f, ":")
		hour, err1 := strconv.Atoi(h)
		count, err2 := strconv.Atoi(n)
		if !ok || err1 != nil || err2 != nil || hour < 0 || hour > 23 || count <= 0 {
			continue
		}
		out = append(out, HourReads{Hour: hour, N: count})
	}
	return out
}

// FormatHours is hs as the row keeps it, the hours in order.
func FormatHours(hs []HourReads) string {
	hs = append([]HourReads(nil), hs...)
	sort.Slice(hs, func(i, j int) bool { return hs[i].Hour < hs[j].Hour })
	var b strings.Builder
	for _, h := range hs {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(strconv.Itoa(h.Hour))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(h.N))
	}
	return b.String()
}
