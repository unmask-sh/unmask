package handlers

import (
	"testing"
	"time"
)

// TestACustomRangeEndsWithItsLastDay: on the day the clocks change too, which
// is an hour short or an hour long.
func TestACustomRangeEndsWithItsLastDay(t *testing.T) {
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("no time zone data: ", err)
	}
	tokyo, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		t.Skip("no time zone data: ", err)
	}
	for _, c := range []struct {
		day  string
		loc  *time.Location
		secs int64
	}{
		{"2026-03-08", newYork, 23 * 3600},
		{"2026-11-01", newYork, 25 * 3600},
		{"2026-06-01", newYork, 24 * 3600},
		{"2026-06-01", tokyo, 24 * 3600},
	} {
		from, to := parseCustomRange(c.day, c.day, c.loc)
		if to-from+1 != c.secs || time.Unix(to, 0).In(c.loc).Format("2006-01-02 15:04:05") != c.day+" 23:59:59" {
			t.Errorf("%s in %s: %d seconds, to %s; want %d", c.day, c.loc, to-from+1, time.Unix(to, 0).In(c.loc), c.secs)
		}
	}
}
