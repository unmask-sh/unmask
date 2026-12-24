package handlers

import (
	"fmt"
	"regexp"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
)

// The rate-limit card heads its tables with the first and the last hit, as
// moments the browser puts in the operator's time zone like every other time
// of the page: they were the database's own text, in UTC and in its format.
func TestRateLimitCardWritesItsTimesAsMoments(t *testing.T) {
	h := withAllTables(t, newTestHandler(t))
	last := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	first := last.Add(-3 * time.Hour)
	for _, at := range []time.Time{last, first} {
		if err := events.Insert(t.Context(), h.DB, &events.Event{Site: "a.example", IPPacked: events.PackIP("192.0.2.1"),
			Phase: "serve", Payload: map[string]any{"rl": 1, "orig_path": "/a"}, OccurredAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	body := pickedHostPage(t, h.AdminStats, "/unmask/admin/stats/default/?range=24h", "")
	at := func(ts time.Time) string { return fmt.Sprintf(`<time class="js-datetime" data-ts="%d">`, ts.Unix()) }
	line := regexp.MustCompile(`最初と最後のヒット</b>: (<time [^>]*>)[^<]*</time> 〜 (<time [^>]*>)`).FindStringSubmatch(body)
	if line == nil || line[1] != at(first) || line[2] != at(last) {
		t.Errorf("the card's hits: %q, want %s and %s", line, at(first), at(last))
	}
}
