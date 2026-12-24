package handlers

import (
	"fmt"
	"html/template"
	"time"
)

// cardFrom is where the figures of a card begin, for a card that counts from
// later than its heading says (the template card_from).
type cardFrom struct {
	At template.HTML
}

// cardFromSlack is how much of its range a card may miss without a word.  The
// retention is in days and the prune runs by the hour: a range the retention
// covers falls short by an hour or so, one it does not by a day or more.
const cardFromSlack = 12 * time.Hour

// newCardFrom says where the events begin for a card that counts them: nil
// when none of its range are gone.  counted is the first hour of the range an
// event was counted in (dashboard.FirstCountedHour), oldestEvent the oldest
// one there still is, each 0 for none.  Events that began late begin together
// with the counting of them, and nothing is missing: an install in monitor
// mode writes none, a quiet site has none for hours.
//
// Where no event is left, what is kept begins where the retention does: kept.
func newCardFrom(counted, oldestEvent int64, kept time.Time, loc *time.Location) *cardFrom {
	if counted == 0 {
		return nil
	}
	if oldestEvent == 0 {
		oldestEvent = kept.Unix()
	}
	if oldestEvent-counted < int64(cardFromSlack/time.Second) {
		return nil
	}
	return &cardFrom{At: template.HTML(fmt.Sprintf(`<time class="js-datetime" data-ts="%d">%s</time>`, //nolint:gosec // our own numbers
		oldestEvent, time.Unix(oldestEvent, 0).In(loc).Format("2006-01-02 15:04 MST")))}
}
