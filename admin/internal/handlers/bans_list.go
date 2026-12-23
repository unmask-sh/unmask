package handlers

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// bansPageSize: the bans on one page of the list.  A row is about 2 KB of
// HTML, and the table holds up to 50,000 automatic ones: on one page that is
// more than a browser opens, when the list is needed most.
const bansPageSize = 200

// banFilter is what the ban list is narrowed to: a part of what its rows say,
// and the source.
type banFilter struct{ Q, Source string }

func banFilterOf(q url.Values) banFilter {
	return banFilter{Q: strings.TrimSpace(q.Get("q")), Source: strings.TrimSpace(q.Get("source"))}
}

func (f banFilter) active() bool { return f.Q != "" || f.Source != "" }

// matches reports whether the ban's row is one of those asked for.
func (f banFilter) matches(e ban.Entry) bool {
	if f.Source != "" && e.Source != f.Source {
		return false
	}
	return f.Q == "" || strings.Contains(strings.ToLower(strings.Join([]string{e.IP, e.JA4, e.Reason, e.BannedBy}, "\n")), strings.ToLower(f.Q))
}

// pick is the bans of list the filter leaves, the newest first.
func (f banFilter) pick(list []ban.Entry) []ban.Entry {
	out := make([]ban.Entry, 0, len(list))
	for _, e := range list {
		if f.matches(e) {
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b ban.Entry) int {
		return cmp.Or(b.BannedAt.Compare(a.BannedAt), cmp.Compare(b.ID, a.ID))
	})
	return out
}

// query is the filter as the start of a link's query, for the pager to put
// its page after.
func (f banFilter) query() string {
	q := url.Values{}
	if f.Q != "" {
		q.Set("q", f.Q)
	}
	if f.Source != "" {
		q.Set("source", f.Source)
	}
	if len(q) == 0 {
		return ""
	}
	return q.Encode() + "&"
}

// banPageOf is the page asked for, no further than the last there is, and how
// many there are: the last row of the last page may just have been lifted.
func banPageOf(s string, rows int) (page, pages int) {
	pages = max(1, (rows+bansPageSize-1)/bansPageSize)
	n, _ := strconv.Atoi(s)
	return min(max(n, 1), pages), pages
}

// banSource is one choice of the list's source filter.
type banSource struct {
	Name  string
	Count int
}

func banSourcesOf(list []ban.Entry) []banSource {
	n := map[string]int{}
	for _, e := range list {
		n[e.Source]++
	}
	out := make([]banSource, 0, len(n))
	for name, count := range n {
		out = append(out, banSource{name, count})
	}
	slices.SortFunc(out, func(a, b banSource) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// banLift is the automatic bans the filter has left, to be lifted together:
// how many, and what tells them from one placed since the page was drawn,
// which the operator was not asked about.  That is the newest row there was,
// and the time the last of them was placed: one still kept for the end of a
// schema update has no ID, nor the ID of the row it is by the time the button
// is pressed.
type banLift struct {
	Count    int
	UpTo     int64
	PlacedBy int64 // unix seconds
}

func newBanLift(f banFilter, matched []ban.Entry) (l banLift) {
	if !f.active() {
		return l
	}
	for _, e := range matched {
		if e.BannedBy == "" && e.Source != ban.SourceManual {
			l.Count++
			l.UpTo = max(l.UpTo, e.ID)
			l.PlacedBy = max(l.PlacedBy, e.BannedAt.Unix())
		}
	}
	return l
}

// had reports whether e was there when the page was drawn.
func (l banLift) had(e ban.Entry) bool {
	return e.ID != 0 && e.ID <= l.UpTo || e.BannedAt.Unix() <= l.PlacedBy
}

// bansListAt is the part of the list a button was pressed on, for the page
// to come back to: the filter and the page of it.
func (h *Handler) bansListAt(r *http.Request) string {
	from, err := url.Parse(r.Referer())
	if err != nil || from.Path != h.basePath()+"/admin/bans/" {
		return ""
	}
	at := banFilterOf(from.Query()).query()
	if n, err := strconv.Atoi(from.Query().Get("page")); err == nil && n > 1 {
		at += "page=" + strconv.Itoa(n) + "&"
	}
	return at
}

// liftManyRecord is the audit log's record of bans lifted together: what the
// list was narrowed to, how many went, and the first of them.
func liftManyRecord(f banFilter, lifted []ban.Entry) string {
	rec := struct {
		Count   int      `json:"count"`
		Source  string   `json:"source,omitempty"`
		Text    string   `json:"text,omitempty"`
		Clients []string `json:"clients"`
	}{Count: len(lifted), Source: f.Source, Text: f.Q}
	for _, e := range lifted[:min(len(lifted), 20)] {
		rec.Clients = append(rec.Clients, banClient(e.IP, e.JA4))
	}
	b, _ := json.Marshal(rec)
	return string(b)
}
