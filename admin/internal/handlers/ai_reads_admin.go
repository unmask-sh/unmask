package handlers

import (
	"context"
	"fmt"
	"log"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/unmask-sh/unmask/admin/internal/aiagents"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// "Read by AI": how often an AI read a page of the sites, for what, which
// company's, and how many people came from an AI's answer.  Linked from the
// AI / crawler traffic card, whose counters are of requests and challenges.
//
// The figures come from three tables the access-log reader fills
// (nginxlog/ai_reads.go says what is counted and what is not).  Nothing here
// changes how a crawler is treated: the page says how it is, and links to the
// setting for those who may change it.

// aiReadsDays: the periods the page offers, in days; the second is what it
// opens with.
var aiReadsDays = [...]int{7, 30, 90}

const (
	aiReadsTimeout = 20 * time.Second
	// The rows a list opens with, and the ones it holds: the rest are behind
	// a button.
	aiPagesShown, aiPagesListed   = 15, 200
	aiVisitsShown, aiVisitsListed = 10, 200
)

// aiFigure is one number of the page against the one of the period before.
type aiFigure struct {
	N         int
	Estimated bool
	Unread    bool // the database did not answer
	Prev      int
	PrevKnown bool // the record covers the period before, and it could be read
	PrevAbout bool // Prev is an estimate
	// PrevUnread: the record covers the period before, and the database did
	// not answer for it.
	PrevUnread bool
	Unit       string
	Against    string // the period before, in words
}

// aiShare is a part of a bar: the reads for one purpose.
type aiShare struct {
	Purpose aiagents.Purpose
	N       int
}

// aiBar is a count with its bar, the part of each purpose in it.
type aiBar struct {
	N      int
	Width  float64 // percent of the longest one
	Shares []aiShare
}

type aiCrawlerView struct {
	Name    string
	Purpose aiagents.Purpose
	Reads   int
	Prev    int
	Ident   string // whose the reads are, in words
	Best    dashboard.AIBestPage
	Path    string // Best.Path to read
	// BestReads: how often it read that page, with the unit.
	BestReads string
	Mode      string // how the site treats it: white, none, black
}

type aiCompanyView struct {
	Name       string
	Also       string // the services it is known by, where that is another name
	Reads      aiBar
	PrevReads  int
	People     int
	PrevPeople int
	PeopleText string
	Before     string // the period before, reads and people
	LastRead   int64
	Crawlers   []aiCrawlerView
	Open       bool
}

type aiPageView struct {
	Site, Path string
	FullPath   string
	Reads      aiBar
	By         string // the crawler that read it most, "" for several
	ByPurpose  aiagents.Purpose
	ByReads    int
	ByText     string // ByReads with its unit
	Ties       int    // how many crawlers read it that often
	LastRead   int64
	Extra      bool // behind the button
}

type aiVisitView struct {
	Site, Service, Path, FullPath string
	SeenAt                        int64
	Extra                         bool
}

type aiSpoofView struct {
	Name                 string
	Requests, Held, Pass int
}

type aiHowView struct {
	Key   string // ai_reads.how.<Key>
	N     int
	Width float64
}

type aiDayView struct {
	Date   string // 2006-01-02
	Known  bool   // the record covers some of the day
	N      int
	Shares []aiShare // every purpose, in order
}

// aiChartDay is a day as the chart's script reads it.
type aiChartDay struct {
	Label string `json:"l"`
	Short string `json:"s"`
	N     []int  `json:"n"` // by purpose; null for a day without a record
}

// aiReadsView is the page.
type aiReadsView struct {
	Days       int
	Ranges     []int
	From, To   string // 2006-01-02
	Zone       string
	Since      int64 // when the record begins, 0 while there is none
	SinceShown bool  // it begins inside the period

	Reads, Pages, People, Spoofed aiFigure
	PerVisit                      int // reads for each person, 0 for no such figure
	ByPurpose                     []aiShare
	DayRows                       []aiDayView
	Chart                         []aiChartDay
	Companies                     []aiCompanyView
	Quiet                         []string // the crawlers no page went to
	QuietText                     string
	Keys, Names                   []string // the purposes, for the chart's script
	PageRows                      []aiPageView
	PagesMore                     int // rows behind the button
	PagesUnlisted                 int // pages past the list
	VisitRows                     []aiVisitView
	VisitsMore                    int
	VisitsUnlisted                int
	VisitsUnread                  bool // the database did not answer
	Spoofs                        []aiSpoofView
	SpoofPassed                   bool
	How                           []aiHowView
	Requests                      int // everything under an AI crawler's name
	ShowSite                      bool
}

// aiReadsData is what the database had to say.
type aiReadsData struct {
	since              int64
	reads, prevReads   []dashboard.AIReadRow
	hours              []dashboard.AIReadHour
	pages, prevPages   dashboard.AIPages
	visits, prevVisits []dashboard.AIVisitTotal
	people             []dashboard.AIVisit

	recordErr, readsErr, pagesErr, visitsErr, peopleErr error
	prevErr, prevPagesErr                               error
}

func (d *aiReadsData) err() error {
	for _, err := range []error{d.recordErr, d.readsErr, d.pagesErr, d.visitsErr, d.peopleErr, d.prevErr, d.prevPagesErr} {
		if err != nil {
			return err
		}
	}
	return nil
}

// loadAIReads reads the period and the one before it.  One part that fails
// leaves the others: the page shows what it has, and says that a part is
// missing.
func loadAIReads(ctx context.Context, h *Handler, site string, span dashboard.AISpan) aiReadsData {
	var d aiReadsData
	d.since, d.recordErr = dashboard.AIRecordSince(ctx, h.DB, span.Now)
	if d.since == 0 {
		return d
	}
	// The parts are read side by side, three at a time: on a busy install the
	// pages take the longest by far, and the period before as long again.
	// Each writes fields of its own.
	var wg sync.WaitGroup
	sem := make(chan struct{}, 3)
	part := func(failed *error, f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// net/http recovers a handler's own panic, not one of a goroutine
			// it started.
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("ai reads: PANIC: %v", rec)
					*failed = fmt.Errorf("panic: %v", rec)
				}
			}()
			sem <- struct{}{}
			defer func() { <-sem }()
			*failed = f()
		}()
	}
	w, before := span.Window(), span.Before()
	prior := before.CoveredSince(d.since)
	part(&d.pagesErr, func() (err error) {
		d.pages, err = dashboard.AIPagesRead(ctx, h.DB, site, w, aiPagesListed)
		return err
	})
	if prior {
		part(&d.prevPagesErr, func() (err error) {
			d.prevPages, err = dashboard.AIPagesRead(ctx, h.DB, site, before, 0)
			return err
		})
	}
	part(&d.readsErr, func() (err error) {
		if d.reads, err = dashboard.AIReads(ctx, h.DB, site, w); err == nil {
			d.hours, err = dashboard.AIReadsByHour(ctx, h.DB, site, w)
		}
		return err
	})
	if prior {
		part(&d.prevErr, func() (err error) {
			if d.prevReads, err = dashboard.AIReads(ctx, h.DB, site, before); err == nil {
				d.prevVisits, err = dashboard.AIVisitTotals(ctx, h.DB, site, before)
			}
			return err
		})
	}
	part(&d.visitsErr, func() (err error) {
		d.visits, err = dashboard.AIVisitTotals(ctx, h.DB, site, w)
		return err
	})
	part(&d.peopleErr, func() (err error) {
		d.people, err = dashboard.AIVisits(ctx, h.DB, site, w, aiVisitsListed)
		return err
	})
	wg.Wait()
	return d
}

// buildAIReadsView turns the period's rows into the page.
func buildAIReadsView(lang i18n.Lang, span dashboard.AISpan, site string, n settings.Nginx, d aiReadsData) aiReadsView {
	v := aiReadsView{
		Days: span.Days, Ranges: aiReadsDays[:],
		From: span.Start.Format("2006-01-02"), To: span.Now.Format("2006-01-02"),
		Zone: span.Now.Location().String(), Since: d.since,
	}
	w := span.Window()
	v.SinceShown = d.since > 0 && !w.CoveredSince(d.since)

	type tally struct {
		reads, prev int
		ident       map[string]int
		last        int64
	}
	by := map[string]*tally{}
	of := func(name string) *tally {
		if by[name] == nil {
			by[name] = &tally{ident: map[string]int{}}
		}
		return by[name]
	}
	purposes := map[aiagents.Purpose]int{}
	how := map[string]int{}
	spoofs := map[string]*aiSpoofView{}
	for _, r := range d.reads {
		v.Requests += r.Requests()
		if r.Ident == aiagents.IdentSpoof {
			s := spoofs[r.Crawler]
			if s == nil {
				s = &aiSpoofView{Name: r.Crawler}
				spoofs[r.Crawler] = s
			}
			s.Requests += r.Requests()
			s.Held += r.Held
			s.Pass += r.Requests() - r.Held
			v.Spoofed.N += r.Requests()
			continue
		}
		t := of(r.Crawler)
		t.reads += r.PageReads
		t.ident[r.Ident] += r.PageReads
		t.last = max(t.last, r.LastRead)
		v.Reads.N += r.PageReads
		purposes[aiagents.ByName(r.Crawler).Purpose] += r.PageReads
		for k, n := range map[string]int{"files": r.Files, "robots": r.Robots, "sitemaps": r.Sitemaps, "unchanged": r.Unchanged,
			"missing": r.Missing, "moved": r.Moved, "held": r.Held, "other": r.Other} {
			how[k] += n
		}
	}
	for _, r := range d.prevReads {
		if r.Ident == aiagents.IdentSpoof {
			v.Spoofed.Prev += r.Requests()
			continue
		}
		of(r.Crawler).prev += r.PageReads
		v.Reads.Prev += r.PageReads
	}
	how["spoof"] = v.Spoofed.N
	v.ByPurpose = aiShares(purposes)

	people, prevPeople := map[string]int{}, map[string]int{} // by company
	for _, t := range d.visits {
		if s := aiagents.ServiceByID(t.Service); s != nil {
			people[s.Company] += t.People
			v.People.N += t.People
		}
	}
	for _, t := range d.prevVisits {
		if s := aiagents.ServiceByID(t.Service); s != nil {
			prevPeople[s.Company] += t.People
			v.People.Prev += t.People
		}
	}
	v.Pages.N, v.Pages.Estimated = d.pages.Count, d.pages.Estimated
	v.Pages.Prev, v.Pages.PrevAbout = d.prevPages.Count, d.prevPages.Estimated
	covered := span.Before().CoveredSince(d.since)
	for _, f := range []struct {
		f            *aiFigure
		what         string
		err, prevErr error
	}{
		{&v.Reads, "reads", d.readsErr, d.prevErr},
		{&v.Pages, "pages", d.pagesErr, d.prevPagesErr},
		{&v.People, "people", d.visitsErr, d.prevErr},
		{&v.Spoofed, "requests", d.readsErr, d.prevErr},
	} {
		f.f.Unread = f.err != nil
		f.f.PrevKnown, f.f.PrevUnread = covered && f.prevErr == nil, covered && f.prevErr != nil
		f.f.Unit = aiUnit(lang, f.what, f.f.N)
		f.f.Against = aiAgainst(lang, span.Days, f.what, *f.f)
	}
	for _, p := range aiagents.Purposes {
		v.Keys = append(v.Keys, string(p))
		v.Names = append(v.Names, i18n.T(lang, "ai_reads.purpose."+string(p)))
	}
	if v.People.N > 0 && v.Reads.N >= v.People.N && !v.Reads.Unread {
		v.PerVisit = int(math.Round(float64(v.Reads.N) / float64(v.People.N)))
	}

	// The companies: the ones that read or sent somebody, now or before.
	companies := map[string]*aiCompanyView{}
	company := func(name string) *aiCompanyView {
		if companies[name] == nil {
			companies[name] = &aiCompanyView{Name: name}
		}
		return companies[name]
	}
	shares := map[string]map[aiagents.Purpose]int{}
	groups := aiPatternGroups()
	for i := range aiagents.Crawlers {
		c := &aiagents.Crawlers[i]
		t := by[c.Name]
		if t == nil || t.reads == 0 && t.prev == 0 {
			v.Quiet = append(v.Quiet, c.Name)
			continue
		}
		co := company(c.Company)
		co.Reads.N += t.reads
		co.PrevReads += t.prev
		co.LastRead = max(co.LastRead, t.last)
		if shares[c.Company] == nil {
			shares[c.Company] = map[aiagents.Purpose]int{}
		}
		shares[c.Company][c.Purpose] += t.reads
		best := d.pages.Best[c.Name]
		co.Crawlers = append(co.Crawlers, aiCrawlerView{
			Name: c.Name, Purpose: c.Purpose, Reads: t.reads, Prev: t.prev,
			Ident: aiIdentText(lang, t.ident), Best: best, Path: readablePath(best.Path),
			BestReads: aiCount(lang, "reads", best.Reads),
			Mode:      aiCrawlerMode(c, groups, n.SearchBots),
		})
	}
	for name, n := range people {
		company(name).People = n
	}
	for name, n := range prevPeople {
		company(name).PrevPeople = n
	}
	most := 0
	for _, co := range companies {
		most = max(most, co.Reads.N)
	}
	for name, co := range companies {
		co.Reads = aiBarOf(co.Reads.N, most, shares[name])
		co.Also = aiServiceNames(name)
		co.PeopleText = aiCount(lang, "people", co.People)
		co.Before = i18n.Tf(lang, "ai_reads.before.both", aiCount(lang, "reads", co.PrevReads), aiCount(lang, "people", co.PrevPeople))
		sort.SliceStable(co.Crawlers, func(i, j int) bool { return co.Crawlers[i].Reads > co.Crawlers[j].Reads })
		v.Companies = append(v.Companies, *co)
	}
	sort.Slice(v.Companies, func(i, j int) bool {
		a, b := &v.Companies[i], &v.Companies[j]
		switch {
		case a.Reads.N != b.Reads.N:
			return a.Reads.N > b.Reads.N
		case a.People != b.People:
			return a.People > b.People
		case a.PrevReads != b.PrevReads:
			return a.PrevReads > b.PrevReads
		case a.PrevPeople != b.PrevPeople:
			return a.PrevPeople > b.PrevPeople
		}
		return a.Name < b.Name
	})
	if len(v.Companies) > 0 {
		// The first is shown open: what a row opens to is worth seeing once.
		v.Companies[0].Open = len(v.Companies[0].Crawlers) > 0
	}

	v.QuietText = strings.Join(v.Quiet, i18n.T(lang, "ai_reads.list_sep"))
	v.DayRows, v.Chart = aiDays(lang, span, d)

	sites := map[string]bool{}
	for i, p := range d.pages.Top {
		row := aiPageView{Site: p.Site, Path: readablePath(p.Path), FullPath: p.Path, LastRead: p.LastRead, Extra: i >= aiPagesShown}
		share := map[aiagents.Purpose]int{}
		for _, b := range p.By {
			share[aiagents.ByName(b.Crawler).Purpose] += b.Reads
			if b.Reads == p.By[0].Reads {
				row.Ties++
			}
		}
		row.Reads = aiBarOf(p.Reads, d.pages.Top[0].Reads, share)
		row.By, row.ByReads = p.By[0].Crawler, p.By[0].Reads
		row.ByText = aiCount(lang, "reads", row.ByReads)
		row.ByPurpose = aiagents.ByName(row.By).Purpose
		sites[p.Site] = true
		v.PageRows = append(v.PageRows, row)
	}
	v.PagesMore = max(0, len(v.PageRows)-aiPagesShown)
	v.PagesUnlisted = max(0, v.Pages.N-len(v.PageRows))

	for i, p := range d.people {
		s := aiagents.ServiceByID(p.Service)
		if s == nil {
			continue
		}
		sites[p.Site] = true
		v.VisitRows = append(v.VisitRows, aiVisitView{
			Site: p.Site, Service: s.Name, Path: readablePath(p.Path), FullPath: p.Path, SeenAt: p.SeenAt, Extra: i >= aiVisitsShown,
		})
	}
	v.VisitsMore = max(0, len(v.VisitRows)-aiVisitsShown)
	if v.VisitsUnread = d.peopleErr != nil; !v.VisitsUnread {
		v.VisitsUnlisted = max(0, v.People.N-len(v.VisitRows))
	}
	v.ShowSite = site == "" && len(sites) > 1

	for _, s := range spoofs {
		v.Spoofs = append(v.Spoofs, *s)
		v.SpoofPassed = v.SpoofPassed || s.Pass > 0
	}
	sort.Slice(v.Spoofs, func(i, j int) bool {
		if v.Spoofs[i].Requests != v.Spoofs[j].Requests {
			return v.Spoofs[i].Requests > v.Spoofs[j].Requests
		}
		return v.Spoofs[i].Name < v.Spoofs[j].Name
	})

	most = v.Reads.N
	for _, k := range aiHowOrder {
		most = max(most, how[k])
	}
	v.How = append(v.How, aiHowView{Key: "page", N: v.Reads.N, Width: aiWidth(v.Reads.N, most)})
	for _, k := range aiHowOrder {
		v.How = append(v.How, aiHowView{Key: k, N: how[k], Width: aiWidth(how[k], most)})
	}
	sort.SliceStable(v.How[1:], func(i, j int) bool { return v.How[1+i].N > v.How[1+j].N })
	return v
}

// aiHowOrder: what a request under an AI's name came to when it was no page
// read, in the order ties are shown in.
var aiHowOrder = []string{"files", "robots", "sitemaps", "unchanged", "missing", "moved", "held", "other", "spoof"}

// aiDays adds the hours up by the reader's days, the first day first.
func aiDays(lang i18n.Lang, span dashboard.AISpan, d aiReadsData) ([]aiDayView, []aiChartDay) {
	loc := span.Now.Location()
	perDay := map[string]map[aiagents.Purpose]int{}
	for _, h := range d.hours {
		day := time.Unix(h.Hour*3600, 0).In(loc).Format("2006-01-02")
		if perDay[day] == nil {
			perDay[day] = map[aiagents.Purpose]int{}
		}
		perDay[day][aiagents.ByName(h.Crawler).Purpose] += h.PageReads
	}
	var rows []aiDayView
	var chart []aiChartDay
	y, m, first := span.Start.Date()
	for i := 0; i < span.Days; i++ {
		// Noon: a day that has no midnight (the clocks change then) is still
		// this day.
		t := time.Date(y, m, first+i, 12, 0, 0, 0, loc)
		row := aiDayView{Date: t.Format("2006-01-02"), Shares: aiShares(perDay[t.Format("2006-01-02")])}
		next := time.Date(y, m, first+i+1, 0, 0, 0, 0, loc)
		row.Known = d.since > 0 && d.since < next.Unix()
		c := aiChartDay{Label: aiDayLabel(lang, t, true), Short: aiDayLabel(lang, t, false)}
		if row.Known {
			for _, s := range row.Shares {
				row.N += s.N
				c.N = append(c.N, s.N)
			}
		}
		rows, chart = append(rows, row), append(chart, c)
	}
	return rows, chart
}

// aiDayLabel is a day the way the language writes a short date.
func aiDayLabel(lang i18n.Lang, t time.Time, weekday bool) string {
	if lang == i18n.LangJA {
		s := t.Format("1/2")
		if weekday {
			s += " (" + []string{"日", "月", "火", "水", "木", "金", "土"}[t.Weekday()] + ")"
		}
		return s
	}
	if weekday {
		return t.Format("Mon, Jan 2")
	}
	return t.Format("Jan 2")
}

// aiShares lists the counts by purpose, every purpose, in the order the page
// shows them.
func aiShares(by map[aiagents.Purpose]int) []aiShare {
	out := make([]aiShare, 0, len(aiagents.Purposes))
	for _, p := range aiagents.Purposes {
		out = append(out, aiShare{Purpose: p, N: by[p]})
	}
	return out
}

func aiBarOf(n, most int, by map[aiagents.Purpose]int) aiBar {
	return aiBar{N: n, Width: aiWidth(n, most), Shares: aiShares(by)}
}

// aiWidth is n in percent of most: something for anything there is.
func aiWidth(n, most int) float64 {
	if n <= 0 || most <= 0 {
		return 0
	}
	return max(1.5, math.Round(1000*float64(n)/float64(most))/10)
}

// aiIdentText says whose a crawler's reads are: one kind by its name, several
// each with its count.
func aiIdentText(lang i18n.Lang, by map[string]int) string {
	var kinds []string
	for _, k := range []string{aiagents.IdentRange, aiagents.IdentClaim, aiagents.IdentOwn} {
		if by[k] > 0 {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		return ""
	}
	if len(kinds) == 1 {
		return i18n.T(lang, "ai_reads.ident."+kinds[0])
	}
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, i18n.T(lang, "ai_reads.ident."+k)+" "+aiCount(lang, "reads", by[k]))
	}
	return strings.Join(parts, i18n.T(lang, "ai_reads.list_sep"))
}

// aiCrawlerMode is how the site treats the crawler: what the operator set for
// it or for its group in the UA filter.  One the crawler list has no entry
// for gets the checks everybody gets.
func aiCrawlerMode(c *aiagents.Crawler, groups map[string]string, sb settings.SearchBotsConfig) string {
	cat := groups[c.Pattern]
	if c.Pattern == "" || cat == "" {
		return classify.GroupModeNone
	}
	return classify.ResolvePatternMode(cat, c.Pattern, sb.UpstreamGroupMode, sb.UpstreamPatternMode)
}

// aiPatternGroups is the crawler list's group of each of its patterns.
func aiPatternGroups() map[string]string {
	out := map[string]string{}
	for cat, entries := range classify.UpstreamRescueList() {
		for _, e := range entries {
			out[e.Pattern] = cat
		}
	}
	return out
}

// aiServiceNames is what a company's services are called, where that says
// more than the company's name.
func aiServiceNames(company string) string {
	var out []string
	for _, s := range aiagents.Services {
		if s.Company == company && !strings.HasPrefix(s.Name, company) {
			out = append(out, s.Name)
		}
	}
	return strings.Join(out, ", ")
}

// aiCount is a number with what it counts: "1 read", "24 reads".
func aiCount(lang i18n.Lang, what string, n int) string {
	key := "ai_reads.n." + what
	if n == 1 {
		key += ".one"
	}
	return i18n.Tf(lang, key, aiComma(n))
}

// aiUnit is what a large number counts, set small beside it.
func aiUnit(lang i18n.Lang, what string, n int) string {
	key := "ai_reads.unit." + what
	if n == 1 {
		key += ".one"
	}
	return i18n.T(lang, key)
}

func aiComma(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// aiAgainst words a figure against the one of the period before.  A
// difference in percent takes a figure large enough for a percentage to say
// something.
func aiAgainst(lang i18n.Lang, days int, what string, f aiFigure) string {
	if f.PrevUnread {
		return i18n.Tf(lang, "ai_reads.prev.unread", days)
	}
	if !f.PrevKnown {
		return i18n.Tf(lang, "ai_reads.prev.none", days)
	}
	same, was := "ai_reads.prev.same", "ai_reads.prev.was"
	if f.PrevAbout {
		same, was = "ai_reads.prev.same_about", "ai_reads.prev.was_about"
	}
	prev := aiCount(lang, what, f.Prev)
	if f.N == f.Prev && !f.Unread {
		return i18n.Tf(lang, same, days, prev)
	}
	s := i18n.Tf(lang, was, days, prev)
	if f.Prev >= 20 && !f.Unread {
		pc := int(math.Round(100 * float64(f.N-f.Prev) / float64(f.Prev)))
		sign := "+"
		if pc < 0 {
			sign, pc = "−", -pc
		}
		s += " (" + sign + aiComma(pc) + "%)"
	}
	return s
}

// readablePath is a page's path with its percent-encoded letters as letters:
// /%E3%82%AC%E3%82%A4%E3%83%89/ reads /ガイド/.  Only what stands for a letter
// or a sign outside ASCII is turned: an encoded slash or space is part of how
// the path is written, and a control character is nothing to print.  The path
// may be cut (its column has a width): what is left of a letter then stays
// as it is.
func readablePath(p string) string {
	if !strings.Contains(p, "%") {
		return p
	}
	var out strings.Builder
	for i := 0; i < len(p); {
		if r, n := encodedLetter(p[i:]); n > 0 {
			out.WriteRune(r)
			i += n
			continue
		}
		out.WriteByte(p[i])
		i++
	}
	return out.String()
}

// encodedLetter reads one percent-encoded letter or sign outside ASCII off
// the start of s, and says how much of s it took: 0 when there is none.
func encodedLetter(s string) (r rune, n int) {
	var raw []byte
	for n+2 < len(s) && s[n] == '%' && len(raw) < utf8.UTFMax && !utf8.FullRune(raw) {
		b, err := strconv.ParseUint(s[n+1:n+3], 16, 8)
		if err != nil {
			return 0, 0
		}
		raw = append(raw, byte(b))
		n += 3
	}
	r, size := utf8.DecodeRune(raw)
	if size < 2 || size != len(raw) || !unicode.IsPrint(r) {
		return 0, 0
	}
	return r, n
}

// AdminAIReadsIndex: GET /admin/ai-reads/{$}.
func (h *Handler) AdminAIReadsIndex(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	days := aiReadsDays[1]
	for _, n := range aiReadsDays {
		if r.URL.Query().Get("days") == strconv.Itoa(n) {
			days = n
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), aiReadsTimeout)
	defer cancel()
	lang := i18n.Resolve(r)
	site := crawlerSiteFilter(resolveSiteFilter(r)) // "" for every site
	cur := h.cfg()
	span := dashboard.NewAISpan(days, time.Now(), resolveLocation(r))
	d := loadAIReads(ctx, h, site, span)
	queryErr := ""
	if err := d.err(); err != nil {
		log.Printf("ai-reads: %v", err)
		queryErr = err.Error()
	}
	v := buildAIReadsView(lang, span, site, cur.Nginx, d)

	var sites []string
	seen := map[string]bool{}
	for _, p := range v.PageRows {
		if !seen[p.Site] {
			seen[p.Site] = true
			sites = append(sites, p.Site)
		}
	}
	for _, p := range v.VisitRows {
		if !seen[p.Site] {
			seen[p.Site] = true
			sites = append(sites, p.Site)
		}
	}
	data := map[string]any{
		"Lang":     lang,
		"TZ":       resolveTZ(r),
		"BasePath": cur.Server.BasePath,
		"Version":  h.Version,
		"Site":     site,
		// The page is the access log's, which is not counted per host.
		"LogAllHosts": len(h.dashboardHosts(r)) > 0,
		// The daemon receives no access log: nothing is counted now, whatever
		// nginx has loaded.
		"FeedOff":    !cur.NginxLog.Enabled,
		"V":          v,
		"QueryErr":   queryErr,
		"GhostSites": h.ghostSiteSet(sites),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "ai_reads.html", data); err != nil {
		log.Printf("ai-reads render: %v", err)
	}
}
