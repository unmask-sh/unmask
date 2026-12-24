package dashboard

import (
	"context"
	"sort"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aiagents"
	"github.com/unmask-sh/unmask/admin/internal/db"
	iphll "github.com/unmask-sh/unmask/admin/internal/hll"
)

// What the AI companies' crawlers read of the sites, and whom the AI services
// sent, for the page that shows it (/unmask/admin/ai-reads/).  The access-log
// reader writes the three tables (nginxlog/ai_reads.go, migration 0057); this
// reads a window of them.
//
// The page counts by whole days of its reader's time zone, today included.
// The tables are kept by the UTC hour, and the pages by the UTC day with the
// hours of each row beside the count, so a window that begins inside a UTC
// day is as exact as one that does not.
//
// A crawler's name this version does not know -- a newer one wrote it, before
// a downgrade -- is left out of every figure alike: nothing says whose it is
// or what it reads for, and figures that count it here and not there would
// not add up.

// AIWindow is a span of unix hours (UTC), both ends in it.
type AIWindow struct{ From, To int64 }

// AISpan is the days the page shows.
type AISpan struct {
	Days  int
	Now   time.Time // in the reader's time zone
	Start time.Time // the midnight the first of the days begins with
}

// NewAISpan is the last days days of loc's calendar, the one now is in
// included.
func NewAISpan(days int, now time.Time, loc *time.Location) AISpan {
	now = now.In(loc)
	y, m, d := now.Date()
	return AISpan{Days: days, Now: now, Start: time.Date(y, m, d-days+1, 0, 0, 0, 0, loc)}
}

// Window is the span in hours.  An hour belongs to the day it starts in, as
// on the other pages: a time zone half an hour off the UTC hours has one that
// is in two.
func (s AISpan) Window() AIWindow {
	return AIWindow{From: hourFrom(s.Start), To: s.Now.Unix() / 3600}
}

// Before is the span moved back by its own length: what its figures are held
// against.  It ends at the same time of day as the span does, so that a
// morning's figure is not held against a whole day.
func (s AISpan) Before() AIWindow {
	return AIWindow{From: hourFrom(s.Start.AddDate(0, 0, -s.Days)), To: s.Now.AddDate(0, 0, -s.Days).Unix() / 3600}
}

// hourFrom is the first unix hour that starts at t or later.
func hourFrom(t time.Time) int64 { return (t.Unix() + 3599) / 3600 }

// CoveredSince reports whether a record that begins at since (unix seconds, 0
// for none) reaches back to the window's start.
func (w AIWindow) CoveredSince(since int64) bool { return since > 0 && since <= w.From*3600 }

// AIRecordSince is the time (unix seconds) from which it is known what AI
// crawlers read: the first request nginx logged the fields of the count for,
// or as far back as the rows are kept.  0 while there has been none.
func AIRecordSince(ctx context.Context, d *db.DB, now time.Time) (int64, error) {
	var st db.AIReadsRecord
	ok, err := d.LoadMaintState(ctx, db.MaintAIReads, &st)
	if err != nil || !ok || st.Since <= 0 {
		return 0, err
	}
	if kept := now.Unix() - aiKeepDays*86400; st.Since < kept {
		return kept, nil
	}
	return st.Since, nil
}

// AIReadRow is what one crawler's requests came to in a window, by what
// stands behind its name (aiagents.IdentRange and the ones beside it).
type AIReadRow struct {
	Crawler, Ident string
	// Every request is in exactly one of these.
	PageReads, Files, Robots, Sitemaps, Unchanged, Missing, Moved, Held, Other int
	LastRead                                                                   int64 // the latest page read, unix seconds; 0 for none
}

// Requests is all of the row's requests.
func (r AIReadRow) Requests() int {
	return r.PageReads + r.Files + r.Robots + r.Sitemaps + r.Unchanged + r.Missing + r.Moved + r.Held + r.Other
}

// AIReads sums the window per crawler and identity.
func AIReads(ctx context.Context, d *db.DB, site string, w AIWindow) ([]AIReadRow, error) {
	rows, err := d.QueryContext(ctx, `
        SELECT crawler, ident, SUM(page_reads), SUM(files), SUM(robots), SUM(sitemaps),
               SUM(unchanged), SUM(missing), SUM(moved), SUM(held), SUM(other), MAX(last_read)
        FROM unmask_ai_read_hourly
        WHERE bucket_hour >= ? AND bucket_hour <= ?`+siteCond(site)+`
        GROUP BY crawler, ident`, w.From, w.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AIReadRow
	for rows.Next() {
		var r AIReadRow
		if err := rows.Scan(&r.Crawler, &r.Ident, &r.PageReads, &r.Files, &r.Robots, &r.Sitemaps,
			&r.Unchanged, &r.Missing, &r.Moved, &r.Held, &r.Other, &r.LastRead); err != nil {
			return nil, err
		}
		if aiagents.ByName(r.Crawler) != nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// AIReadHour is one crawler's page reads of one hour.
type AIReadHour struct {
	Hour      int64 // unix hour (UTC)
	Crawler   string
	PageReads int
}

// AIReadsByHour lists the window's page reads by hour, for the chart to add
// up by the reader's days.  The reads under a forged name are not among them.
func AIReadsByHour(ctx context.Context, d *db.DB, site string, w AIWindow) ([]AIReadHour, error) {
	rows, err := d.QueryContext(ctx, `
        SELECT bucket_hour, crawler, SUM(page_reads)
        FROM unmask_ai_read_hourly
        WHERE bucket_hour >= ? AND bucket_hour <= ?`+siteCond(site)+` AND page_reads > 0 AND ident <> ?
        GROUP BY bucket_hour, crawler`, w.From, w.To, aiagents.IdentSpoof)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AIReadHour
	for rows.Next() {
		var r AIReadHour
		if err := rows.Scan(&r.Hour, &r.Crawler, &r.PageReads); err != nil {
			return nil, err
		}
		if aiagents.ByName(r.Crawler) != nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// AIPageBy is one crawler's reads of a page.
type AIPageBy struct {
	Crawler string
	Reads   int
}

// AIPage is one page and who read it.
type AIPage struct {
	Site, Path string
	Reads      int
	By         []AIPageBy // the most reads first
	LastRead   int64
}

// AIBestPage is the page a crawler read most.
type AIBestPage struct {
	Site, Path string
	Reads      int
	Pages      int // how many pages it read that often: Path is one of them
}

// AIPages is the pages read in a window.
type AIPages struct {
	Count     int  // how many different ones
	Estimated bool // Count is an estimate: a day had more of them than are kept by name
	Unlisted  int  // reads of pages that are not kept by name
	Top       []AIPage
	Best      map[string]AIBestPage // by crawler
}

// AIPagesRead reads the pages of a window: how many there were, the limit
// most read of them (0 for the count alone), and each crawler's most read
// one.
//
// The rows come site by site, in the order of the table's index on it, and
// one site's pages are held at a time: a busy install has some hundred
// thousand rows here in a month, and a database made to group them by page
// sorts them all first.
func AIPagesRead(ctx context.Context, d *db.DB, site string, w AIWindow, limit int) (AIPages, error) {
	if site == "default" {
		site = "" // every site, as siteCond has it for the page's other reads
	}
	out := AIPages{Best: map[string]AIBestPage{}}
	first, last := w.From/24, w.To/24
	// A day the window takes a part of is read by its hours: the first one
	// and the last.  -1 is no day.
	partFirst, partLast := int64(-1), int64(-1)
	if w.From%24 != 0 {
		partFirst = first
	}
	if w.To%24 != 23 {
		partLast = last
	}
	args := []any{partFirst, partLast, first, last}
	if site != "" {
		args = append(args, site)
	}
	rows, err := d.QueryContext(ctx, aiPagesQuery(d, site != ""), args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	of := aiSitePages{pages: map[string]*AIPage{}}
	for rows.Next() {
		var day, at int64
		var host, path, crawler, hours string
		var n int
		var paths []byte
		if err := rows.Scan(&host, &day, &path, &crawler, &n, &at, &paths, &hours); err != nil {
			return out, err
		}
		if day == partFirst || day == partLast {
			n = aiHoursIn(w, day, hours)
		}
		if n == 0 {
			continue
		}
		if host != of.site {
			out.addSite(&of, limit)
			of = aiSitePages{site: host, pages: map[string]*AIPage{}}
		}
		switch {
		case path == "":
			out.Unlisted += n
			if of.more == nil {
				of.more = &iphll.Sketch{}
			}
			of.more.MergeBytes(paths)
		case aiagents.ByName(crawler) != nil:
			p := of.pages[path]
			if p == nil {
				p = &AIPage{Site: host, Path: path}
				of.pages[path] = p
			}
			p.add(crawler, n, at)
		}
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	out.addSite(&of, limit)
	out.Top = aiMostRead(out.Top, limit)
	return out, nil
}

// aiPagesQuery reads the page rows of a window, of one site or of all, a site
// at a time.
func aiPagesQuery(d *db.DB, oneSite bool) string {
	q := `
        SELECT site, bucket_day, path, crawler, cnt, last_read, paths,
               CASE WHEN bucket_day = ? OR bucket_day = ? THEN hours ELSE '' END
        FROM unmask_ai_page_daily` + d.AIPageIndexHint() + `
        WHERE bucket_day >= ? AND bucket_day <= ?`
	if oneSite {
		q += ` AND site = ?`
	}
	return q + ` ORDER BY site`
}

// aiSitePages is one site's pages of a window.
type aiSitePages struct {
	site  string
	pages map[string]*AIPage
	more  *iphll.Sketch // what the pages past a day's list were, nil for none
}

// addSite adds one site's pages to the figures.
func (out *AIPages) addSite(of *aiSitePages, limit int) {
	for _, p := range of.pages {
		sort.Slice(p.By, func(i, j int) bool {
			if p.By[i].Reads != p.By[j].Reads {
				return p.By[i].Reads > p.By[j].Reads
			}
			return p.By[i].Crawler < p.By[j].Crawler
		})
		if of.more != nil {
			of.more.Add([]byte(p.Path))
		}
		for _, by := range p.By {
			switch best := out.Best[by.Crawler]; {
			case by.Reads > best.Reads:
				out.Best[by.Crawler] = AIBestPage{Site: p.Site, Path: p.Path, Reads: by.Reads, Pages: 1}
			case by.Reads == best.Reads:
				best.Pages++
				out.Best[by.Crawler] = best
			}
		}
		if limit > 0 {
			out.Top = append(out.Top, *p)
			if len(out.Top) >= 4*limit {
				out.Top = aiMostRead(out.Top, limit)
			}
		}
	}
	listed := len(of.pages)
	out.Count += listed
	if of.more != nil {
		out.Estimated = true
		if n := of.more.Estimate(); n > listed {
			out.Count += n - listed
		}
	}
}

// add counts n reads of the page by one crawler, the latest of them at.
func (p *AIPage) add(crawler string, n int, at int64) {
	p.Reads += n
	if at > p.LastRead {
		p.LastRead = at
	}
	for i := range p.By {
		if p.By[i].Crawler == crawler {
			p.By[i].Reads += n
			return
		}
	}
	p.By = append(p.By, AIPageBy{Crawler: crawler, Reads: n})
}

// aiMostRead is the limit most read of ps, in the order the list shows them.
func aiMostRead(ps []AIPage, limit int) []AIPage {
	sort.Slice(ps, func(i, j int) bool {
		a, b := &ps[i], &ps[j]
		if a.Reads != b.Reads {
			return a.Reads > b.Reads
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Site < b.Site
	})
	if len(ps) > limit {
		ps = ps[:limit]
	}
	return ps
}

// aiHoursIn is the reads of a day's hours that are in the window.
func aiHoursIn(w AIWindow, day int64, hours string) int {
	n := 0
	for _, h := range aiagents.ParseHours(hours) {
		if at := day*24 + int64(h.Hour); at >= w.From && at <= w.To {
			n += h.N
		}
	}
	return n
}

// AIVisitTotal is the people one AI service sent in a window.
type AIVisitTotal struct {
	Service string // aiagents.Service.ID
	People  int
}

// AIVisitTotals counts the window's people by service.
func AIVisitTotals(ctx context.Context, d *db.DB, site string, w AIWindow) ([]AIVisitTotal, error) {
	rows, err := d.QueryContext(ctx, `
        SELECT service, SUM(cnt)
        FROM unmask_ai_visit_hourly
        WHERE bucket_hour >= ? AND bucket_hour <= ?`+siteCond(site)+`
        GROUP BY service`, w.From, w.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AIVisitTotal
	for rows.Next() {
		var v AIVisitTotal
		if err := rows.Scan(&v.Service, &v.People); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// AIVisit is one person an AI service sent.
type AIVisit struct {
	Site, Service string
	Path          string // the page they opened first
	SeenAt        int64
}

// AIVisits lists the window's people, the latest first.
func AIVisits(ctx context.Context, d *db.DB, site string, w AIWindow, limit int) ([]AIVisit, error) {
	rows, err := d.QueryContext(ctx, `
        SELECT site, service, path, seen_at
        FROM unmask_ai_visit_hourly
        WHERE bucket_hour >= ? AND bucket_hour <= ?`+siteCond(site)+` AND visitor <> ''
        ORDER BY seen_at DESC, site, path
        LIMIT ?`, w.From, w.To, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AIVisit
	for rows.Next() {
		var v AIVisit
		if err := rows.Scan(&v.Site, &v.Service, &v.Path, &v.SeenAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
