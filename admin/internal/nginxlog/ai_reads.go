package nginxlog

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"log"
	"net/netip"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/aiagents"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/hll"
)

// What the AI companies' crawlers read of the sites, and whom the AI services
// sent (migration 0057, /unmask/admin/ai-reads/).
//
// The number wanted is how often a page went out to an AI.  Most requests of
// a crawler are something else -- robots.txt, a stylesheet, a page that has
// not changed since -- so each request under an AI crawler's name is filed
// under what it came to (aiOutcome), and one of those is a page read.  The
// others are kept too, as counts: the page says how many requests it did not
// count and why, instead of leaving an operator to wonder where the
// difference to the access log went.
//
// A name is anybody's to send.  Where the company publishes its addresses,
// a request from another one is somebody else's under that name: counted as
// such (aiagents.IdentSpoof), and in no page's figure.  Where it publishes none, or none
// unmask has, the read counts and the page says that it rests on the name.
//
// The pages themselves are kept a day and a site at a time, the most read
// ones (aiPagesPerSite): past that a page read once gives way to the next, as
// the addresses of a let-through bucket do (letBucket.displace), and is
// remembered in a sketch, so that the number of pages can be told where the
// list cannot hold them all.
//
// A person an AI service sent is counted once in 24 hours for a site, for the
// service that sent them first, so that the figures by service, by day and
// for the whole add up.  Their address is not kept: a digest of it and the
// User-Agent is, which is enough to know them again the same day.
//
// Everything rests on two fields the configuration logs from 0.1.64 on (rq=
// and ai=).  A line without them is counted nowhere here: nginx has not
// loaded that configuration yet, and a count that guessed until it did would
// change its meaning at the reload.  The time of the first line that has them
// is kept (db.MaintAIReads), so the page can say since when it knows.
//
// Hours and days are UTC.

// The values of rq= (http.inc's $unmask_rq_log).
const (
	ReqDoc   = "doc"   // a GET answered with something to read
	ReqFile  = "file"  // any other GET
	ReqHead  = "head"  // a HEAD
	ReqOther = "other" // another method
)

// aiOutcome is what a request under an AI crawler's name came to.  The order
// is the one of the counters' columns (aiReadColumns).
type aiOutcome int

const (
	aiRead      aiOutcome = iota // a page went out
	aiFile                       // something other than a page did
	aiRobots                     // robots.txt
	aiSitemap                    // a sitemap file
	aiUnchanged                  // 304: the crawler has the page already
	aiMissing                    // 404, 410
	aiMoved                      // a redirect
	aiHeld                       // unmask answered: a challenge or a refusal
	aiOther                      // the rest
	aiOutcomes
)

// aiReadColumns are the columns of unmask_ai_read_hourly, by aiOutcome.
var aiReadColumns = [aiOutcomes]string{"page_reads", "files", "robots", "sitemaps", "unchanged", "missing", "moved", "held", "other"}

const (
	// aiVisitAgain: a visitor counts again after this many seconds.
	aiVisitAgain = 24 * 3600
	// aiVisitsPerSite: the visitors of one hour and site that get a row of
	// their own, with the page they opened.  The ones past it are counted.
	aiVisitsPerSite = 50
	aiPathWidth     = 200
)

// What bounds the memory, and the rows.  Variables so a test can make them
// small.
var (
	// aiReadKeysMax bounds the (site, crawler, ident) rows of one hour: a
	// catch-all vhost takes any Host a client sends.  Past it a line with no
	// row yet is counted under OtherSite.
	aiReadKeysMax = 3000
	// aiPageListsMax bounds the (day, site) lists of pages.  One stays until
	// its day is over and holds a sketch of 1 KiB, and the minute's bound on
	// the sites (siteCapPerMinute) lets a client that varies its Host have
	// 370,000 of them in a day.  Past it a page is listed under OtherSite.
	aiPageListsMax = 3000
	// aiPagesPerSite: the pages kept for one day and site.  The page lists
	// the most read ones; how many there were it can tell without a row each.
	aiPagesPerSite = 200
	// aiPagesMax: the pages kept for all sites together.  At it a site's day
	// takes a new page only in the place of one of its own, down to
	// aiPagesFloor of them.
	aiPagesMax = 5000
	// aiVisitorsMax: the visitors remembered for aiVisitAgain.  Past it a
	// new one is looked up in the table alone.
	aiVisitorsMax = 20000
	// aiVisitRowsMax: the visitors of one hour, on all sites together, that
	// get a row of their own.  aiVisitsPerSite holds for each site a client
	// can name, and it names as many as it likes.
	aiVisitRowsMax = 3000
)

const (
	aiPagesFloor = 20
	// aiPageSettled: a page read more often than this is not displaced while
	// one read less often is in the list.
	aiPageSettled = 2
)

type aiReadKey struct {
	hour    int64
	site    string
	crawler string // aiagents.Crawler.Name
	ident   string
}

type aiReadBucket struct {
	n    [aiOutcomes]int
	last int64 // latest page read
}

type aiPageKey struct {
	day  int64 // unix day (epoch seconds / 86400, UTC)
	site string
}

// aiPageBy is one crawler's reads of a page.
type aiPageBy struct {
	crawler string
	pending []aiagents.HourReads // reads that are not written yet
	last    int64
	written bool // a row exists for it
}

// aiPage is one page of a day's list.
type aiPage struct {
	// floor: the standing inherited from the page this one displaced;
	// displacement goes by floor + seen, as in letAddr.
	floor int
	seen  int
	by    []aiPageBy
}

// aiDrop is a page that left the list: its rows are deleted.
type aiDrop struct {
	path     string
	crawlers []string
}

// aiPageBucket is one day and site.
type aiPageBucket struct {
	pages map[string]*aiPage
	// The reads of the pages that are not on the list, and what they were:
	// what has not been written yet.
	restHours []aiagents.HourReads
	restPaths hll.Sketch
	restLast  int64
	dropped   []aiDrop
	dirty     bool
}

// What one flush writes for a page bucket.
type aiPageRow struct {
	path, crawler string
	hours         []aiagents.HourReads
	last          int64
}

type aiPageEntry struct {
	key       aiPageKey
	rows      []aiPageRow
	restHours []aiagents.HourReads
	restPaths hll.Sketch
	restLast  int64
	dropped   []aiDrop
}

type aiVisitorKey struct {
	site    string
	visitor string
}

// aiVisit is one person, on their way to the table.
type aiVisit struct {
	site    string
	service string
	visitor string // "" for the ones past the hour's lists
	at      int64
	path    string
	n       int
}

type aiVisitHour struct {
	hour int64
	site string
}

type aiReadEntry struct {
	key aiReadKey
	b   aiReadBucket
}

// aiEntries is what one flush writes.
type aiEntries struct {
	reads  []aiReadEntry
	pages  []aiPageEntry
	visits []aiVisit
}

func (e *aiEntries) empty() bool {
	return len(e.reads) == 0 && len(e.pages) == 0 && len(e.visits) == 0
}

// rows is the number of statements a flush of e takes, for its deadline.
func (e *aiEntries) rows() int {
	n := len(e.reads) + 2*len(e.visits)
	for _, p := range e.pages {
		n += 2 + 2*len(p.rows)
		for _, d := range p.dropped {
			n += len(d.crawlers)
		}
	}
	return n
}

// aiState is the reader's part of the count, under r.mu.
type aiState struct {
	reads map[aiReadKey]*aiReadBucket
	// keys: the rows of the hour keysHour, held to aiReadKeysMax.
	keys     map[aiReadKey]bool
	keysHour int64

	pages     map[aiPageKey]*aiPageBucket
	pageCount int

	visits []aiVisit
	// visitHour: how many visitors of an hour and site have a row, and with
	// no site how many of the hour do.
	visitHour map[aiVisitHour]int
	// visitorKey: what the digests of the visitors are made under
	// (SetVisitorKey).
	visitorKey string
	visitors   map[aiVisitorKey]int64 // when each was counted last
	// visitorsSwept: when the ones whose day is over were last cleared out.
	visitorsSwept int64

	// since: the time of the first line that carried rq=, 0 before one.
	// sinceKept: it is in the database (or an earlier one is).
	since     int64
	sinceKept bool
}

// aiSitemapPath reports whether path is a sitemap file: a name with "sitemap"
// in it that ends the way one does.  /sitemap or /sitemap.html is a page
// somebody made to be read.
func aiSitemapPath(path string) bool {
	p := strings.ToLower(path)
	if !strings.Contains(p, "sitemap") {
		return false
	}
	for _, end := range []string{".xml", ".xml.gz", ".txt", ".gz"} {
		if strings.HasSuffix(p, end) {
			return true
		}
	}
	return false
}

// aiMachineFile: the text files a site keeps for programs.  They go out as
// plain text, as a page may, and nobody reads them for what they say.
// (llms.txt is written to be read by an AI, and counts.)
func aiMachineFile(path string) bool {
	switch strings.ToLower(path) {
	case "/ads.txt", "/app-ads.txt", "/humans.txt", "/security.txt":
		return true
	}
	return strings.HasPrefix(path, "/.well-known/")
}

// aiOutcomeOf files one line under what its request came to; false for one
// that is no answer to the request at all: unmask sending the client from
// http to https, which asks again there and is counted then.
func aiOutcomeOf(p parsed) (aiOutcome, bool) {
	moved := p.st >= 300 && p.st < 400 && p.st != 304
	if p.why == "" {
		return aiHeld, !moved
	}
	switch {
	case strings.EqualFold(p.lp, "/robots.txt"):
		return aiRobots, true
	case aiSitemapPath(p.lp):
		return aiSitemap, true
	case p.st == 304:
		return aiUnchanged, true
	case p.st == 404 || p.st == 410:
		return aiMissing, true
	case moved:
		return aiMoved, true
	case p.st == 200 && p.rq == ReqDoc && !aiMachineFile(p.lp):
		return aiRead, true
	case p.st == 200 && p.rq == ReqDoc, (p.st == 200 || p.st == 206) && p.rq == ReqFile:
		return aiFile, true
	}
	return aiOther, true
}

// aiIdent is what stands behind the name on the line.
func (r *Reader) aiIdent(c *aiagents.Crawler, p parsed) string {
	if c.OnUserMachine(p.uaClass) {
		return aiagents.IdentOwn
	}
	if c.RangeOf == "" || r.crawlerInRange == nil {
		return aiagents.IdentClaim
	}
	if r.crawlerInRange(c.RangeOf, p.ip) {
		return aiagents.IdentRange
	}
	if c.Checkable() {
		return aiagents.IdentSpoof
	}
	return aiagents.IdentClaim
}

// aiSent reports whether the line is a person opening a page an AI service
// gave them the link of: a page the site answered with (or answered 304, for
// one the browser still has), and a browser that says it is loading it as the
// page -- not in a frame, and not as a part of another.  One that says
// nothing (Safari before 16.4, and every browser over plain HTTP) is taken
// for one where it holds a pass, which takes a browser to earn, or where it
// had no way to say.
func aiSent(p parsed) bool {
	if p.ai == "" || p.why == "" || p.lp == "" {
		return false
	}
	if p.st != 304 && (p.st != 200 || p.rq != ReqDoc) {
		return false
	}
	switch p.sfd {
	case "document":
		return true
	case "":
		return p.kind != "" || p.plaintext()
	}
	return false
}

// SetVisitorKey sets the secret the digests of the people an AI service sent
// are made under: the install's own, which the nodes of a shared database have
// in common.  A new one makes a visitor of the last day count once more.
// nil-safe.
func (r *Reader) SetVisitorKey(key string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.ai.visitorKey = key
	r.mu.Unlock()
}

// aiVisitorOf is the digest a visitor is known by for a day, of the address
// and the User-Agent.  Under a key: whoever reads the table could find the
// address of a bare digest by trying them all, IPv4 has no more than four
// billion.  An IPv6 address goes by its /64, within which a phone or a PC
// takes a new one every day.
func aiVisitorOf(key, ip, ua string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		if a = a.Unmap().WithZone(""); a.Is6() {
			ip = netip.PrefixFrom(a, 64).Masked().String()
		} else {
			ip = a.String()
		}
	}
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte("ai visitor\x00" + ip + "\x00" + ua))
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// bumpAI counts one line for the "read by AI" page.  site is the bucket's
// site; crawler says that the crawler list names the client, whatever it is.
// Runs on the log reader's goroutine.  nil-safe.
func (r *Reader) bumpAI(site string, p parsed, crawler bool) {
	if r == nil || r.d == nil || p.rq == "" {
		return
	}
	// The time is the line's own, held to this hour and the last, as the
	// let-through count's is (bumpLet).
	now := time.Now().Unix()
	ts := int64(p.msec)
	if ts > now+60 || ts < now-3600 {
		ts = now
	}
	if !r.aiNoted.Swap(true) {
		r.mu.Lock()
		r.ai.since = ts
		r.mu.Unlock()
	}
	c := aiagents.Match(p.uaClass)
	if c == nil {
		if !crawler && aiSent(p) {
			r.bumpAIVisit(site, p, ts)
		}
		return
	}
	outcome, ok := aiOutcomeOf(p)
	if !ok {
		return
	}
	ident := r.aiIdent(c, p) // a prefix lookup: outside the lock

	r.mu.Lock()
	defer r.mu.Unlock()
	b, site := r.aiReadBucketLocked(aiReadKey{hour: ts / 3600, site: site, crawler: c.Name, ident: ident})
	b.n[outcome]++
	if outcome != aiRead {
		return
	}
	if ts > b.last {
		b.last = ts
	}
	if ident != aiagents.IdentSpoof && p.lp != "" {
		r.bumpAIPageLocked(site, fitColumn(p.lp, aiPathWidth), c.Name, ts)
	}
}

// aiReadBucketLocked is the bucket a line is counted in -- its own, or, when
// its hour has aiReadKeysMax of them and none for it, OtherSite's -- and the
// site of that bucket.
func (r *Reader) aiReadBucketLocked(key aiReadKey) (*aiReadBucket, string) {
	if b := r.ai.reads[key]; b != nil {
		return b, key.site
	}
	if r.ai.reads == nil {
		r.ai.reads = map[aiReadKey]*aiReadBucket{}
	}
	if r.ai.keys == nil || key.hour > r.ai.keysHour {
		r.ai.keys, r.ai.keysHour = map[aiReadKey]bool{}, key.hour
	}
	if !r.ai.keys[key] {
		if len(r.ai.keys) >= aiReadKeysMax && key.site != OtherSite {
			key.site = OtherSite // a handful of rows more: the crawlers there are
			if b := r.ai.reads[key]; b != nil {
				return b, key.site
			}
		}
		r.ai.keys[key] = true
	}
	b := &aiReadBucket{}
	r.ai.reads[key] = b
	return b, key.site
}

// bumpAIPageLocked counts one read of a page (the caller holds r.mu).
func (r *Reader) bumpAIPageLocked(site, path, crawler string, ts int64) {
	key := aiPageKey{day: ts / 86400, site: site}
	b := r.ai.pages[key]
	if b == nil && len(r.ai.pages) >= aiPageListsMax {
		key.site = OtherSite // one list more, for each of the two days
		b = r.ai.pages[key]
	}
	if b == nil {
		if r.ai.pages == nil {
			r.ai.pages = map[aiPageKey]*aiPageBucket{}
		}
		b = &aiPageBucket{pages: map[string]*aiPage{}}
		r.ai.pages[key] = b
	}
	b.dirty = true
	hour := int(ts % 86400 / 3600)
	pg := b.pages[path]
	if pg == nil {
		// A full list takes a page in the place of one of its own.  So does
		// one that has its share while the lists together hold aiPagesMax,
		// and at twice that a list that holds nothing keeps the read in its
		// count alone.
		n := len(b.pages)
		switch {
		case n >= aiPagesPerSite,
			n >= aiPagesFloor && r.ai.pageCount >= aiPagesMax,
			n > 0 && r.ai.pageCount >= 2*aiPagesMax:
			pg = &aiPage{floor: b.displace()}
		case r.ai.pageCount >= 2*aiPagesMax:
			b.rest(path, []aiagents.HourReads{{Hour: hour, N: 1}}, ts)
			return
		default:
			pg = &aiPage{}
			r.ai.pageCount++
		}
		b.pages[strings.Clone(path)] = pg
	}
	pg.seen++
	by := pg.crawler(crawler)
	by.pending = aiagents.AddHour(by.pending, hour, 1)
	if ts > by.last {
		by.last = ts
	}
}

// crawler is the page's record of one crawler, made on its first read.
func (pg *aiPage) crawler(name string) *aiPageBy {
	for i := range pg.by {
		if pg.by[i].crawler == name {
			return &pg.by[i]
		}
	}
	pg.by = append(pg.by, aiPageBy{crawler: name})
	return &pg.by[len(pg.by)-1]
}

// rest counts reads of a page that is not on the list.
func (b *aiPageBucket) rest(path string, hours []aiagents.HourReads, last int64) {
	b.restPaths.Add([]byte(path))
	for _, h := range hours {
		b.restHours = aiagents.AddHour(b.restHours, h.Hour, h.N)
	}
	if last > b.restLast {
		b.restLast = last
	}
	b.dirty = true
}

// displace takes one page off the list and returns its standing, for the page
// about to take its place: of the ones read aiPageSettled times or fewer the
// lowest-standing, and only when there is none the lowest of all
// (letBucket.displace, by pages).  Its reads that no row holds yet go to the
// rest here; the ones in its rows do when those are deleted (execAIPages).
func (b *aiPageBucket) displace() int {
	var out, outAny string
	low, lowAny := -1, -1
	for path, pg := range b.pages {
		s := pg.floor + pg.seen
		if lowAny < 0 || s < lowAny {
			lowAny, outAny = s, path
		}
		if pg.seen <= aiPageSettled && (low < 0 || s < low) {
			low, out = s, path
		}
	}
	if low < 0 {
		low, out = lowAny, outAny
	}
	if low < 0 {
		return 0
	}
	drop := aiDrop{path: out}
	for _, by := range b.pages[out].by {
		b.rest(out, by.pending, by.last)
		if by.written {
			drop.crawlers = append(drop.crawlers, by.crawler)
		}
	}
	if len(drop.crawlers) > 0 {
		b.dropped = append(b.dropped, drop)
	}
	delete(b.pages, out)
	return low
}

// bumpAIVisit counts a person an AI service sent, once in aiVisitAgain for a
// site.
func (r *Reader) bumpAIVisit(site string, p parsed, ts int64) {
	service := aiagents.ServiceByID(p.ai)
	if service == nil {
		return // a service of a newer configuration's: nothing to call it by
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := aiVisitorKey{site: site, visitor: aiVisitorOf(r.ai.visitorKey, p.ip, p.ua)}
	if at, ok := r.ai.visitors[key]; ok && ts-at < aiVisitAgain {
		return
	}
	if r.ai.visitors == nil {
		r.ai.visitors = map[aiVisitorKey]int64{}
	}
	// Full, it is cleared of the ones whose day is over, once a minute at
	// most: a walk of the whole map on every visit would be a client's to
	// ask for.
	if len(r.ai.visitors) >= aiVisitorsMax && ts-r.ai.visitorsSwept >= 60 {
		r.ai.visitorsSwept = ts
		for k, at := range r.ai.visitors {
			if ts-at >= aiVisitAgain {
				delete(r.ai.visitors, k)
			}
		}
	}
	if len(r.ai.visitors) < aiVisitorsMax {
		r.ai.visitors[key] = ts
	}
	v := aiVisit{site: site, service: service.ID, at: ts, n: 1}
	vh, all := aiVisitHour{hour: ts / 3600, site: site}, aiVisitHour{hour: ts / 3600}
	if r.ai.visitHour[vh] < aiVisitsPerSite && r.ai.visitHour[all] < aiVisitRowsMax {
		if r.ai.visitHour == nil {
			r.ai.visitHour = map[aiVisitHour]int{}
		}
		r.ai.visitHour[vh]++
		r.ai.visitHour[all]++
		v.visitor = key.visitor
		v.path = strings.Clone(fitColumn(p.lp, aiPathWidth))
	} else {
		// Past the hour's lists: one entry a service, however many there
		// are, and one for all the sites that have nobody on a list.
		if r.ai.visitHour[vh] == 0 {
			v.site = OtherSite
		}
		for i := range r.ai.visits {
			o := &r.ai.visits[i]
			if o.visitor == "" && o.service == v.service && o.site == v.site && o.at/3600 == vh.hour {
				o.n++
				o.at = ts
				return
			}
		}
	}
	r.ai.visits = append(r.ai.visits, v)
}

// collectAILocked takes what there is to write (the caller holds r.mu).  A
// day's list stays in memory until the day is over, its rows written each
// time; everything else leaves with this.
func (r *Reader) collectAILocked(now time.Time) aiEntries {
	var e aiEntries
	for k, b := range r.ai.reads {
		e.reads = append(e.reads, aiReadEntry{key: k, b: *b})
		delete(r.ai.reads, k)
	}
	day, held := now.Unix()/86400, 0
	for k, b := range r.ai.pages {
		if b.dirty {
			pe := aiPageEntry{key: k, restHours: b.restHours, restPaths: b.restPaths, restLast: b.restLast, dropped: b.dropped}
			for path, pg := range b.pages {
				for i := range pg.by {
					by := &pg.by[i]
					if len(by.pending) == 0 {
						continue
					}
					pe.rows = append(pe.rows, aiPageRow{path: path, crawler: by.crawler, hours: by.pending, last: by.last})
					by.pending, by.written = nil, true
				}
			}
			b.restHours, b.restPaths, b.restLast, b.dropped, b.dirty = nil, hll.Sketch{}, 0, nil, false
			e.pages = append(e.pages, pe)
		}
		if k.day < day {
			delete(r.ai.pages, k)
			continue
		}
		held += len(b.pages)
	}
	r.ai.pageCount = held
	e.visits, r.ai.visits = r.ai.visits, nil
	hour := now.Unix() / 3600
	for k := range r.ai.visitHour {
		if k.hour < hour-1 {
			delete(r.ai.visitHour, k)
		}
	}
	return e
}

// restoreAILocked puts back what a failed flush took (the caller holds r.mu),
// merged with what has been counted since.
func (r *Reader) restoreAILocked(e aiEntries) {
	for _, re := range e.reads {
		b, _ := r.aiReadBucketLocked(re.key)
		for i, n := range re.b.n {
			b.n[i] += n
		}
		if re.b.last > b.last {
			b.last = re.b.last
		}
	}
	for _, pe := range e.pages {
		b := r.ai.pages[pe.key]
		if b == nil {
			if r.ai.pages == nil {
				r.ai.pages = map[aiPageKey]*aiPageBucket{}
			}
			b = &aiPageBucket{pages: map[string]*aiPage{}}
			r.ai.pages[pe.key] = b
		}
		b.dirty = true
		b.restPaths.Merge(&pe.restPaths)
		for _, h := range pe.restHours {
			b.restHours = aiagents.AddHour(b.restHours, h.Hour, h.N)
		}
		if pe.restLast > b.restLast {
			b.restLast = pe.restLast
		}
		b.dropped = append(pe.dropped, b.dropped...)
		for _, row := range pe.rows {
			pg := b.pages[row.path]
			if pg == nil {
				// It left the list while the flush was on its way, or its
				// day was over and the bucket with it.
				if len(b.pages) >= aiPagesPerSite {
					b.rest(row.path, row.hours, row.last)
					continue
				}
				pg = &aiPage{}
				b.pages[row.path] = pg
				r.ai.pageCount++
			}
			n := 0
			by := pg.crawler(row.crawler)
			for _, h := range row.hours {
				by.pending = aiagents.AddHour(by.pending, h.Hour, h.N)
				n += h.N
			}
			if pg.seen < n {
				pg.seen = n
			}
			if row.last > by.last {
				by.last = row.last
			}
		}
	}
	r.ai.visits = append(e.visits, r.ai.visits...)
}

// execAI writes e inside the flush's transaction.
func (r *Reader) execAI(ctx context.Context, tx *sql.Tx, e aiEntries) error {
	if err := r.execAIReads(ctx, tx, e.reads); err != nil {
		return err
	}
	for _, pe := range e.pages {
		if err := r.execAIPages(ctx, tx, pe); err != nil {
			return err
		}
	}
	return r.execAIVisits(ctx, tx, e.visits)
}

func (r *Reader) execAIReads(ctx context.Context, tx *sql.Tx, reads []aiReadEntry) error {
	stmt := aiReadUpsertStmt(r.d.Driver)
	for _, re := range reads {
		args := []any{re.key.hour, re.key.site, re.key.crawler, re.key.ident}
		for _, n := range re.b.n {
			args = append(args, n)
		}
		if _, err := tx.ExecContext(ctx, stmt, append(args, re.b.last)...); err != nil {
			return err
		}
	}
	return nil
}

// execAIPages writes one day and site.  A row is read, merged and written:
// its hours are a text the database cannot add to.  The flush's lock keeps
// two nodes from doing that at once.
func (r *Reader) execAIPages(ctx context.Context, tx *sql.Tx, pe aiPageEntry) error {
	stmt := aiPageUpsertStmt(r.d.Driver)
	rest, paths, restLast := pe.restHours, pe.restPaths, pe.restLast
	// The rows of the pages that left the list: their reads go to the rest.
	for _, d := range pe.dropped {
		for _, c := range d.crawlers {
			found, hours, last, _, err := readAIPage(ctx, tx, pe.key, d.path, c)
			if err != nil {
				return err
			}
			if !found {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM unmask_ai_page_daily WHERE bucket_day = ? AND site = ? AND path = ? AND crawler = ?`,
				pe.key.day, pe.key.site, d.path, c); err != nil {
				return err
			}
			rest = mergeHours(rest, hours)
			paths.Add([]byte(d.path))
			if last > restLast {
				restLast = last
			}
		}
	}
	for _, row := range pe.rows {
		_, hours, last, _, err := readAIPage(ctx, tx, pe.key, row.path, row.crawler)
		if err != nil {
			return err
		}
		hours = mergeHours(hours, row.hours)
		if row.last > last {
			last = row.last
		}
		if _, err := tx.ExecContext(ctx, stmt, pe.key.day, pe.key.site, row.path, row.crawler,
			sumHours(hours), aiagents.FormatHours(hours), last, nil); err != nil {
			return err
		}
	}
	if len(rest) == 0 && paths.Empty() {
		return nil
	}
	_, hours, last, prev, err := readAIPage(ctx, tx, pe.key, "", "")
	if err != nil {
		return err
	}
	if len(prev) > 0 {
		paths.MergeBytes(prev)
	}
	hours = mergeHours(hours, rest)
	if last > restLast {
		restLast = last
	}
	_, err = tx.ExecContext(ctx, stmt, pe.key.day, pe.key.site, "", "", sumHours(hours), aiagents.FormatHours(hours), restLast, paths.Compact())
	return err
}

// readAIPage reads one row of a day's pages.
func readAIPage(ctx context.Context, tx *sql.Tx, key aiPageKey, path, crawler string) (found bool, hours []aiagents.HourReads, last int64, paths []byte, err error) {
	var text string
	err = tx.QueryRowContext(ctx,
		`SELECT hours, last_read, paths FROM unmask_ai_page_daily WHERE bucket_day = ? AND site = ? AND path = ? AND crawler = ?`,
		key.day, key.site, path, crawler).Scan(&text, &last, &paths)
	if err == sql.ErrNoRows {
		return false, nil, 0, nil, nil
	}
	if err != nil {
		return false, nil, 0, nil, err
	}
	return true, aiagents.ParseHours(text), last, paths, nil
}

// execAIVisits writes the people.  One who has a row of the last 24 hours --
// from before a restart, or by way of another node that shares the database
// -- has been counted.
func (r *Reader) execAIVisits(ctx context.Context, tx *sql.Tx, visits []aiVisit) error {
	stmt := aiVisitUpsertStmt(r.d.Driver)
	for _, v := range visits {
		if v.visitor != "" {
			var one int
			err := tx.QueryRowContext(ctx,
				`SELECT 1 FROM unmask_ai_visit_hourly WHERE visitor = ? AND bucket_hour >= ? AND site = ? AND seen_at > ? LIMIT 1`,
				v.visitor, (v.at-aiVisitAgain)/3600, v.site, v.at-aiVisitAgain).Scan(&one)
			if err == nil {
				continue
			}
			if err != sql.ErrNoRows {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, stmt, v.at/3600, v.site, v.service, v.visitor, v.n, v.at, v.path); err != nil {
			return err
		}
	}
	return nil
}

// keepAISince writes the time of the first line that carried the fields,
// unless the database has an earlier one: once a process, after a flush that
// went through.
func (r *Reader) keepAISince(ctx context.Context) {
	r.mu.Lock()
	since, kept := r.ai.since, r.ai.sinceKept
	r.mu.Unlock()
	if since == 0 || kept {
		return
	}
	var st db.AIReadsRecord
	have, err := r.d.LoadMaintState(ctx, db.MaintAIReads, &st)
	if err == nil && (!have || st.Since == 0) {
		err = r.d.SaveMaintState(ctx, db.MaintAIReads, db.AIReadsRecord{Since: since})
	}
	if err != nil {
		log.Printf("nginxlog: ai reads: the start of the record is not kept yet: %v", err)
		return
	}
	r.mu.Lock()
	r.ai.sinceKept = true
	r.mu.Unlock()
}

func mergeHours(a, b []aiagents.HourReads) []aiagents.HourReads {
	out := append([]aiagents.HourReads(nil), a...)
	for _, h := range b {
		out = aiagents.AddHour(out, h.Hour, h.N)
	}
	return out
}

func sumHours(hs []aiagents.HourReads) int {
	n := 0
	for _, h := range hs {
		n += h.N
	}
	return n
}

// aiReadUpsertStmt: (bucket_hour, site, crawler, ident) is the unique key.
// The counters accumulate; last_read keeps the later.
func aiReadUpsertStmt(drv db.Driver) string {
	cols := strings.Join(aiReadColumns[:], ", ")
	marks := strings.Repeat("?, ", len(aiReadColumns))
	set := make([]string, 0, len(aiReadColumns))
	ins := `INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, ` + cols + `, last_read)
		VALUES (?, ?, ?, ?, ` + marks + `?) `
	if drv == db.DriverSQLite {
		for _, c := range aiReadColumns {
			set = append(set, c+" = "+c+" + excluded."+c)
		}
		return ins + `ON CONFLICT(bucket_hour, site, crawler, ident) DO UPDATE SET ` + strings.Join(set, ", ") +
			`, last_read = MAX(last_read, excluded.last_read)`
	}
	for _, c := range aiReadColumns {
		set = append(set, c+" = "+c+" + VALUES("+c+")")
	}
	return ins + `ON DUPLICATE KEY UPDATE ` + strings.Join(set, ", ") + `, last_read = GREATEST(last_read, VALUES(last_read))`
}

// aiPageUpsertStmt: (bucket_day, site, path, crawler) is the unique key.  The
// row is written whole (execAIPages merged what it held).
func aiPageUpsertStmt(drv db.Driver) string {
	const ins = `INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours, last_read, paths)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) `
	if drv == db.DriverSQLite {
		return ins + `ON CONFLICT(bucket_day, site, path, crawler) DO UPDATE SET
			cnt = excluded.cnt, hours = excluded.hours, last_read = excluded.last_read, paths = excluded.paths`
	}
	return ins + `ON DUPLICATE KEY UPDATE
		cnt = VALUES(cnt), hours = VALUES(hours), last_read = VALUES(last_read), paths = VALUES(paths)`
}

// aiVisitUpsertStmt: (bucket_hour, site, service, visitor) is the unique key.
// Only the row with no visitor is written twice; it accumulates.
func aiVisitUpsertStmt(drv db.Driver) string {
	const ins = `INSERT INTO unmask_ai_visit_hourly (bucket_hour, site, service, visitor, cnt, seen_at, path)
		VALUES (?, ?, ?, ?, ?, ?, ?) `
	if drv == db.DriverSQLite {
		return ins + `ON CONFLICT(bucket_hour, site, service, visitor) DO UPDATE SET
			cnt = cnt + excluded.cnt, seen_at = MAX(seen_at, excluded.seen_at)`
	}
	return ins + `ON DUPLICATE KEY UPDATE
		cnt = cnt + VALUES(cnt), seen_at = GREATEST(seen_at, VALUES(seen_at))`
}
