package nginxlog

// The tests feed the crawler buckets through these: what onLine does for a
// crawler's line, without writing an access-log line for each case.

// crawlerCategory: the crawler category of ua, "" when there is nothing to
// count -- the Reader is not running, no classifier is set, or the UA is not
// a crawler's.
func (r *Reader) crawlerCategory(ua string) string {
	if r == nil || r.d == nil || r.classifyCrawler == nil || ua == "" {
		return ""
	}
	return r.classifyCrawler(classUA(ua))
}

// bumpCrawler: classify ua and increment its per-minute crawler bucket, the
// hourly drill-down bucket of the crawler and the bucket of the crawler on
// that site.
// site is the one the line's other buckets are keyed by (aggSite); only the
// per-site rows carry it, the per-minute category bucket, the drill-down and
// the name-only claims stay install-wide.
// served=true means the request did not pass straight through (= challenged).
// named=true means the request went through on the crawler's name alone
// (the access-log line's sb=1 with nothing else passing it); ip is then folded
// into that crawler's hourly address sketch.  ip is also what the per-site
// rows' verified count is decided on (crawlerInRange).  No-op when the
// classifier is unset or the UA is not a crawler.
func (r *Reader) bumpCrawler(site, ua string, served, named bool, ip string) {
	if cat := r.crawlerCategory(ua); cat != "" {
		r.countCrawler(site, cat, ua, served, named, ip)
	}
}
