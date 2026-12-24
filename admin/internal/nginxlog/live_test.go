package nginxlog

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/live"
)

// The live strip counts each access-log line where the minute buckets file it.
// What the daemon answered a gated request with -- a challenge page or a deny
// page -- is its serve event's to count, so a line counts neither; a client
// the ban list refuses is no pass, cookie or not.
func TestLiveHitPerLine(t *testing.T) {
	r := Start("", nil) // no database: the minute buckets are off, the live tap is not
	c := live.New()
	r.SetLive(c)
	r.SetCrawlerClassifier(func(ua string) string {
		if ua == "Mozilla/5.0 (compatible; Googlebot/2.1)" {
			return "search-engine"
		}
		return ""
	})
	line := func(kind, fc, hp, ip, bp, ua string) string {
		return "1751400000.1 site=shop.example kind=" + kind + " fc=" + fc + " hp=" + hp +
			" ip=" + ip + " ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri=/x bp=" + bp + " scheme=https ua=" + ua
	}
	r.onLine(line("pow", "0", "0", "203.0.113.1", "0", "Mozilla/5.0 Chrome"))                   // a pass cookie
	r.onLine(line("", "1", "0", "203.0.113.2", "0", "Mozilla/5.0 Chrome"))                      // gated: the daemon's answer
	r.onLine(line("", "0", "0", "203.0.113.3", "1", "curl/8"))                                  // bypassed
	r.onLine(line("", "0", "0", "66.249.66.1", "0", "Mozilla/5.0 (compatible; Googlebot/2.1)")) // a listed crawler
	r.onLine(line("", "1", "1", "203.0.113.4", "0", "python-requests/2"))                       // a honeypot trip: the same
	r.onLine(line("pow", "1", "0", "198.51.100.9", "0", "Mozilla/5.0 Chrome"))                  // banned, a pass in hand: not a pass
	r.onLine(line("pow", "0", "1", "203.0.113.6", "0", "Mozilla/5.0 Chrome"))                   // a trap, a pass in hand: the site answered
	r.onLine(line("", "0", "0", "203.0.113.5", "0", "Mozilla/5.0 Chrome"))                      // nothing special: a request only

	sn := c.Snapshot(time.Now())
	want := map[live.Kind]uint32{live.Requests: 8, live.Pass: 2, live.Serve: 0, live.Bypass: 1, live.Crawler: 1, live.Deny: 0, live.Solve: 0, live.RateLimit: 0}
	for k, n := range want {
		if sn.Last[k] != n {
			t.Errorf("%s = %d, want %d", live.Names[k], sn.Last[k], n)
		}
	}
	if sn.LastLine == 0 {
		t.Error("the feed did not register as alive")
	}
}

func TestLiveUnsetIsFree(t *testing.T) {
	r := Start("", nil)
	// No counter attached: a line must not panic or allocate a strip.
	r.onLine("1751400000.1 site=a kind= fc=0 hp=0 ip=203.0.113.1 ja4=- hpuri= bp=0 scheme=https ua=x")
}

// One line, one place on both pages.  The minute buckets are what the overview
// and the statistics page read and the live strip is what the realtime page
// reads, so a request the one calls a benign bot must not be "let through
// unjudged" on the other.
func TestLiveAndMinuteBucketsFileALineAlike(t *testing.T) {
	d := handoverDB(t)
	r := Start("", d)
	t.Cleanup(r.Close)
	strip := live.New()
	r.SetLive(strip)
	r.SetCrawlerClassifier(func(ua string) string {
		if strings.Contains(ua, "Googlebot") {
			return "search-engine"
		}
		return ""
	})

	const chrome, googlebot = "Mozilla/5.0 Chrome/140", "Mozilla/5.0 (compatible; Googlebot/2.1)"
	cases := []struct {
		name             string
		kind, fc, bp, ob string // the line's fields
		ua               string
		minute           string    // the kind its minute bucket counts it under; "" = the total alone
		strip            live.Kind // what the strip counts it under; Requests = the request alone
	}{
		{"on a pass", "pow", "0", "0", "0", chrome, "pow", live.Pass},
		{"on a pass, on a bypassed path", "captcha", "0", "1", "0", chrome, "captcha", live.Pass},
		{"a challenge, which its serve event counts", "", "1", "0", "0", chrome, "challenge_served", live.Requests},
		{"stopped by a ban, a deny rule or a rate limit, a pass in hand", "pow", "1", "0", "0", chrome, "challenge_served", live.Requests},
		{"the same for a CAPTCHA pass", "captcha", "1", "0", "0", chrome, "challenge_served", live.Requests},
		{"a ban on a bypassed address", "", "1", "1", "0", chrome, "challenge_served", live.Requests},
		{"a crawler a rule denies", "", "1", "0", "0", googlebot, "challenge_served", live.Requests},
		{"would be stopped, on a site in monitor mode", "", "1", "0", "1", chrome, "observe_pass", live.Bypass},
		{"the same with a pass in hand", "pow", "1", "0", "1", chrome, "observe_pass", live.Bypass},
		{"on a pass, on a site in monitor mode", "pow", "0", "0", "1", chrome, "pow", live.Pass},
		{"a crawler known by its name", "", "0", "0", "0", googlebot, "crawler_pass", live.Crawler},
		{"a crawler from its vendor's own addresses, a bypass", "", "0", "1", "0", googlebot, "crawler_pass", live.Crawler},
		{"a bypassed address with no such name", "", "0", "1", "0", "curl/8.0", "bypass_pass", live.Bypass},
		// pa= rides behind ob= here: the fields between them are optional.
		{"a page's own part, refused", "", "1", "0", "0 pa=1", chrome, "part_refused", live.Requests},
		{"the same for want of the CAPTCHA the path asks for", "pow", "1", "0", "0 pa=1", chrome, "part_refused", live.Requests},
		{"nothing special", "", "0", "0", "0", chrome, "", live.Requests},
	}
	site := func(i int) string { return fmt.Sprintf("s%d.example", i) }
	for i, c := range cases {
		before := strip.Snapshot(time.Now()).Last30
		r.onLine(fmt.Sprintf("1754000000.000 site=%s kind=%s fc=%s hp=0 ip=192.0.2.%d ja4=- hpuri=- bp=%s scheme=https cr= ob=%s ua=%s",
			site(i), c.kind, c.fc, i+1, c.bp, c.ob, c.ua))
		after := strip.Snapshot(time.Now()).Last30
		for k := range after {
			want := uint32(0)
			if live.Kind(k) == live.Requests || live.Kind(k) == c.strip {
				want = 1
			}
			if got := after[k] - before[k]; got != want {
				t.Errorf("%s: the live strip counts %d under %q, want %d", c.name, got, live.Names[k], want)
			}
		}
	}
	r.flushOnce(true)
	for i, c := range cases {
		want := map[string]int{"total": 1}
		if c.minute != "" {
			want[c.minute] = 1
		}
		if got := minuteKinds(t, d, site(i)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the minute bucket holds %v, want %v", c.name, got, want)
		}
	}
}

// minuteKinds is what unmask_cookie_minute holds for site, by kind.
func minuteKinds(t *testing.T, d *db.DB, site string) map[string]int {
	t.Helper()
	rows, err := d.Query(`SELECT kind, SUM(cnt) FROM unmask_cookie_minute WHERE site = ? GROUP BY kind`, site)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var n int
		if err := rows.Scan(&kind, &n); err != nil {
			t.Fatal(err)
		}
		out[kind] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
