package autoban

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// fakeBans is the ban list as the engine sees it: what it refuses, the
// clients a ban already stands on -- "<ip>|<ja4>" for one on an address and
// a fingerprint, "<ip>" for one on the address as a whole -- and what was
// placed on it.
type fakeBans struct {
	refused  map[string]string
	standing map[string]bool
	placed   []placedBan
}

type placedBan struct {
	ip, ja4, scope, source, reason, action string
	expiresSec                             int64
}

func (f *fakeBans) AutoBanRefused(ip, _ string) string { return f.refused[ip] }

// IsBanned and IsAddressBanned answer as ban.Manager does: a ban on the
// address holds on every fingerprint from it, and one on a fingerprint there
// is no ban on the address.
func (f *fakeBans) IsBanned(_ context.Context, ip, ja4 string) bool {
	return f.standing[ip] || f.standing[ip+"|"+ja4]
}

func (f *fakeBans) IsAddressBanned(_ context.Context, ip string) bool { return f.standing[ip] }

func (f *fakeBans) AddAutoNet(_ context.Context, ip, ja4, scope, source, reason, action string, expiresSec int64) {
	f.placed = append(f.placed, placedBan{ip, ja4, scope, source, reason, action, expiresSec})
}

// clock is a time the test moves.
type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock               { return &clock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)} }
func probeCfg(mode string) *settings.AutoBanProbe4xxConfig {
	return &settings.AutoBanProbe4xxConfig{AutoBanRule: settings.AutoBanRule{Mode: mode}}
}

// rig is an engine with the probe rule over settings the test changes.
type rig struct {
	t     *testing.T
	cfg   *settings.AutoBanProbe4xxConfig
	bans  *fakeBans
	clock *clock
	e     *Engine
	rule  *Probe4xx
}

func newRig(t *testing.T, mode string) *rig {
	t.Helper()
	r := &rig{t: t, cfg: probeCfg(mode), bans: &fakeBans{refused: map[string]string{}, standing: map[string]bool{}}, clock: newClock()}
	r.rule = NewProbe4xx(func() settings.AutoBanProbe4xxConfig { return *r.cfg })
	r.e = New(r.bans, r.rule)
	r.e.now = r.clock.now
	return r
}

// a 404 the site answered to a pass holder, as a scanner sends it: no
// Sec-Fetch-Dest.
func miss(ip, path string) nginxlog.Request {
	return nginxlog.Request{IP: ip, JA4: "t13d1516h2_8daaf6152771_d8a2da3f94cd", Site: "shop.example.com",
		Status: 404, Path: path, Why: nginxlog.LetCookie, UA: "scanner/1.0"}
}

// walk sends n different missing paths from ip, a second apart.
func (r *rig) walk(ip string, n int, prefix string) {
	for i := 0; i < n; i++ {
		r.e.Request(miss(ip, fmt.Sprintf("%s%d.php", prefix, i)))
		r.clock.add(time.Second)
	}
}

// A path is a string anyone can put on a page, or behind a link.  A page with
// a frame for each of a dozen paths this site does not have, or a dozen links
// sent to someone, and the browser of whoever opens them has made a scanner's
// requests in its owner's name: counted, that is a way to have any visitor
// banned from the site, by somebody who never sent it a request.  The rule
// counts none of them -- not on a location with no gate, which such a request
// reaches without a pass, and not for a pass holder -- and bans a client that
// asks for the same paths by itself as before.
func TestProbeCannotBeTurnedOnAVisitorByAPage(t *testing.T) {
	const visitor, scanner = "203.0.113.7", "203.0.113.8"
	for _, why := range []string{nginxlog.LetNoGate, nginxlog.LetAhead, nginxlog.LetCookie} {
		for _, page := range []struct{ name, site, dest, refHost string }{
			{"frames on another site's page", "cross-site", "iframe", "elsewhere.example"},
			{"frames on a page that sends no Referer", "cross-site", "iframe", ""},
			{"links followed from another site", "cross-site", "document", "elsewhere.example"},
			{"links in a post on the site itself", "same-origin", "document", "shop.example.com"},
			{"images in a post on the site itself, an old browser", "", "", "shop.example.com"},
			{"links sent to the visitor, opened from a mail or chat app", "none", "document", ""},
		} {
			r := newRig(t, settings.AutoBanBan)
			for i := 0; i < 3*settings.AutoBanProbeSeedPaths; i++ {
				q := miss(visitor, fmt.Sprintf("/wp-content/plugins/p%d/readme.txt", i))
				q.Why, q.FetchSite, q.FetchDest, q.RefHost = why, page.site, page.dest, page.refHost
				r.e.Request(q)
				r.clock.add(time.Second)
			}
			if trips := r.e.Trips("", 0); len(trips) != 0 || len(r.bans.placed) != 0 {
				t.Errorf("why=%s, %s: the visitor was named (%d finding(s), %d ban(s))", why, page.name, len(trips), len(r.bans.placed))
			}
			// The same paths from a client that asks by itself: banned.
			for i := 0; i < settings.AutoBanProbeSeedPaths; i++ {
				q := miss(scanner, fmt.Sprintf("/wp-content/plugins/p%d/readme.txt", i))
				q.Why = why
				r.e.Request(q)
				r.clock.add(time.Second)
			}
			if len(r.bans.placed) != 1 || r.bans.placed[0].ip != scanner {
				t.Errorf("why=%s, after %s: the scanner's ban: %+v", why, page.name, r.bans.placed)
			}
		}
	}
}

// The rule names a client at the number of different paths set, not before,
// and the finding says what was counted.
func TestProbeNamesAClientAtTheNumberOfPathsSet(t *testing.T) {
	r := newRig(t, settings.AutoBanObserve)
	r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths-1, "/a")
	if got := r.e.Trips("", 0); len(got) != 0 {
		t.Fatalf("named after %d paths: %+v", settings.AutoBanProbeSeedPaths-1, got)
	}
	r.walk("203.0.113.5", 1, "/b")
	trips := r.e.Trips(Probe4xxID, 0)
	if len(trips) != 1 {
		t.Fatalf("%d findings after %d different paths, want 1", len(trips), settings.AutoBanProbeSeedPaths)
	}
	tr := trips[0]
	if tr.IP != "203.0.113.5" || tr.Count != settings.AutoBanProbeSeedPaths || tr.Window != settings.AutoBanProbeSeedWindow*time.Minute ||
		tr.Outcome != OutcomeObserved || tr.Site != "shop.example.com" || tr.UA != "scanner/1.0" {
		t.Errorf("the finding: %+v", tr)
	}
	if len(tr.Samples) != probeSamples || !strings.HasPrefix(tr.Samples[0], "/a") {
		t.Errorf("the finding's paths: %q", tr.Samples)
	}
	if tr.BanFor != settings.AutoBanSeedBanMinutes*time.Minute || tr.Action != settings.RateChallengeDeny {
		t.Errorf("the ban it would have been: %s for %s", tr.Action, tr.BanFor)
	}
	// It observes: nothing was placed on the ban list.
	if len(r.bans.placed) != 0 {
		t.Errorf("a rule that observes placed %d ban(s)", len(r.bans.placed))
	}
}

// What is and is not counted: one request varied a field at a time, ten
// times over, against a client that would be named if it counted.
func TestProbeCountsOnlyWhatAScannerSends(t *testing.T) {
	type vary func(*nginxlog.Request, int)
	path := func(format string) vary {
		return func(q *nginxlog.Request, i int) { q.Path = fmt.Sprintf(format, i) }
	}
	// from: the request's Sec-Fetch-Site, Sec-Fetch-Dest and the host its
	// Referer names, as the line reports them.
	from := func(site, dest, refHost, format string) vary {
		return func(q *nginxlog.Request, i int) {
			q.FetchSite, q.FetchDest, q.RefHost = site, dest, refHost
			q.Path = fmt.Sprintf(format, i)
		}
	}
	for _, c := range []struct {
		name    string
		vary    vary
		counted bool
		named   bool // settings: count the named crawlers too
	}{
		{"a 404 on a script that is not there", path("/x%d.php"), true, false},
		{"a 403", func(q *nginxlog.Request, i int) { q.Status = 403; q.Path = fmt.Sprintf("/.git/%d", i) }, true, false},
		{"a 400", func(q *nginxlog.Request, i int) { q.Status = 400; q.Path = fmt.Sprintf("/q%d", i) }, true, false},
		{"a 405", func(q *nginxlog.Request, i int) { q.Status = 405; q.Path = fmt.Sprintf("/q%d", i) }, true, false},
		{"a 410", func(q *nginxlog.Request, i int) { q.Status = 410; q.Path = fmt.Sprintf("/q%d", i) }, true, false},
		{"a 200", func(q *nginxlog.Request, i int) { q.Status = 200; q.Path = fmt.Sprintf("/q%d", i) }, false, false},
		{"a 401: a sign-in that ran out", func(q *nginxlog.Request, i int) { q.Status = 401; q.Path = fmt.Sprintf("/api/%d", i) }, false, false},
		{"a 429", func(q *nginxlog.Request, i int) { q.Status = 429; q.Path = fmt.Sprintf("/q%d", i) }, false, false},
		{"a 499: the client left", func(q *nginxlog.Request, i int) { q.Status = 499; q.Path = fmt.Sprintf("/q%d", i) }, false, false},
		{"a line without a status", func(q *nginxlog.Request, i int) { q.Status = 0; q.Path = fmt.Sprintf("/q%d", i) }, false, false},
		{"one path, asked again and again", func(q *nginxlog.Request, i int) { q.Path = "/api/poll" }, false, false},
		{"no path on the line", func(q *nginxlog.Request, i int) { q.Path = "" }, false, false},

		// What let the request through.
		{"unmask's own answer (the challenge)", func(q *nginxlog.Request, i int) { q.Why = ""; q.Status = 403; q.Path = fmt.Sprintf("/q%d", i) }, false, false},
		{"the Global axis passed it", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetGlobal; path("/q%d")(q, i) }, true, false},
		{"a location with no gate", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetNoGate; path("/q%d")(q, i) }, true, false},
		{"answered ahead of the gate", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetAhead; path("/q%d")(q, i) }, true, false},
		{"no ground at all", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetNone; path("/q%d")(q, i) }, true, false},
		{"a ground this version does not know", func(q *nginxlog.Request, i int) { q.Why = "later"; path("/q%d")(q, i) }, true, false},
		{"a crawler's name alone", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetName; path("/q%d")(q, i) }, false, false},
		{"a crawler's name alone, taken in by the settings", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetName; path("/q%d")(q, i) }, true, true},
		{"a pass holder, the named crawlers taken in", path("/q%d"), true, true},
		{"a bypass address", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetIP; path("/q%d")(q, i) }, false, false},
		{"a bypass path", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetPath; path("/q%d")(q, i) }, false, false},
		{"a verified signature", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetSigned; path("/q%d")(q, i) }, false, false},
		{"a link preview checked by its network", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetPreview; path("/q%d")(q, i) }, false, false},
		{"a site in monitor mode, judged", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetWatch; path("/q%d")(q, i) }, false, false},
		{"a site in monitor mode, a pass holder", func(q *nginxlog.Request, i int) { q.Monitor = true; path("/q%d")(q, i) }, false, false},
		{"replayed while the daemon was down", func(q *nginxlog.Request, i int) { q.Why = nginxlog.LetDown; path("/q%d")(q, i) }, false, false},
		// A location with no gate says nogate for every request: what the
		// configuration makes of the client is read off the line's own fields.
		{"a crawler's name alone, on a location with no gate", func(q *nginxlog.Request, i int) {
			q.Why, q.Named = nginxlog.LetNoGate, true
			path("/q%d")(q, i)
		}, false, false},
		{"a crawler's name alone, on a location with no gate, taken in by the settings", func(q *nginxlog.Request, i int) {
			q.Why, q.Named = nginxlog.LetNoGate, true
			path("/q%d")(q, i)
		}, true, true},
		{"a bypass address or path, on a location with no gate", func(q *nginxlog.Request, i int) {
			q.Why, q.Bypassed = nginxlog.LetNoGate, true
			path("/q%d")(q, i)
		}, false, true},
		{"a link preview checked by its network, on a location with no gate", func(q *nginxlog.Request, i int) {
			q.Why, q.Preview = nginxlog.LetNoGate, true
			path("/q%d")(q, i)
		}, false, true},
		// A pass holder is counted as one whatever name it wears: a crawler
		// passed on its name holds no pass, and a client that solved once
		// must not step out of the rule by naming a crawler.
		{"a pass holder that wears a crawler's name", func(q *nginxlog.Request, i int) { q.Named = true; path("/q%d")(q, i) }, true, false},
		{"a pass holder that wears a crawler's name, on a location with no gate (why= is cookie there too)", func(q *nginxlog.Request, i int) {
			q.Why, q.Named = nginxlog.LetCookie, true
			path("/q%d")(q, i)
		}, true, false},
		{"a pass holder on a bypass path, wearing a crawler's name", func(q *nginxlog.Request, i int) { q.Named, q.Bypassed = true, true; path("/q%d")(q, i) }, false, false},

		// Who was behind the request: a client that says nothing of it...
		{"a navigation that says no more than that", from("", "document", "", "/q%d"), true, false},
		{"a program that says Sec-Fetch-Dest: empty and no more", from("", "empty", "", "/api/v%d"), true, false},
		// ...or a browser that says it sent it for its user, which is what a
		// link sent to someone and opened from a mail or chat app says...
		{"an address its user opened: typed, a bookmark, a link from a mail or chat app", from("none", "document", "", "/q%d"), false, false},
		// ...or for a page.
		{"a link followed on the site's own page", from("same-origin", "document", "shop.example.com", "/q%d"), false, false},
		{"a link followed from a sibling site", from("same-site", "document", "blog.example.com", "/q%d"), false, false},
		{"a link followed from another site", from("cross-site", "document", "elsewhere.example", "/q%d"), false, false},
		{"a link followed from a page that sends no Referer", from("cross-site", "document", "", "/q%d"), false, false},
		{"frames on another site's page", from("cross-site", "iframe", "elsewhere.example", "/q%d"), false, false},
		{"frames on a page that sends no Referer", from("cross-site", "iframe", "", "/q%d"), false, false},
		{"a frame that says no more than that", from("", "iframe", "", "/q%d"), false, false},
		{"a page's own fetch", from("same-origin", "empty", "shop.example.com", "/api/v%d"), false, false},
		{"a page's images", from("", "image", "", "/img/bg%d"), false, false},
		{"a page's styles", from("", "style", "", "/ext/%d"), false, false},
		{"a page's scripts", from("", "script", "", "/js/%d"), false, false},
		{"a Referer and no Sec-Fetch-*: an old browser on somebody's page", from("", "", "elsewhere.example", "/q%d"), false, false},
		{"a Referer and no Sec-Fetch-*, naming the site itself", from("", "", "shop.example.com", "/q%d"), false, false},
		// Over plain HTTP a browser sends no Sec-Fetch-* at all: a link
		// opened there, or a page's frames, say as little as a scanner.
		{"a request over plain HTTP", func(q *nginxlog.Request, i int) { q.Plaintext = true; path("/q%d")(q, i) }, false, false},
		// A browser's WebSocket handshake carries Origin and nothing else: a
		// page anywhere can open one to any path.
		{"an Origin and nothing else: a page's WebSockets", func(q *nginxlog.Request, i int) { q.Origin = true; path("/ws/%d")(q, i) }, false, false},

		// A browser that says nothing of what a request is for: the files a
		// page is made of are still the page's.
		{"missing images, no Sec-Fetch-Dest", path("/img/bg%d.PNG"), false, false},
		{"missing styles, no Sec-Fetch-Dest", path("/css/t%d.css"), false, false},
		{"missing fonts, no Sec-Fetch-Dest", path("/f/%d.woff2"), false, false},
		// A player that meets an expired or removed stream asks for its
		// playlists, segments and subtitles one after another.
		{"a stream's playlists and segments, no Sec-Fetch-Dest", func(q *nginxlog.Request, i int) {
			q.Path = fmt.Sprintf("/v/%d/%s", i, []string{"index.m3u8", "seg.ts", "chunk.m4s", "manifest.mpd", "en.vtt", "audio.AAC"}[i%6])
		}, false, false},
		{"what every client asks a site for", func(q *nginxlog.Request, i int) {
			q.Path = []string{"/robots.txt", "/favicon.ico", "/sitemap.xml", "/ads.txt", "/app-ads.txt", "/humans.txt",
				"/apple-app-site-association", "/browserconfig.xml", "/manifest.json", "/.well-known/security.txt",
				"/.well-known/traffic-advice", "/.well-known/assetlinks.json"}[i%12]
		}, false, false},
		// ...and what a scanner asks for is not one of them.
		{"dot files", path("/.env.%d"), true, false},
		{"backups", path("/backup%d.sql"), true, false},
		{"archives", path("/site%d.zip"), true, false},
		{"key files", path("/ssl/server%d.key"), true, false},
		{"a path that ends in a dot", path("/q%d."), true, false},
	} {
		r := newRig(t, settings.AutoBanObserve)
		r.cfg.CountNamedCrawlers = c.named
		for i := 0; i < 3*settings.AutoBanProbeSeedPaths; i++ {
			q := miss("203.0.113.7", "")
			c.vary(&q, i)
			r.e.Request(q)
			r.clock.add(time.Second)
		}
		if got := len(r.e.Trips("", 0)) > 0; got != c.counted {
			t.Errorf("%s: named = %v, want %v", c.name, got, c.counted)
		}
	}
}

// The window: paths further apart than it are not together, and a client is
// one address and one fingerprint -- an IPv6 client its /64.
func TestProbeCountsInsideTheWindowAndPerClient(t *testing.T) {
	// Twelve paths, a minute apart, against a window of five minutes: never
	// more than six at once.
	r := newRig(t, settings.AutoBanObserve)
	for i := 0; i < 12; i++ {
		r.e.Request(miss("203.0.113.5", fmt.Sprintf("/slow%d.php", i)))
		r.clock.add(time.Minute)
	}
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Errorf("a path a minute for twelve minutes named the client (%d findings)", n)
	}
	// A window of fifteen minutes holds them.
	r = newRig(t, settings.AutoBanObserve)
	r.cfg.WindowMinutes = 15
	for i := 0; i < 12; i++ {
		r.e.Request(miss("203.0.113.5", fmt.Sprintf("/slow%d.php", i)))
		r.clock.add(time.Minute)
	}
	if n := len(r.e.Trips("", 0)); n != 1 {
		t.Errorf("with a window of 15 minutes: %d findings, want 1", n)
	}

	// Ten addresses, a path each: nobody.
	r = newRig(t, settings.AutoBanObserve)
	for i := 0; i < 30; i++ {
		r.e.Request(miss(fmt.Sprintf("203.0.113.%d", i+1), fmt.Sprintf("/p%d.php", i)))
	}
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Errorf("thirty addresses with one path each: %d findings", n)
	}
	// One address under two fingerprints is two clients.
	r = newRig(t, settings.AutoBanObserve)
	for i := 0; i < 2*settings.AutoBanProbeSeedPaths-2; i++ {
		q := miss("203.0.113.5", fmt.Sprintf("/p%d.php", i))
		q.JA4 = []string{"t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1715h2_cccccccccccc_dddddddddddd"}[i%2]
		r.e.Request(q)
	}
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Errorf("nine paths under each of two fingerprints: %d findings", n)
	}
	// An IPv6 client moves about its /64: one client.  Another /64 is another.
	r = newRig(t, settings.AutoBanObserve)
	for i := 0; i < settings.AutoBanProbeSeedPaths; i++ {
		r.e.Request(miss(fmt.Sprintf("2001:db8:1:2:%x::1", i+1), fmt.Sprintf("/p%d.php", i)))
		r.e.Request(miss(fmt.Sprintf("2001:db8:1:%x::1", i+0x100), fmt.Sprintf("/p%d.php", i)))
	}
	trips := r.e.Trips("", 0)
	if len(trips) != 1 || !strings.HasPrefix(trips[0].IP, "2001:db8:1:2:") {
		t.Errorf("an IPv6 client across its /64: %+v", trips)
	}
}

// Named once, a client is not named again for as long as a ban of the rule's
// lasts -- placed or not -- and is counted afresh after that.
func TestProbeKeepsQuietForTheBansTime(t *testing.T) {
	r := newRig(t, settings.AutoBanObserve)
	r.cfg.BanMinutes = 30
	r.walk("203.0.113.5", 60, "/a") // a minute of it
	if n := len(r.e.Trips("", 0)); n != 1 {
		t.Fatalf("%d findings for one client inside its ban's time, want 1", n)
	}
	r.clock.add(31 * time.Minute)
	r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths-1, "/b")
	if n := len(r.e.Trips("", 0)); n != 1 {
		t.Errorf("named again one path short of the number, after the ban's time: %d findings", n)
	}
	r.walk("203.0.113.5", 1, "/c")
	if n := len(r.e.Trips("", 0)); n != 2 {
		t.Errorf("%d findings after the ban's time ran out and the client went on, want 2", n)
	}
}

// In ban mode the finding is a ban: under the rule's name, on the address
// and its fingerprint, with the action and the time the settings give.
func TestEngineBansUnderTheRulesName(t *testing.T) {
	r := newRig(t, settings.AutoBanBan)
	r.cfg.BanMinutes, r.cfg.Action = 45, settings.RateChallengeCaptchaOnly
	r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths, "/wp-")
	if len(r.bans.placed) != 1 {
		t.Fatalf("%d ban(s) placed, want 1", len(r.bans.placed))
	}
	b := r.bans.placed[0]
	if b.ip != "203.0.113.5" || b.ja4 == "" || b.scope != ban.ScopeIPJA4 || b.source != Probe4xxID ||
		b.action != settings.RateChallengeCaptchaOnly || b.expiresSec != 45*60 {
		t.Errorf("the ban: %+v", b)
	}
	if !strings.HasPrefix(b.reason, "10 different paths answered 4xx in 5 min on shop.example.com: /wp-0.php") {
		t.Errorf("the ban's reason: %q", b.reason)
	}
	if tr := r.e.Trips("", 0); len(tr) != 1 || tr[0].Outcome != OutcomeBanned {
		t.Errorf("the finding: %+v", tr)
	}
	// A client with no fingerprint (plain HTTP) is banned by its address.
	q := miss("203.0.113.6", "")
	q.JA4 = ""
	for i := 0; i < settings.AutoBanProbeSeedPaths; i++ {
		q.Path = fmt.Sprintf("/x%d.php", i)
		r.e.Request(q)
	}
	if len(r.bans.placed) != 2 || r.bans.placed[1].scope != ban.ScopeIPOnly || r.bans.placed[1].ja4 != "" {
		t.Errorf("a client without a fingerprint: %+v", r.bans.placed)
	}
	st := r.e.Rules()
	if len(st) != 1 || st[0].ID != Probe4xxID || st[0].Stats.Banned != 2 || st[0].Stats.Observed != 0 ||
		st[0].Stats.Seen != 2*settings.AutoBanProbeSeedPaths || st[0].Since.IsZero() {
		t.Errorf("the rule's state: %+v", st)
	}
}

// An address the ban list takes no automatic ban on is not banned and not
// listed as one that would have been: the finding says why.
func TestEngineLeavesAnAddressTheBanListRefuses(t *testing.T) {
	for _, mode := range []string{settings.AutoBanObserve, settings.AutoBanBan} {
		r := newRig(t, mode)
		r.bans.refused["203.0.113.5"] = ban.RefusedRelay + ":iCloud Private Relay"
		r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths, "/a")
		tr := r.e.Trips("", 0)
		if len(tr) != 1 || tr[0].Outcome != OutcomeRefused || tr[0].Refused != "relay:iCloud Private Relay" {
			t.Errorf("mode %s: the finding: %+v", mode, tr)
		}
		if len(r.bans.placed) != 0 {
			t.Errorf("mode %s: %d ban(s) placed on a relay's exit", mode, len(r.bans.placed))
		}
		if st := r.e.Rules()[0].Stats; st.Refused != 1 || st.Banned != 0 || st.Observed != 0 {
			t.Errorf("mode %s: the counts: %+v", mode, st)
		}
	}
}

// Off is off: nothing is counted, and what was counted while the rule ran is
// dropped when it is switched off, so switching it on again starts clean.
func TestEngineCountsNothingForARuleThatIsOff(t *testing.T) {
	r := newRig(t, settings.AutoBanOff)
	r.walk("203.0.113.5", 50, "/a")
	if n := len(r.e.Trips("", 0)); n != 0 || len(r.bans.placed) != 0 {
		t.Fatalf("a rule that is off: %d findings, %d bans", n, len(r.bans.placed))
	}
	if st := r.e.Rules()[0]; st.Stats != (RuleStats{}) || !st.Since.IsZero() || r.rule.clients != nil {
		t.Errorf("a rule that is off kept something: %+v, %d clients", st, len(r.rule.clients))
	}
	// Nine paths while it observes, then off, then on: the nine are gone.
	r.cfg.Mode = settings.AutoBanObserve
	r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths-1, "/b")
	r.cfg.Mode = settings.AutoBanOff
	r.walk("203.0.113.5", 1, "/c")
	if r.rule.clients != nil {
		t.Error("switched off, the rule still holds its counts")
	}
	if st := r.e.Rules()[0]; st.Stats != (RuleStats{}) || !st.Since.IsZero() {
		t.Errorf("switched off, the page still shows counts: %+v", st)
	}
	r.cfg.Mode = settings.AutoBanBan
	r.walk("203.0.113.5", 1, "/d")
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Errorf("switched on again, the paths of before were still counted: %d findings", n)
	}
	// The lines the log reported are the engine's own count, whatever the rules do.
	if total, withStatus := r.e.Lines(); total != 50+uint64(settings.AutoBanProbeSeedPaths)+1 || withStatus != total {
		t.Errorf("lines: %d reported, %d with a status", total, withStatus)
	}
}

// The findings kept for the page are the most recent, newest first.
func TestEngineKeepsTheMostRecentFindings(t *testing.T) {
	r := newRig(t, settings.AutoBanObserve)
	r.cfg.Paths = settings.AutoBanProbeMinPaths
	for i := 0; i < tripsKept+50; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/250, i%250+1)
		r.walk(ip, settings.AutoBanProbeMinPaths, "/a")
	}
	all := r.e.Trips("", 0)
	if len(all) != tripsKept {
		t.Fatalf("%d findings kept, want %d", len(all), tripsKept)
	}
	if all[0].IP != "198.51.1.100" || !all[0].At.After(all[len(all)-1].At) {
		t.Errorf("not newest first: first %s at %s, last %s at %s", all[0].IP, all[0].At, all[len(all)-1].IP, all[len(all)-1].At)
	}
	if got := r.e.Trips(Probe4xxID, 7); len(got) != 7 || got[0].IP != all[0].IP {
		t.Errorf("limited to 7: %d, first %s", len(got), got[0].IP)
	}
	if got := r.e.Trips("no_such_rule", 0); len(got) != 0 {
		t.Errorf("another rule's findings: %d", len(got))
	}
}

// The rule's memory is bounded: a client that went quiet is forgotten, and
// past the bound the counts start over.
func TestProbeForgetsClientsThatWentQuiet(t *testing.T) {
	r := newRig(t, settings.AutoBanObserve)
	for i := 0; i < 500; i++ {
		r.e.Request(miss(fmt.Sprintf("198.51.%d.%d", i/250, i%250+1), "/one.php"))
	}
	if n := len(r.rule.clients); n != 500 {
		t.Fatalf("%d clients held, want 500", n)
	}
	r.clock.add(settings.AutoBanProbeSeedWindow*time.Minute + 2*time.Minute)
	r.e.Request(miss("203.0.113.9", "/two.php"))
	if n := len(r.rule.clients); n != 1 {
		t.Errorf("%d clients held after the window passed, want the one that is still asking", n)
	}
}

// The ban's reason fits the ban list's column whatever the paths are: the
// paths that fit go in whole, and when none does the first is cut short.
func TestProbeReasonFitsTheColumn(t *testing.T) {
	long := []string{"/" + strings.Repeat("a", 199), "/" + strings.Repeat("b", 199), "/c"}
	got := probeBanReason(10, 5*time.Minute, "shop.example.com", long)
	if n := len([]rune(got)); n > reasonMax {
		t.Errorf("the reason is %d characters, the column %d", n, reasonMax)
	}
	// Neither long path fits beside the count and the site; the short one does.
	if got != "10 different paths answered 4xx in 5 min on shop.example.com: /c" {
		t.Errorf("the paths that fit: %q", got)
	}
	// Not one fits: the first, cut short.
	got = probeBanReason(10, 5*time.Minute, "shop.example.com", long[:2])
	if n := len([]rune(got)); n != reasonMax || !strings.HasSuffix(got, "a…") || !strings.Contains(got, "shop.example.com: /aaa") {
		t.Errorf("no path fits: %d characters, %q", n, got)
	}
	if got := probeBanReason(10, 5*time.Minute, "", []string{"/x"}); got != "10 different paths answered 4xx in 5 min: /x" {
		t.Errorf("without a site: %q", got)
	}
	multi := probeBanReason(3, time.Minute, "あ.example", []string{"/日本語", "/x"})
	if multi != "3 different paths answered 4xx in 1 min on あ.example: /日本語 /x" {
		t.Errorf("multi-byte: %q", multi)
	}
	if got := probeBanReason(3, time.Minute, "s", nil); got != "3 different paths answered 4xx in 1 min on s" {
		t.Errorf("no paths: %q", got)
	}
}

// A value in the fingerprint's place that is no fingerprint -- a forwarded
// header a client wrote, with the ban file's own separator in it -- does not
// reach the ban's key: the client is banned by its address.
func TestEngineTakesNoFingerprintThatIsNotOne(t *testing.T) {
	r := newRig(t, settings.AutoBanBan)
	for i := 0; i < settings.AutoBanProbeSeedPaths; i++ {
		q := miss("203.0.113.5", fmt.Sprintf("/x%d.php", i))
		q.JA4 = "t13d|manual|deny\n203.0.113.9"
		r.e.Request(q)
	}
	if len(r.bans.placed) != 1 || r.bans.placed[0].ja4 != "" || r.bans.placed[0].scope != ban.ScopeIPOnly {
		t.Fatalf("the ban: %+v", r.bans.placed)
	}
	for in, want := range map[string]string{
		"t13d1516h2_8daaf6152771_d8a2da3f94cd": "t13d1516h2_8daaf6152771_d8a2da3f94cd",
		"":                                     "",
		"short":                                "",
		strings.Repeat("a", 41):                "",
		"t13d1516h2_8daaf6152771 d8a2da3f94cd": "",
	} {
		if got := fingerprint(in); got != want {
			t.Errorf("fingerprint(%q) = %q, want %q", in, got, want)
		}
	}
}

// A ban that already stands on the client is left as it is: the rule's own
// would replace its reason, its action and its end -- a day's ban from the
// honeypot cut to the rule's minutes.  Whichever mode the rule is in, the
// finding is kept and says so.
func TestEngineLeavesAStandingBanAlone(t *testing.T) {
	for _, mode := range []string{settings.AutoBanBan, settings.AutoBanObserve} {
		r := newRig(t, mode)
		r.bans.standing["203.0.113.5"] = true
		r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths, "/x")
		if len(r.bans.placed) != 0 {
			t.Errorf("mode %s: %d ban(s) placed over one that stands", mode, len(r.bans.placed))
		}
		trips := r.e.Trips(Probe4xxID, 0)
		if len(trips) != 1 || trips[0].Outcome != OutcomeRefused || trips[0].Refused != RefusedStanding {
			t.Fatalf("mode %s: the finding: %+v", mode, trips)
		}
		if st := r.e.Rules()[0].Stats; st.Refused != 1 || st.Banned != 0 || st.Observed != 0 {
			t.Errorf("mode %s: the counts: %+v", mode, st)
		}
		// Another client, with no ban on it, is banned as ever.
		r.walk("203.0.113.6", settings.AutoBanProbeSeedPaths, "/y")
		if want := map[string]int{settings.AutoBanBan: 1, settings.AutoBanObserve: 0}[mode]; len(r.bans.placed) != want {
			t.Errorf("mode %s: %d ban(s) placed on a client with none, want %d", mode, len(r.bans.placed), want)
		}
	}
	// An address the ban list never bans automatically says that, not this:
	// the answer that does not change when the standing ban runs out.
	r := newRig(t, settings.AutoBanBan)
	r.bans.standing["203.0.113.5"] = true
	r.bans.refused["203.0.113.5"] = ban.RefusedBypass
	r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths, "/x")
	if trips := r.e.Trips("", 0); len(trips) != 1 || trips[0].Refused != ban.RefusedBypass {
		t.Errorf("an address refused and banned: %+v", trips)
	}
}

// held is the sum of the clients' sets through everything that changes one:
// a path counted, a path that left the window, a client named, a client
// swept, the rule switched off.
func TestProbeKeepsCountOfThePathsItHolds(t *testing.T) {
	r := newRig(t, settings.AutoBanObserve)
	sum := func() int {
		n := 0
		for _, c := range r.rule.clients {
			n += len(c.paths)
		}
		return n
	}
	check := func(what string) {
		t.Helper()
		if r.rule.held != sum() {
			t.Fatalf("%s: held = %d, the sets hold %d", what, r.rule.held, sum())
		}
	}
	r.walk("203.0.113.5", 4, "/a")
	r.walk("203.0.113.6", 6, "/b")
	r.e.Request(miss("203.0.113.5", "/a0.php")) // a path already counted
	check("after counting")
	if r.rule.held != 10 {
		t.Fatalf("held = %d after ten different paths, want 10", r.rule.held)
	}
	// Past the window the old paths leave as their client asks again.
	r.clock.add(settings.AutoBanProbeSeedWindow * time.Minute)
	r.walk("203.0.113.5", 2, "/c")
	check("after a client's old paths left the window")
	// A client named starts over.
	r.walk("203.0.113.7", settings.AutoBanProbeSeedPaths, "/d")
	check("after a client was named")
	// A sweep drops the clients that went quiet.
	r.clock.add(3 * settings.AutoBanSeedBanMinutes * time.Minute)
	r.e.Request(miss("203.0.113.8", "/e.php"))
	check("after the sweep")
	if r.rule.held != 1 {
		t.Errorf("held = %d after everyone else went quiet, want 1", r.rule.held)
	}
	// Off: nothing is held.
	r.cfg.Mode = settings.AutoBanOff
	r.e.Request(miss("203.0.113.8", "/f.php"))
	if r.rule.held != 0 || len(r.rule.clients) != 0 {
		t.Errorf("a rule switched off holds %d paths of %d clients", r.rule.held, len(r.rule.clients))
	}
}

// Past either bound -- the clients counted, the paths held over all of them
// -- a tenth of the table is let go, not all of it: the clients furthest
// from the number first, and a client named within its ban's time last.
// What the others counted stands, and counting goes on.
func TestProbeLetsGoOfAShareWhenFull(t *testing.T) {
	r := newRig(t, settings.AutoBanObserve)
	r.rule.maxClients, r.rule.maxPaths = 1000, 40
	// Five clients, eight paths each: forty held, none named (ten names).
	for c := 0; c < 5; c++ {
		r.walk(fmt.Sprintf("203.0.113.%d", c+1), 8, "/p")
	}
	if r.rule.held != 40 || len(r.rule.clients) != 5 {
		t.Fatalf("held %d paths of %d clients, want 40 of 5", r.rule.held, len(r.rule.clients))
	}
	// The next path is over the paths' bound.  Down to 36, the client that
	// asked last longest ago goes -- the first, whose new path starts its
	// count again -- and the other four keep theirs.
	r.e.Request(miss("203.0.113.1", "/p8.php"))
	if r.rule.held != 33 || len(r.rule.clients) != 5 {
		t.Fatalf("past the paths' bound: held %d paths of %d clients, want 33 of 5", r.rule.held, len(r.rule.clients))
	}
	if n := len(r.rule.clients["203.0.113.1|"+miss("", "").JA4].paths); n != 1 {
		t.Errorf("the client let go counts %d paths, want 1", n)
	}
	// The second client is named by two more of its own: its eight stood.
	r.walk("203.0.113.2", 2, "/q")
	if n := len(r.e.Trips("", 0)); n != 1 {
		t.Fatalf("%d findings after two more paths of a client that had eight, want 1", n)
	}

	// The clients' bound: a client named, and so quiet for its ban's time,
	// holds no paths, yet it is the last to go.
	r = newRig(t, settings.AutoBanObserve)
	r.rule.maxClients = 3
	r.walk("203.0.113.1", settings.AutoBanProbeSeedPaths, "/p")
	if n := len(r.e.Trips("", 0)); n != 1 {
		t.Fatalf("the first client: %d findings, want 1", n)
	}
	r.walk("203.0.113.2", 1, "/p")
	r.walk("203.0.113.3", 1, "/p")
	r.e.Request(miss("203.0.113.9", "/p.php"))
	key := func(ip string) string { return ip + "|" + miss("", "").JA4 }
	if len(r.rule.clients) != 3 {
		t.Fatalf("past the clients' bound: %d clients, want 3", len(r.rule.clients))
	}
	if _, ok := r.rule.clients[key("203.0.113.2")]; ok {
		t.Error("the client with one path asked for longest ago stayed")
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.3", "203.0.113.9"} {
		if _, ok := r.rule.clients[key(ip)]; !ok {
			t.Errorf("%s was let go", ip)
		}
	}
	// The named client is still quiet: ten more paths name nobody.
	r.walk("203.0.113.1", settings.AutoBanProbeSeedPaths, "/r")
	if n := len(r.e.Trips("", 0)); n != 1 {
		t.Errorf("%d findings, want the first one only: the named client was counted again", n)
	}
}

// The rule's key says what a client is.  By the address and the fingerprint
// (the default) two tools behind one address are counted apart and banned
// apart; by the address alone they are one client, and the ban goes on the
// address with no fingerprint in it.
func TestEngineTakesAClientByTheRulesKey(t *testing.T) {
	const a, b = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa", "t13d1516h2_8daaf6152771_bbbbbbbbbbbb"
	half := settings.AutoBanProbeSeedPaths / 2
	// send asks for n different missing paths from ip under the fingerprint.
	send := func(r *rig, ip, ja4, prefix string, n int) {
		for i := 0; i < n; i++ {
			q := miss(ip, fmt.Sprintf("%s%d.php", prefix, i))
			q.JA4 = ja4
			r.e.Request(q)
			r.clock.add(time.Second)
		}
	}

	// The default: half the number under each fingerprint names nobody.
	r := newRig(t, settings.AutoBanBan)
	send(r, "203.0.113.5", a, "/a", half)
	send(r, "203.0.113.5", b, "/b", half)
	if n := len(r.e.Trips("", 0)); n != 0 || len(r.bans.placed) != 0 {
		t.Fatalf("by address and fingerprint: %d findings, %d bans for two clients at half the number each", n, len(r.bans.placed))
	}
	// ...and the one that goes on to the number is banned by both.
	send(r, "203.0.113.5", a, "/c", settings.AutoBanProbeSeedPaths-half)
	if len(r.bans.placed) != 1 || r.bans.placed[0].ja4 != a || r.bans.placed[0].scope != ban.ScopeIPJA4 {
		t.Fatalf("by address and fingerprint: the ban: %+v", r.bans.placed)
	}

	// By the address alone: the same requests are one client's.
	r = newRig(t, settings.AutoBanBan)
	r.cfg.Key = settings.AutoBanKeyIP
	send(r, "203.0.113.5", a, "/a", half)
	send(r, "203.0.113.5", b, "/b", settings.AutoBanProbeSeedPaths-half)
	trips := r.e.Trips(Probe4xxID, 0)
	if len(trips) != 1 || trips[0].JA4 != "" || trips[0].Count != settings.AutoBanProbeSeedPaths || trips[0].Outcome != OutcomeBanned {
		t.Fatalf("by the address alone: the finding: %+v", trips)
	}
	if len(r.bans.placed) != 1 || r.bans.placed[0].ip != "203.0.113.5" || r.bans.placed[0].ja4 != "" || r.bans.placed[0].scope != ban.ScopeIPOnly {
		t.Fatalf("by the address alone: the ban: %+v", r.bans.placed)
	}
	// A client that shows a new fingerprint with every request -- the one
	// this key is for -- is counted as one.
	r = newRig(t, settings.AutoBanBan)
	r.cfg.Key = settings.AutoBanKeyIP
	for i := 0; i < settings.AutoBanProbeSeedPaths; i++ {
		q := miss("203.0.113.6", fmt.Sprintf("/x%d.php", i))
		q.JA4 = fmt.Sprintf("t13d1516h2_8daaf6152771_%012d", i)
		r.e.Request(q)
	}
	if len(r.bans.placed) != 1 || r.bans.placed[0].scope != ban.ScopeIPOnly {
		t.Fatalf("a fingerprint per request, by the address alone: %+v", r.bans.placed)
	}
	// A key that is none resolves to the default.
	r = newRig(t, settings.AutoBanBan)
	r.cfg.Key = "ja4"
	send(r, "203.0.113.5", a, "/a", half)
	send(r, "203.0.113.5", b, "/b", half)
	if n := len(r.e.Trips("", 0)); n != 0 {
		t.Errorf("a key that is none counted two fingerprints together (%d findings)", n)
	}
}

// What stands in the way of an address-wide ban is a ban on the address, not
// one on a single fingerprint there: the others at the address go on, and
// they are who the rule's ban is for.
func TestEngineBansAnAddressOverABanOnOneFingerprintThere(t *testing.T) {
	const a = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"
	r := newRig(t, settings.AutoBanBan)
	r.cfg.Key = settings.AutoBanKeyIP
	r.bans.standing["203.0.113.5|"+a] = true // the honeypot's, say
	r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths, "/x")
	if len(r.bans.placed) != 1 || r.bans.placed[0].scope != ban.ScopeIPOnly {
		t.Fatalf("a ban on one fingerprint kept the address from being banned: %+v, findings %+v", r.bans.placed, r.e.Trips("", 0))
	}
	// A ban on the address itself does.
	r = newRig(t, settings.AutoBanBan)
	r.cfg.Key = settings.AutoBanKeyIP
	r.bans.standing["203.0.113.5"] = true
	r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths, "/x")
	if trips := r.e.Trips("", 0); len(r.bans.placed) != 0 || len(trips) != 1 || trips[0].Refused != RefusedStanding {
		t.Fatalf("over a ban on the address: %d placed, findings %+v", len(r.bans.placed), trips)
	}
	// By address and fingerprint, the ban on that fingerprint is the one
	// that stands in the way, and another fingerprint at the address is free
	// to be banned.
	r = newRig(t, settings.AutoBanBan)
	r.bans.standing["203.0.113.5|"+a] = true
	for i := 0; i < settings.AutoBanProbeSeedPaths; i++ {
		q := miss("203.0.113.5", fmt.Sprintf("/x%d.php", i))
		q.JA4 = a
		r.e.Request(q)
	}
	if trips := r.e.Trips("", 0); len(r.bans.placed) != 0 || len(trips) != 1 || trips[0].Refused != RefusedStanding {
		t.Fatalf("over a ban on the same fingerprint: %d placed, findings %+v", len(r.bans.placed), trips)
	}
	r.walk("203.0.113.5", settings.AutoBanProbeSeedPaths, "/y") // miss()'s own fingerprint
	if len(r.bans.placed) != 1 || r.bans.placed[0].scope != ban.ScopeIPJA4 {
		t.Errorf("another fingerprint at the address: %+v", r.bans.placed)
	}
}
