package handlers

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/crawlerverify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// banTableDDL mirrors the SQLite unmask_ban schema (db/migrate.go); newTestHandler's
// hand-written schema omits it, and db.Migrate can't run on top (its ALTERs
// collide with the partial schema), so create just this table.
const banTableDDL = `CREATE TABLE IF NOT EXISTS unmask_ban (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip VARCHAR(64) NOT NULL, ja4 VARCHAR(40) NOT NULL, source VARCHAR(32) NOT NULL,
    reason VARCHAR(255), banned_at INTEGER NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0,
    banned_by VARCHAR(64), action VARCHAR(32) NOT NULL DEFAULT '',
    scope VARCHAR(16) NOT NULL DEFAULT 'ip_ja4', UNIQUE (ip, ja4, scope));`

type fakeRes struct {
	ptr map[string][]string
	fwd map[string][]string
}

func (f fakeRes) LookupAddr(_ context.Context, ip string) ([]string, error) { return f.ptr[ip], nil }
func (f fakeRes) LookupHost(_ context.Context, host string) ([]string, error) {
	return f.fwd[host], nil
}

// seedForged/seedVerified populate the verifier cache synchronously so the
// observer's Cached() lookup hits deterministically (no async wait).
func seedVerifier(res crawlerverify.Resolver, ip string) *crawlerverify.Verifier {
	v := crawlerverify.New(res)
	v.Verify(context.Background(), ip, "Googlebot")
	return v
}

// TestObserveCrawlerForBan: a forged crawler is auto-banned, a genuine one is
// not, and a disabled axis is a no-op.
func TestObserveCrawlerForBan(t *testing.T) {
	ctx := context.Background()
	h := newTestHandler(t)
	if _, err := h.DB.Exec(banTableDDL); err != nil {
		t.Fatalf("create unmask_ban: %v", err)
	}
	h.BanMgr = ban.New(h.DB, "", time.Hour)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Nginx.CrawlerVerify = settings.CrawlerVerifyConfig{Enabled: true, ForgedAction: settings.GeoActionDeny}
	})

	// Forged: PTR is not a google domain -> ban.
	h.CrawlerVerify = seedVerifier(fakeRes{ptr: map[string][]string{"1.2.3.4": {"host.cheap-vps.example"}}}, "1.2.3.4")
	h.ObserveCrawlerForBan("1.2.3.4", "Googlebot")
	if !h.BanMgr.IsBanned(ctx, "1.2.3.4", "") {
		t.Error("forged crawler should be auto-banned")
	}
	if src, ok := h.BanMgr.IsBannedSource(ctx, "1.2.3.4", ""); !ok || src != ban.SourceCrawlerForged {
		t.Errorf("ban source = %q ok=%v, want %q", src, ok, ban.SourceCrawlerForged)
	}

	// Verified: real Googlebot rDNS -> must NOT ban.
	h.CrawlerVerify = seedVerifier(fakeRes{
		ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com"}},
		fwd: map[string][]string{"crawl.googlebot.com": {"66.249.66.1"}},
	}, "66.249.66.1")
	h.ObserveCrawlerForBan("66.249.66.1", "Googlebot")
	if h.BanMgr.IsBanned(ctx, "66.249.66.1", "") {
		t.Error("verified crawler must not be banned")
	}

	// Disabled: even a forgery is a no-op.
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Nginx.CrawlerVerify.Enabled = false })
	h.CrawlerVerify = seedVerifier(fakeRes{ptr: map[string][]string{"5.6.7.8": {"x.evil.example"}}}, "5.6.7.8")
	h.ObserveCrawlerForBan("5.6.7.8", "Googlebot")
	if h.BanMgr.IsBanned(ctx, "5.6.7.8", "") {
		t.Error("disabled rDNS must not ban")
	}
}

// A crawler the operator stops, and its list with it: at its vendor's address
// it is no forgery, whatever a name server says of it, and no trap's ban goes
// there.  Its name from anywhere else is as forged as before.
func TestObserveCrawlerForBanAtARestingList(t *testing.T) {
	ctx := context.Background()
	h := newTestHandler(t)
	if _, err := h.DB.Exec(banTableDDL); err != nil {
		t.Fatalf("create unmask_ban: %v", err)
	}
	home, _, _ := strings.Cut(nginxconf.FlattenBypassPresets([]string{"applebot"})[0], "/")
	h.BanMgr = ban.New(h.DB, "", time.Hour)
	h.BanMgr.SetWhitelist(h.BanBypassMatch)
	h.BanMgr.SetSpared(h.BanSpared)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Nginx.BypassIPEnabledPresets = []string{"applebot"}
		s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{"Applebot": classify.GroupModeBlack}
		s.Nginx.CrawlerVerify = settings.CrawlerVerifyConfig{Enabled: true, ForgedAction: settings.GeoActionDeny}
	})
	if h.BanBypassMatch(home) || !h.BanSpared(home) {
		t.Fatalf("%s: on the allowlist = %v, spared = %v; Applebot is stopped", home, h.BanBypassMatch(home), h.BanSpared(home))
	}
	const ua = "Mozilla/5.0 (compatible; Applebot/0.1; +http://www.apple.com/go/applebot)"
	const abroad = "203.0.113.9"
	for _, ip := range []string{home, abroad} {
		v := crawlerverify.New(fakeRes{ptr: map[string][]string{ip: {"host.cheap-vps.example"}}})
		if r := v.Verify(ctx, ip, ua); r.Status != crawlerverify.Forged {
			t.Fatalf("%s: the name server's answer reads as %v, the test wants a forgery", ip, r.Status)
		}
		h.CrawlerVerify = v
		h.ObserveCrawlerForBan(ip, ua)
		if got := h.BanMgr.IsBanned(ctx, ip, ""); got != (ip == abroad) {
			t.Errorf("%s: banned as a forgery = %v", ip, got)
		}
	}
	h.BanMgr.AddWithSourceAction(ctx, home, "t13d1516h2_8daaf6152771_aaaaaaaaaaaa", ban.SourceHoneypot, "a trap", "", "deny")
	if h.BanMgr.IsBanned(ctx, home, "t13d1516h2_8daaf6152771_aaaaaaaaaaaa") {
		t.Error("a trap's ban on the vendor's address")
	}
}
