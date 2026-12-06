package nginxlog

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A honeypot trip read from the access log over plain HTTP bans nobody,
// whatever nginx.https_redirect says.
//
// A browser sends Sec-Fetch-* only to an HTTPS destination, and a page can
// tell it to send no Referer, so over plain HTTP a link someone was sent, an
// <img> on a third party's page and a scanner all arrive saying nothing of
// where they came from.  With https_redirect off such a trip banned -- and a
// plaintext line has no fingerprint, so the ban held the visitor's whole
// address, HTTPS included.  (With it on, the request was bounced with a 301
// and was spared already; that case is now one of many.)
//
// The line says it came over plain HTTP by its scheme= field; a line from a
// configuration before the field says so by carrying no JA4, since the
// module fingerprints every TLS handshake.
//
// Driven through onLine (the exact dispatch the access-log socket feeds) rather
// than a docker e2e scenario: the docker harness runs nginx and the daemon in
// separate containers and the access-log unix-datagram does not deliver
// cross-container, so nginx_log.enabled is off there (a harness limitation, not
// a product issue -- production is single-host).  Same rationale as
// TestOnLineNativeHoneypotPerPresetAction.
func TestOnLineHoneypotPlaintextBansNobody(t *testing.T) {
	const (
		ja4Real  = "t13d201100_2b729b4bf6f3_36bf25f296df"
		hpURI    = "/wp-admin/css/"
		scanIP   = "203.0.113.80"
		scanUA   = "Mozilla/5.0 (compatible; scanner)"
		hpReason = "hit " + hpURI
	)
	tests := []struct {
		name    string
		ja4     string // "" renders as the access log's ja4=- placeholder
		scheme  string // "" = a line from a configuration before the field
		wantBan bool
	}{
		{"no JA4, no scheme field: plaintext -> no ban", "", "", false},
		{"JA4, no scheme field: TLS -> banned", ja4Real, "", true},
		// Once the configuration logs the scheme, the line says it itself and
		// that is read over the JA4: behind a load balancer that terminates
		// TLS no line carries a fingerprint.
		{"scheme=https, no JA4 -> banned", "", "https", true},
		{"scheme=https, JA4 -> banned", ja4Real, "https", true},
		{"scheme=http, no JA4 -> no ban", "", "http", false},
		{"scheme=http, JA4 -> no ban", ja4Real, "http", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			conn, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "t.db")})
			if err != nil {
				t.Fatalf("db open: %v", err)
			}
			if err := db.Migrate(conn); err != nil {
				t.Fatalf("migrate: %v", err)
			}
			banFile := filepath.Join(dir, "ban.list")
			banMgr := ban.New(conn, banFile, time.Hour)
			banMgr.SetActionResolver(func(string) string { return settings.RateChallengeCaptchaOnly })
			banMgr.Start()
			defer banMgr.Close()

			r := &Reader{}
			var got []string
			r.SetHoneypotCallback(func(ip, ja4, uri, site, scheme string) {
				got = append(got, ip)
				banMgr.AddWithSourceAction(t.Context(), ip, ja4, ban.SourceHoneypot,
					"hit "+uri, "", "")
			})

			// The access log renders a missing JA4 as "-"; parse() normalizes it
			// back to "" (the fix that made these lines reach the ban path at all).
			ja4Field := tc.ja4
			if ja4Field == "" {
				ja4Field = "-"
			}
			line := "1783938726.123 site=example.com kind= fc=1 hp=1 ip=" + scanIP +
				" ja4=" + ja4Field + " hpuri=" + hpURI
			if tc.scheme != "" {
				line += " bp=0 scheme=" + tc.scheme
			}
			line += " ua=" + scanUA
			r.onLine(line)

			banned := len(got) > 0
			if banned != tc.wantBan {
				t.Fatalf("honeypot ban created = %v, want %v (ja4=%q scheme=%q)",
					banned, tc.wantBan, tc.ja4, tc.scheme)
			}
			if !tc.wantBan {
				return
			}
			if got[0] != scanIP {
				t.Errorf("banned ip = %q, want %q", got[0], scanIP)
			}
		})
	}
}

// The search-bot veto keeps working beside the plaintext one -- a rescued
// crawler is never banned, JA4 or not.
func TestOnLineHoneypotSearchBotVetoStillApplies(t *testing.T) {
	r := &Reader{}
	r.SetSearchBotCheck(func(ua string) bool { return strings.Contains(ua, "Googlebot") })
	var banned []string
	r.SetHoneypotCallback(func(ip, ja4, uri, site, scheme string) { banned = append(banned, ip) })

	r.onLine("1783938726.123 site=example.com kind= fc=1 hp=1 ip=66.249.66.1 " +
		"ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri=/wp-login.php " +
		"ua=Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	if len(banned) != 0 {
		t.Errorf("a rescued search bot was honeypot-banned: %v", banned)
	}
}
