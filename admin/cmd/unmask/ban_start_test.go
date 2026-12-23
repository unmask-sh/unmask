package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The daemon writes nginx's ban file as it starts.  An automatic ban on an
// address of the operator's own CDN is not in it, and one that leaves its
// action to the settings carries theirs: both were in the file as they should
// not be from every restart until the next ban.
func TestTheFirstBanFileKnowsTheSettings(t *testing.T) {
	const cdnIP, other, ja4 = "198.51.100.8", "203.0.113.9", "t13d230900_bfd000000000_000000000000"
	conn := openStatsTestDB(t)
	var s settings.Settings
	s.Nginx.Honeypot.BanFilePath = filepath.Join(t.TempDir(), "ban.list")
	s.Nginx.CDNEgressExtra = []string{"198.51.100.0/24"}
	s.Nginx.Bans.ManualDefaultAction = "captcha_only"

	before := ban.New(conn, "", 0) // knows no CDN: the bans as a table from earlier has them
	before.Add(cdnIP, ja4)
	before.Add(other, ja4)
	if err := before.AddManualWithScope(t.Context(), "203.0.113.10", "", ban.ScopeIPOnly, "by hand", "op", "", 0); err != nil {
		t.Fatal(err)
	}

	first := func() string {
		t.Helper()
		m := startBans(conn, s)
		defer m.Close()
		b, err := os.ReadFile(s.Nginx.Honeypot.BanFilePath)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	got := first()
	if strings.Contains(got, cdnIP) {
		t.Errorf("the first file bans the CDN's address:\n%s", got)
	}
	if !strings.Contains(got, other+"|"+ja4) {
		t.Errorf("the first file has no ban on another address:\n%s", got)
	}
	if !strings.Contains(got, "203.0.113.10||manual|captcha_only") {
		t.Errorf("the operator's ban does not carry the default action of the settings:\n%s", got)
	}

	// The operator has it that a CDN's address is banned like any other.
	s.Nginx.CDNEgressBan = true
	if got := first(); !strings.Contains(got, cdnIP+"|"+ja4) {
		t.Errorf("with bans on CDN addresses switched on, the file has none on it:\n%s", got)
	}
}
