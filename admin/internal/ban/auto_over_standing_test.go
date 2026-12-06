package ban

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// banRow is the row on a key as the table holds it.
type banRow struct {
	source, action, bannedBy, reason string
	expiresAt                        int64
}

func readBanRow(t *testing.T, mgr *Manager, ip, ja4, scope string) banRow {
	t.Helper()
	var r banRow
	if err := mgr.DB.QueryRow(`SELECT source, action, COALESCE(banned_by,''), COALESCE(reason,''), expires_at FROM unmask_ban
		WHERE ip = ? AND ja4 = ? AND scope = ?`, ip, ja4, scope).Scan(&r.source, &r.action, &r.bannedBy, &r.reason, &r.expiresAt); err != nil {
		t.Fatalf("the row on (%s, %s, %s): %v", ip, ja4, scope, err)
	}
	return r
}

// An operator's ban is not rewritten by an automatic ban on its key: not by
// a trap's, with or without a fingerprint, and not by the pass budget's.
// The row, the checks and the ban file keep the operator's source, action
// and end, nothing is announced, and the file is not written again.
func TestAutomaticBanLeavesAnOperatorsBanAlone(t *testing.T) {
	cases := []struct {
		name, ja4, scope, line string
	}{
		{"address and fingerprint", "t13d1516h2_8daaf6152771_02713d6af862", ScopeIPJA4, "203.0.113.40|t13d1516h2_8daaf6152771_02713d6af862|manual|deny\n"},
		{"address alone", "", ScopeIPOnly, "203.0.113.40||manual|deny\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, mgr, banFile := openMirrorTest(t)
			ctx := context.Background()
			const ip = "203.0.113.40"
			if err := mgr.AddManualWithScope(ctx, ip, c.ja4, c.scope, "by hand", "op", "deny", 0); err != nil {
				t.Fatal(err)
			}
			mgr.settle()
			flushes := mgr.flushCount()
			announced := 0
			mgr.OnCreated = func(ip, ja4, source, reason, bannedBy string) { announced++ }

			mgr.AddWithSourceAction(ctx, ip, c.ja4, SourceHoneypot, "trap", "", "pow_then_captcha")
			mgr.AddAuto(ctx, ip, c.ja4, c.scope, SourceRateLimitAbuse, "pass budget", "captcha_only", 3600)
			if n := mgr.flushCount(); n != flushes {
				t.Errorf("the file was written %d more times", n-flushes)
			}

			r := readBanRow(t, mgr, ip, c.ja4, c.scope)
			if r != (banRow{source: SourceManual, action: "deny", bannedBy: "op", reason: "by hand", expiresAt: 0}) {
				t.Errorf("the operator's row became %+v", r)
			}
			action, source, banned := mgr.IsBannedActionSource(ctx, ip, c.ja4)
			if !banned || source != SourceManual || action != "deny" {
				t.Errorf("the check answers banned=%v source=%q action=%q, want the operator's deny", banned, source, action)
			}
			buf, _ := os.ReadFile(banFile)
			if !strings.Contains(string(buf), c.line) || strings.Contains(string(buf), "|"+SourceHoneypot+"|") {
				t.Errorf("the ban file lost the operator's line %q:\n%s", c.line, buf)
			}
			if announced != 0 {
				t.Errorf("%d automatic bans announced over the operator's", announced)
			}
			if n := mgr.OperatorBansKept(); n != 2 {
				t.Errorf("OperatorBansKept = %d, want 2", n)
			}
		})
	}
}

// The statement leaves an operator's row alone by itself: a row the mirror
// has not read yet (placed from another daemon on the same database, or a
// moment ago) is not rewritten either.  One that has run out is replaced.
func TestAutomaticWriteSkipsAnOperatorsRowTheMirrorMissed(t *testing.T) {
	d, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	mgr.ensureMirror()
	const ip, ja4 = "203.0.113.41", "t13d1516h2_8daaf6152771_02713d6af862"
	now := time.Now().Unix()
	if _, err := d.Exec(`INSERT INTO unmask_ban (ip, ja4, source, reason, banned_at, expires_at, banned_by, action, scope)
		VALUES (?, ?, 'manual', 'by hand', ?, 0, 'op', 'deny', 'ip_ja4')`, ip, ja4, now); err != nil {
		t.Fatal(err)
	}
	mgr.AddWithSourceAction(ctx, ip, ja4, SourceHoneypot, "trap", "", "")
	if r := readBanRow(t, mgr, ip, ja4, ScopeIPJA4); r.source != SourceManual || r.bannedBy != "op" || r.expiresAt != 0 || r.action != "deny" {
		t.Errorf("the operator's row became %+v", r)
	}
	if n := mgr.OperatorBansKept(); n != 1 {
		t.Errorf("OperatorBansKept = %d, want 1", n)
	}
	// Run out: the automatic ban takes the key, as before.
	if _, err := d.Exec(`UPDATE unmask_ban SET expires_at = ? WHERE ip = ?`, now-10, ip); err != nil {
		t.Fatal(err)
	}
	mgr.reloadMirror()
	mgr.AddWithSourceAction(ctx, ip, ja4, SourceHoneypot, "trap", "", "")
	if r := readBanRow(t, mgr, ip, ja4, ScopeIPJA4); r.source != SourceHoneypot || r.bannedBy != "" || r.expiresAt <= now {
		t.Errorf("an operator's ban that had run out was not replaced: %+v", r)
	}
}

// Between automatic bans the stricter action and the later end stand: a
// short, milder ban from another source does not shorten or soften a long,
// strict one, and a longer, stricter one replaces a standing one.
func TestAutomaticBanKeepsTheLaterEndAndTheStricterAction(t *testing.T) {
	_, mgr, banFile := openMirrorTest(t) // the trap's bans last an hour
	ctx := context.Background()
	const ip, ja4 = "203.0.113.42", "t13d1516h2_8daaf6152771_02713d6af862"
	week := int64(7 * 24 * 3600)
	mgr.AddAuto(ctx, ip, ja4, ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "deny", week)
	before := readBanRow(t, mgr, ip, ja4, ScopeIPJA4)

	mgr.AddWithSourceAction(ctx, ip, ja4, SourceHoneypot, "trap", "", "captcha_only")
	r := readBanRow(t, mgr, ip, ja4, ScopeIPJA4)
	if r.expiresAt < before.expiresAt || r.action != "deny" || r.source != SourceRateLimitAbuse || r.reason != "pass budget" {
		t.Errorf("a shorter, milder ban rewrote the standing one: %+v, was %+v", r, before)
	}
	if action, source, _ := mgr.IsBannedActionSource(ctx, ip, ja4); action != "deny" || source != SourceRateLimitAbuse {
		t.Errorf("the check answers %q from %q, want the standing deny", action, source)
	}
	mgr.settle()
	if buf, _ := os.ReadFile(banFile); !strings.Contains(string(buf), ip+"|"+ja4+"|"+SourceRateLimitAbuse+"|deny\n") {
		t.Errorf("the ban file:\n%s", buf)
	}

	// Longer and stricter: it replaces the standing ban.
	const ip2 = "203.0.113.43"
	mgr.AddAuto(ctx, ip2, ja4, ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "captcha_only", 600)
	mgr.AddAuto(ctx, ip2, ja4, ScopeIPJA4, SourceHoneypot, "trap", "deny", week)
	r = readBanRow(t, mgr, ip2, ja4, ScopeIPJA4)
	if r.source != SourceHoneypot || r.action != "deny" || r.reason != "trap" || r.expiresAt < time.Now().Unix()+week-60 {
		t.Errorf("a longer, stricter ban did not replace the standing one: %+v", r)
	}

	// Stricter but shorter: the action is the new ban's, the end the old one's.
	const ip3 = "203.0.113.44"
	mgr.AddAuto(ctx, ip3, ja4, ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "pow_only", week)
	long := readBanRow(t, mgr, ip3, ja4, ScopeIPJA4).expiresAt
	mgr.AddAuto(ctx, ip3, ja4, ScopeIPJA4, SourceHoneypot, "trap", "pow_then_captcha", 600)
	r = readBanRow(t, mgr, ip3, ja4, ScopeIPJA4)
	if r.source != SourceHoneypot || r.action != "pow_then_captcha" || r.expiresAt < long {
		t.Errorf("stricter but shorter: %+v, want the trap's action and the end %d", r, long)
	}
}

// An operator's ban replaces an automatic one on its key, as it always has.
func TestOperatorBanReplacesAnAutomaticOne(t *testing.T) {
	_, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	const ip, ja4 = "203.0.113.45", "t13d1516h2_8daaf6152771_02713d6af862"
	mgr.AddAuto(ctx, ip, ja4, ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "deny", 7*24*3600)
	if err := mgr.AddManualWithScope(ctx, ip, ja4, ScopeIPJA4, "by hand", "op", "pow_only", 600); err != nil {
		t.Fatal(err)
	}
	r := readBanRow(t, mgr, ip, ja4, ScopeIPJA4)
	if r.source != SourceManual || r.bannedBy != "op" || r.action != "pow_only" || r.expiresAt > time.Now().Unix()+600 {
		t.Errorf("the operator's ban did not replace the automatic one: %+v", r)
	}
}
