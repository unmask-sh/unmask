package ban

import (
	"context"
	"os"
	"strings"
	"testing"
)

const keyJA4 = "t13d1516h2_8daaf6152771_02713d6af862"

// The BAN button of the "Let through" page places an address-wide ban with
// the row's fingerprint kept beside it (scope ip_only, ja4 filled).  An
// automatic address-wide ban has no fingerprint: another row of the table,
// the same line of the ban file.  The operator's holds, in the file and in
// the checks, whichever was there first; and with it lifted, or run out, the
// automatic one does.
func TestAnOperatorsAddressBanHoldsBesideAnAutomaticOne(t *testing.T) {
	ctx := context.Background()
	const ip = "203.0.113.80"
	for _, first := range []string{"the operator's", "the automatic one"} {
		t.Run(first+" first", func(t *testing.T) {
			_, mgr, banFile := openMirrorTest(t)
			operators := func() {
				t.Helper()
				if err := mgr.AddManualWithScope(ctx, ip, keyJA4, ScopeIPOnly, "let through: name", "op", "deny", 0); err != nil {
					t.Fatal(err)
				}
			}
			automatic := func() {
				mgr.AddAutoNet(ctx, ip, "", ScopeIPOnly, "probe_4xx", "10 pages not found", "captcha_only", 600)
			}
			if first == "the operator's" {
				operators()
				automatic()
			} else {
				automatic()
				operators()
			}
			mgr.settle()
			stands := func(line, action, source string) {
				t.Helper()
				buf, _ := os.ReadFile(banFile)
				if !strings.Contains(string(buf), line+"\n") || strings.Count(string(buf), ip+"|") != 1 {
					t.Errorf("the file does not have %q as the address's one line:\n%s", line, buf)
				}
				for _, ja4 := range []string{keyJA4, "t13d_another", ""} {
					if a, s, _ := mgr.IsBannedActionSource(ctx, ip, ja4); a != action || s != source {
						t.Errorf("the check with the fingerprint %q answers %q from %q, want %q from %q", ja4, a, s, action, source)
					}
				}
			}
			stands(ip+"||manual|deny", "deny", SourceManual)
			if first == "the operator's" {
				return // the automatic ban was not placed over it
			}
			for _, e := range mgr.Snapshot() {
				if e.BannedBy != "" {
					if _, err := mgr.Remove(ctx, e.ID); err != nil {
						t.Fatal(err)
					}
				}
			}
			mgr.settle()
			stands(ip+"||probe_4xx|captcha_only", "captcha_only", "probe_4xx")
		})
	}
}

// A ban placed on a client whose fingerprint is banned everywhere adds
// nothing where that ban asks as much; the more exact row is what nginx looks
// at first, so a trap's challenge there took the place of an operator's 403.
// A stricter one is placed, for its client: that is a trap's 403 for one
// address of a fingerprint that many share and that is only challenged.
func TestABanOnTheFingerprintIsNotWeakenedForItsClients(t *testing.T) {
	ctx := context.Background()
	_, mgr, _ := openMirrorTest(t)
	if err := mgr.AddManualWithScope(ctx, "", keyJA4, ScopeJA4Only, "a tool", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"203.0.113.91", "203.0.113.92", "203.0.113.93"} {
		mgr.AddWithSourceAction(ctx, ip, keyJA4, SourceHoneypot, "trap", "", "pow_then_captcha")
		if action, source, banned := mgr.IsBannedActionSource(ctx, ip, keyJA4); !banned || action != "deny" {
			t.Errorf("%s with the banned fingerprint: banned=%v action=%q from %q, want the operator's deny", ip, banned, action, source)
		}
	}
	if n := len(mgr.Snapshot()); n != 1 {
		t.Errorf("the list has %d rows, want the operator's one: it bans each of them already", n)
	}

	_, mild, _ := openMirrorTest(t)
	if err := mild.AddManualWithScope(ctx, "", keyJA4, ScopeJA4Only, "looked odd", "op", "pow_only", 0); err != nil {
		t.Fatal(err)
	}
	mild.AddWithSourceAction(ctx, "203.0.113.94", keyJA4, SourceHoneypot, "trap", "", "deny")
	if action, _, _ := mild.IsBannedActionSource(ctx, "203.0.113.94", keyJA4); action != "deny" {
		t.Errorf("the client that tripped the trap: %q, want the trap's deny", action)
	}
	if action, _, _ := mild.IsBannedActionSource(ctx, "203.0.113.95", keyJA4); action != "pow_only" {
		t.Errorf("another client of the fingerprint: %q, want the operator's pow_only", action)
	}
}

// Of the bans kept for the end of a schema update and the rows of the list,
// the checks answer the one the file gives nginx: the more exact key before
// the wider one, on one key an operator's before an automatic one, and an
// operator's new ban in place of the row it will replace.
func TestAKeptBanIsLookedUpWhereItsRowWillBe(t *testing.T) {
	ctx := context.Background()
	const ip = "203.0.113.96"
	d, mgr, banFile := openMirrorTest(t)
	add := func(ip, ja4, scope, action string) {
		t.Helper()
		if err := mgr.AddManualWithScope(ctx, ip, ja4, scope, "by hand", "op", action, 0); err != nil {
			t.Fatal(err)
		}
	}
	add(ip, keyJA4, ScopeIPJA4, "deny")
	add("203.0.113.97", keyJA4, ScopeIPJA4, "deny")
	d.HoldWrites(true)
	defer d.HoldWrites(false)
	mgr.AddAuto(ctx, ip, "", ScopeIPOnly, "probe_4xx", "10 pages not found", "captcha_only", 600)
	add("203.0.113.97", keyJA4, ScopeIPJA4, "pow_only") // the operator changed their mind
	if err := mgr.flush(); err != nil {
		t.Fatal(err)
	}
	buf, _ := os.ReadFile(banFile)
	for _, line := range []string{ip + "|" + keyJA4 + "|manual|deny", ip + "||probe_4xx|captcha_only", "203.0.113.97|" + keyJA4 + "|manual|pow_only"} {
		if !strings.Contains(string(buf), line+"\n") {
			t.Errorf("the file lacks %q:\n%s", line, buf)
		}
	}
	for _, c := range []struct{ ip, ja4, action string }{
		{ip, keyJA4, "deny"},                 // its own row, although the address's kept ban is newer
		{ip, "t13d_x", "captcha_only"},       // the address
		{"203.0.113.97", keyJA4, "pow_only"}, // the kept one, in the row's place
	} {
		if action, _, _ := mgr.IsBannedActionSource(ctx, c.ip, c.ja4); action != c.action {
			t.Errorf("the check on %s with %s answers %q, want %q", c.ip, c.ja4, action, c.action)
		}
	}
}
