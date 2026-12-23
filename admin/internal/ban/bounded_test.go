package ban

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// liveRows counts the live rows of the table, the automatic ones apart.
func liveRows(t *testing.T, mgr *Manager) (all, auto int) {
	t.Helper()
	now := time.Now().Unix()
	if err := mgr.DB.QueryRow(`SELECT COUNT(*) FROM unmask_ban WHERE expires_at = 0 OR expires_at > ?`, now).Scan(&all); err != nil {
		t.Fatal(err)
	}
	if err := mgr.DB.QueryRow(`SELECT COUNT(*) FROM unmask_ban WHERE (expires_at = 0 OR expires_at > ?)
		AND COALESCE(banned_by,'') = '' AND source <> 'manual'`, now).Scan(&auto); err != nil {
		t.Fatal(err)
	}
	return all, auto
}

func fingerprintN(i int) string { return fmt.Sprintf("t13d1516h2_8daaf6152771_%012d", i) }

// A client with an address-wide ban adds no row however many fingerprints
// it shows, in either spelling of its address, from the trap or the pass
// budget: each is a repeated trip.
func TestCoveredAddressAddsNoRows(t *testing.T) {
	_, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	const ip = "203.0.113.50"
	mgr.AddAuto(ctx, ip, "", ScopeIPOnly, SourceRateLimitAbuse, "pass budget", "deny", 3600)
	before, _ := liveRows(t, mgr)
	trips := mgr.RepeatedTrips()
	const n = 30
	for i := 0; i < n; i++ {
		addr := ip
		if i%2 == 1 {
			addr = "::ffff:" + ip
		}
		mgr.AddWithSourceAction(ctx, addr, fingerprintN(i), SourceHoneypot, "trap", "", "")
	}
	mgr.AddAuto(ctx, ip, fingerprintN(n), ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "captcha_only", 3600)
	if after, _ := liveRows(t, mgr); after != before {
		t.Errorf("rows: %d after %d covered bans, want %d", after, n+1, before)
	}
	if got := mgr.RepeatedTrips() - trips; got != n+1 {
		t.Errorf("RepeatedTrips moved by %d, want %d", got, n+1)
	}
	if _, _, b := mgr.IsBannedActionSource(ctx, ip, fingerprintN(99)); !b {
		t.Error("the address-wide ban does not hold")
	}
}

// Under a /64 ban, further addresses of the /64 add no row, with or without
// a fingerprint; under an operator's IPv4 prefix, neither does an address in
// it, in either spelling, and the operator's row is untouched.
func TestCoveredPrefixAddsNoRows(t *testing.T) {
	_, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	mgr.AddAutoNet(ctx, "2001:db8:7:8::1", fingerprintN(0), ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "captcha_only", 3600)
	if err := mgr.AddManualWithScope(ctx, "198.51.100.0/24", "", ScopeIPOnly, "by hand", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	before, _ := liveRows(t, mgr)
	for i := 1; i <= 20; i++ {
		mgr.AddWithSourceAction(ctx, fmt.Sprintf("2001:db8:7:8::%x", i+1), fingerprintN(i), SourceHoneypot, "trap", "", "")
		mgr.AddWithSourceAction(ctx, fmt.Sprintf("2001:db8:7:8:%x::", i), "", SourceHoneypot, "trap", "", "")
		mgr.AddWithSourceAction(ctx, fmt.Sprintf("198.51.100.%d", i), fingerprintN(i), SourceHoneypot, "trap", "", "")
		mgr.AddAuto(ctx, fmt.Sprintf("::ffff:198.51.100.%d", 100+i), fingerprintN(i), ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "deny", 3600)
	}
	if after, _ := liveRows(t, mgr); after != before {
		t.Errorf("rows: %d after 80 covered bans, want %d", after, before)
	}
	if r := readBanRow(t, mgr, "198.51.100.0/24", "", ScopeIPOnly); r != (banRow{source: SourceManual, action: "deny", bannedBy: "op", reason: "by hand"}) {
		t.Errorf("the operator's prefix row became %+v", r)
	}
}

// The covering row is refreshed at most once a refresh interval: its end
// moves on, and the trip's reason comes with it when the action is the
// same.  Within the interval only a stricter action is written.  An
// operator's covering row is never changed.
func TestCoveringRowRefreshedOnceAnInterval(t *testing.T) {
	d, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	const ip = "203.0.113.51"
	mgr.AddAuto(ctx, ip, "", ScopeIPOnly, SourceHoneypot, "first", "captcha_only", 3600)
	mgr.AddWithSourceAction(ctx, ip, fingerprintN(1), SourceHoneypot, "trip 1", "", "captcha_only")
	if r := readBanRow(t, mgr, ip, "", ScopeIPOnly); r.reason != "first" {
		t.Errorf("a trip within the interval rewrote the covering row: %+v", r)
	}
	// An interval later (the row's start and end both as much older).
	age := int64(mgr.refreshInterval()/time.Second) + 1
	if _, err := d.Exec(`UPDATE unmask_ban SET banned_at = banned_at - ?, expires_at = expires_at - ? WHERE ip = ?`, age, age, ip); err != nil {
		t.Fatal(err)
	}
	mgr.reloadMirror()
	old := readBanRow(t, mgr, ip, "", ScopeIPOnly).expiresAt
	mgr.AddWithSourceAction(ctx, ip, fingerprintN(2), SourceHoneypot, "trip 2", "", "captcha_only")
	mgr.AddWithSourceAction(ctx, ip, fingerprintN(3), SourceHoneypot, "trip 3", "", "captcha_only")
	r := readBanRow(t, mgr, ip, "", ScopeIPOnly)
	if r.reason != "trip 2" || r.expiresAt <= old {
		t.Errorf("after an interval: %+v, want trip 2's refresh (end past %d) and no other", r, old)
	}
	// A stricter action is raised at once.
	mgr.AddWithSourceAction(ctx, ip, fingerprintN(4), SourceHoneypot, "trip 4", "", "deny")
	if r := readBanRow(t, mgr, ip, "", ScopeIPOnly); r.action != "deny" || r.reason != "trip 4" {
		t.Errorf("a stricter trip within the interval: %+v, want deny", r)
	}
	if all, _ := liveRows(t, mgr); all != 1 {
		t.Errorf("%d rows, want the covering row alone", all)
	}

	// An operator's covering row: never written.
	const ip2 = "203.0.113.52"
	if err := mgr.AddManualWithScope(ctx, ip2, "", ScopeIPOnly, "by hand", "op", "pow_only", 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		mgr.AddWithSourceAction(ctx, ip2, fingerprintN(i), SourceHoneypot, "trap", "", "deny")
	}
	if r := readBanRow(t, mgr, ip2, "", ScopeIPOnly); r != (banRow{source: SourceManual, action: "pow_only", bannedBy: "op", reason: "by hand"}) {
		t.Errorf("the operator's covering row became %+v", r)
	}
}

// fileLines counts the ban file's lines from a source, and reports whether
// it carries line.
func fileLines(t *testing.T, banFile, source string) int {
	t.Helper()
	buf, _ := os.ReadFile(banFile)
	n := 0
	for _, l := range strings.Split(string(buf), "\n") {
		if strings.HasSuffix(l, "|"+source+"|captcha_only") || strings.HasSuffix(l, "|"+source+"|deny") {
			n++
		}
	}
	return n
}

// At the cap the automatic bans that end soonest are dropped to make room,
// in a batch, from the table, the mirror and the file; the newest ban is
// placed, and no operator's row goes, whatever the count.
func TestAutomaticBansAreCapped(t *testing.T) {
	defer func(a, p int) { autoBansMax, autoPrefixMax = a, p }(autoBansMax, autoPrefixMax)
	autoBansMax = 40
	_, mgr, banFile := openMirrorTest(t)
	ctx := context.Background()
	const manual = 5
	for i := 0; i < manual; i++ {
		if err := mgr.AddManualWithScope(ctx, fmt.Sprintf("192.0.2.%d", i), "", ScopeIPOnly, "by hand", "op", "deny", 0); err != nil {
			t.Fatal(err)
		}
	}
	const n = 100
	for i := 0; i < n; i++ {
		// Ends one second later each: the order they end in is the order placed.
		mgr.AddAuto(ctx, fmt.Sprintf("203.0.113.%d", i), fingerprintN(i), ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "captcha_only", int64(1000+i))
	}
	mgr.settle()
	all, auto := liveRows(t, mgr)
	if auto > autoBansMax || all-auto != manual {
		t.Errorf("rows: %d automatic (cap %d), %d manual (want %d)", auto, autoBansMax, all-auto, manual)
	}
	if got := mgr.MirrorSize() - manual; got > autoBansMax {
		t.Errorf("the mirror holds %d automatic bans, cap %d", got, autoBansMax)
	}
	if got := fileLines(t, banFile, SourceRateLimitAbuse); got != auto {
		t.Errorf("the file carries %d automatic lines, the table %d", got, auto)
	}
	if got := fileLines(t, banFile, SourceManual); got != manual {
		t.Errorf("the file carries %d manual lines, want %d", got, manual)
	}
	// The ones left are the latest to end: the last placed, contiguous.
	for i := n - auto; i < n; i++ {
		if _, _, b := mgr.IsBannedActionSource(ctx, fmt.Sprintf("203.0.113.%d", i), fingerprintN(i)); !b {
			t.Errorf("ban %d of the %d latest to end was dropped", i, auto)
		}
	}
	if got := mgr.AutoBansDropped(); got != uint64(n-auto) {
		t.Errorf("AutoBansDropped = %d, want %d", got, n-auto)
	}
}

// The prefix rows have a cap of their own, dropped the same way.
func TestAutomaticPrefixBansAreCapped(t *testing.T) {
	defer func(a, p int) { autoBansMax, autoPrefixMax = a, p }(autoBansMax, autoPrefixMax)
	autoPrefixMax = 10
	_, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	if err := mgr.AddManualWithScope(ctx, "2001:db8:ff::/48", "", ScopeIPOnly, "by hand", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	const n = 30
	for i := 0; i < n; i++ {
		mgr.AddAutoNet(ctx, fmt.Sprintf("2001:db8:%x:1::1", i), fingerprintN(i), ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "captcha_only", int64(1000+i))
	}
	all, auto := liveRows(t, mgr)
	if auto > autoPrefixMax || all-auto != 1 {
		t.Errorf("rows: %d automatic prefixes (cap %d), %d manual (want 1)", auto, autoPrefixMax, all-auto)
	}
	for i := n - auto; i < n; i++ {
		if _, _, b := mgr.IsBannedActionSource(ctx, fmt.Sprintf("2001:db8:%x:1::9", i), ""); !b {
			t.Errorf("/64 %d of the %d latest to end was dropped", i, auto)
		}
	}
	if got := mgr.AutoBansDropped(); got != uint64(n-auto) {
		t.Errorf("AutoBansDropped = %d, want %d", got, n-auto)
	}
}

// The prefixes are longest first after a load and after a single ban; the
// /64 escalation still counts three live automatic addresses, not one that
// was lifted or has run out.
func TestPrefixOrderAndThe64AcrossChanges(t *testing.T) {
	d, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	for _, p := range []string{"198.51.100.0/24", "10.0.0.0/8", "2001:db8:1::/48", "203.0.113.0/28", "2001:db8:2:3::/64", "172.16.0.0/16"} {
		if _, err := d.Exec(`INSERT INTO unmask_ban (ip, ja4, source, reason, banned_at, expires_at, banned_by, action, scope)
			VALUES (?, '', 'manual', '', ?, 0, 'op', 'deny', 'ip_only')`, p, time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
	}
	ordered := func(when string, want int) {
		t.Helper()
		mgr.mirrorMu.RLock()
		defer mgr.mirrorMu.RUnlock()
		ps := mgr.mirror.prefix
		if len(ps) != want {
			t.Errorf("%s: %d prefixes, want %d", when, len(ps), want)
		}
		for i := 1; i < len(ps); i++ {
			if ps[i-1].prefix.Bits() < ps[i].prefix.Bits() {
				t.Errorf("%s: %s before %s", when, ps[i-1].prefix, ps[i].prefix)
			}
		}
	}
	mgr.reloadMirror()
	ordered("after a load", 6)
	if err := mgr.AddManualWithScope(ctx, "192.0.2.0/26", "", ScopeIPOnly, "by hand", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	ordered("after a single ban", 7)

	trip := func(ip string) { mgr.AddWithSourceAction(ctx, ip, fingerprintN(7), SourceHoneypot, "trap", "", "") }
	banned64 := func(p string) bool { _, _, b := mgr.IsBannedActionSource(ctx, p+"ffff", fingerprintN(8)); return b }

	// Lifted: the address no longer counts.
	trip("2001:db8:a:1::1")
	trip("2001:db8:a:1::2")
	var id int64
	if err := d.QueryRow(`SELECT id FROM unmask_ban WHERE ip = '2001:db8:a:1::1'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Remove(ctx, id); err != nil {
		t.Fatal(err)
	}
	trip("2001:db8:a:1::3")
	if banned64("2001:db8:a:1::") {
		t.Error("the /64 was banned with one of its three addresses lifted")
	}
	trip("2001:db8:a:1::4")
	if !banned64("2001:db8:a:1::") {
		t.Error("the /64 was not banned at three live addresses")
	}

	// Run out: likewise.
	trip("2001:db8:b:1::1")
	trip("2001:db8:b:1::2")
	mgr.mirrorMu.Lock()
	for i := range mgr.mirror.tuple["2001:db8:b:1::1|"+fingerprintN(7)] {
		mgr.mirror.tuple["2001:db8:b:1::1|"+fingerprintN(7)][i].expiresAt = time.Now().Unix() - 1
	}
	for i := range mgr.mirror.byIP["2001:db8:b:1::1"] {
		mgr.mirror.byIP["2001:db8:b:1::1"][i].expiresAt = time.Now().Unix() - 1
	}
	mgr.mirrorMu.Unlock()
	trip("2001:db8:b:1::3")
	if banned64("2001:db8:b:1::") {
		t.Error("the /64 was banned with one of its three addresses run out")
	}
	trip("2001:db8:b:1::4")
	if !banned64("2001:db8:b:1::") {
		t.Error("the /64 was not banned at three live addresses")
	}
}

// A client under a short automatic ban that covers it -- a rule's ten minutes
// on its address, or on the /64 of an IPv6 client -- and then in a trap: the
// trap's day was dropped, and the client was free after ten minutes.  The trap's
// ban has a row of its own, on the client that tripped it, and refuses it while
// the rule's does; the rest of the address is free after the ten minutes.
func TestATrapUnderAShortBanRunsItsLength(t *testing.T) {
	const day = 24 * time.Hour
	fp, other := fingerprintN(0), fingerprintN(99)
	for name, holds := range map[string][2]bool{ // of the rule's ban, and of the trap's
		"as the database takes writes": {}, "the trap's through a hold": {false, true}, "both through a hold": {true, true},
	} {
		for ip, rule := range map[string]string{"203.0.113.60": "203.0.113.60", "2001:db8:1:2::5": "2001:db8:1:2::/64"} {
			t.Run(name+" "+ip, func(t *testing.T) {
				d, _, _ := openMirrorTest(t)
				mgr := New(d, t.TempDir()+"/ban.list", day)
				var announced []string
				mgr.OnCreated = func(ip, ja4, source, _, _ string) { announced = append(announced, source+" "+ip+" "+ja4) }
				ctx := context.Background()
				d.HoldWrites(holds[0])
				mgr.AddAutoNet(ctx, ip, "", ScopeIPOnly, "probe_4xx", "10 pages not found", "deny", 600)
				d.HoldWrites(holds[1])
				for i := 0; i < 20; i++ {
					mgr.AddWithSourceAction(ctx, ip, fp, SourceHoneypot, fmt.Sprintf("trap %d", i), "", "pow_then_captcha")
				}
				now := time.Now().Unix()
				if action, _, banned := mgr.IsBannedActionSource(ctx, ip, fp); !banned || action != "deny" {
					t.Errorf("under the rule's 403 the trap's client gets %q", action)
				}
				d.HoldWrites(false)
				mgr.writeHeld()
				if r := readBanRow(t, mgr, rule, "", ScopeIPOnly); r.source != "probe_4xx" || r.expiresAt > now+600 {
					t.Errorf("the rule's ban became %+v", r)
				}
				// The first trip's, so none of the others wrote.
				if r := readBanRow(t, mgr, ip, fp, ScopeIPJA4); r.source != SourceHoneypot || r.reason != "trap 0" || r.expiresAt < now+int64(day/time.Second)-60 {
					t.Errorf("the trap's ban: %+v, want the first trip's, for a day", r)
				}
				if want := []string{"probe_4xx " + rule + " ", "honeypot " + ip + " " + fp}; !slices.Equal(announced, want) {
					t.Errorf("announced %q, want %q", announced, want)
				}

				// Ten minutes later.
				if _, err := d.Exec(`UPDATE unmask_ban SET banned_at = banned_at - 601, expires_at = expires_at - 601`); err != nil {
					t.Fatal(err)
				}
				mgr.reloadMirror()
				if _, _, banned := mgr.IsBannedActionSource(ctx, ip, fp); !banned {
					t.Error("the trap's client is free when the rule's ten minutes are over")
				}
				if _, _, banned := mgr.IsBannedActionSource(ctx, ip, other); banned {
					t.Error("the address is banned for the trap's day, whoever comes from it")
				}
			})
		}
	}
}

// The rows a trap adds under a shorter ban stay few: the third fingerprint of an
// address, and the third address of a /64, widen the ban as they do without one,
// for the trap's day, and the wider row covers the rest.  A ban that asks more
// than the trap's stays as it was placed: neither its 403 nor the day is for
// everybody on the address.  It covers the rest itself, and the first trap after
// it widens the ban.
func TestTrapsUnderAShortBanWidenAsEver(t *testing.T) {
	const day = 24 * time.Hour
	fp := func(int) string { return fingerprintN(0) }
	at := func(ip string) func(int) string { return func(int) string { return ip } }
	for _, c := range []struct {
		what, rule string
		ip, ja4    func(int) string
	}{
		{"fingerprints of an address", "203.0.113.60", at("203.0.113.60"), fingerprintN},
		{"addresses of a /64", "2001:db8:1:2::/64", func(i int) string { return fmt.Sprintf("2001:db8:1:2::%x", i+1) }, fp},
	} {
		for _, rule := range []struct {
			action  string
			seconds int64
			widens  bool
		}{
			{"captcha_only", 600, true},
			{"pow_only", 600, true},
			// By less than what a repeated trip moves an end by.
			{"captcha_only", int64(day/time.Second) - 900, true},
			{"deny", 600, false},
		} {
			d, _, _ := openMirrorTest(t)
			mgr := New(d, t.TempDir()+"/ban.list", day)
			ctx := context.Background()
			what := fmt.Sprintf("%s under %s for %d seconds", c.what, rule.action, rule.seconds)
			trap := func(i int) {
				mgr.AddWithSourceAction(ctx, c.ip(i), c.ja4(i), SourceHoneypot, "trap", "", "captcha_only")
			}
			trapsOwn := func(r banRow) bool {
				return r.source == SourceHoneypot && r.action == "captcha_only" && r.expiresAt > time.Now().Unix()+int64(day/time.Second)-60
			}
			mgr.AddAutoNet(ctx, c.ip(0), "", ScopeIPOnly, "probe_4xx", "10 pages not found", rule.action, rule.seconds)
			before := readBanRow(t, mgr, c.rule, "", ScopeIPOnly)
			for i := 0; i < 20; i++ {
				trap(i)
				r := readBanRow(t, mgr, c.rule, "", ScopeIPOnly)
				if rule.widens && i >= 2 {
					if !trapsOwn(r) {
						t.Errorf("%s: after %d the ban on %s is %+v, want the trap's", what, i+1, c.rule, r)
					}
				} else if r != before {
					t.Errorf("%s: after %d the ban on %s is %+v, want it as it was placed", what, i+1, c.rule, r)
				}
				if action, _, banned := mgr.IsBannedActionSource(ctx, c.ip(i), c.ja4(i)); !banned || (!rule.widens && action != "deny") {
					t.Errorf("%s: the client of trip %d gets %q", what, i+1, action)
				}
			}
			if all, _ := liveRows(t, mgr); all != 4 {
				t.Errorf("%s: %d rows, want the wide one and three", what, all)
			}
			if rule.widens {
				continue
			}
			if _, err := d.Exec(`UPDATE unmask_ban SET banned_at = banned_at - 601, expires_at = expires_at - 601`); err != nil {
				t.Fatal(err)
			}
			mgr.reloadMirror()
			if _, _, banned := mgr.IsBannedActionSource(ctx, c.ip(20), c.ja4(20)); banned {
				t.Errorf("%s: a client that no trap saw is banned after the rule's time", what)
			}
			trap(21)
			if r := readBanRow(t, mgr, c.rule, "", ScopeIPOnly); !trapsOwn(r) {
				t.Errorf("%s: the first trap after it left %+v on %s, want the trap's", what, r, c.rule)
			}
		}
	}
}

// Under a stricter, shorter ban on its /64 an address gets three rows, and its own
// ban once that is over: with the trap's action, not the rule's.
func TestAnAddressWidensAfterAStricterBanOnIts64(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	mgr := New(d, t.TempDir()+"/ban.list", 24*time.Hour)
	ctx := context.Background()
	const ip = "2001:db8:1:2::5"
	trap := func(i int) {
		mgr.AddWithSourceAction(ctx, ip, fingerprintN(i), SourceHoneypot, "trap", "", "captcha_only")
	}
	mgr.AddAutoNet(ctx, ip, "", ScopeIPOnly, "probe_4xx", "10 pages not found", "deny", 600)
	for i := 0; i < 20; i++ {
		trap(i)
	}
	if action, source, _ := mgr.IsBannedActionSource(ctx, ip, fingerprintN(99)); action != "deny" || source != "probe_4xx" {
		t.Errorf("a new fingerprint of the address gets %q by %q, want the /64's 403", action, source)
	}
	if all, _ := liveRows(t, mgr); all != 4 {
		t.Errorf("%d rows, want the /64's and three fingerprints'", all)
	}
	if _, err := d.Exec(`UPDATE unmask_ban SET banned_at = banned_at - 601, expires_at = expires_at - 601`); err != nil {
		t.Fatal(err)
	}
	mgr.reloadMirror()
	trap(20)
	if action, source, _ := mgr.IsBannedActionSource(ctx, ip, fingerprintN(99)); action != "captcha_only" || source != SourceHoneypot {
		t.Errorf("after it a new fingerprint of the address gets %q by %q, want the trap's CAPTCHA", action, source)
	}
}

// The rule's own bans on the clients of an address end with the one they made of
// them, and are not among those a trap's ban waits behind.
func TestATrapUnderARulesWidenedBanRunsItsLength(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	mgr := New(d, t.TempDir()+"/ban.list", 24*time.Hour)
	ctx := context.Background()
	const ip = "203.0.113.60"
	for i := 0; i < 3; i++ {
		mgr.AddAutoNet(ctx, ip, fingerprintN(i), ScopeIPJA4, "probe_4xx", "10 pages not found", "deny", 600)
	}
	if r := readBanRow(t, mgr, ip, "", ScopeIPOnly); r.source != "probe_4xx" || r.action != "deny" {
		t.Fatalf("the ban on the address is %+v", r)
	}
	mgr.AddWithSourceAction(ctx, ip, fingerprintN(3), SourceHoneypot, "trap", "", "captcha_only")
	if r := readBanRow(t, mgr, ip, fingerprintN(3), ScopeIPJA4); r.source != SourceHoneypot || r.expiresAt < time.Now().Unix()+86400-60 {
		t.Errorf("the trap's ban is %+v, want a day", r)
	}
}

// However long the stricter ban runs, the clients under it get a few rows a day:
// the count asked who had been banned within the day before its end, and with two
// days left that was nobody.
func TestALongStricterBanKeepsTheRowsFew(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	mgr := New(d, t.TempDir()+"/ban.list", 7*24*time.Hour)
	ctx := context.Background()
	for _, c := range []struct {
		on     string
		client func(i int) (ip, ja4 string)
	}{
		{"203.0.113.60", func(i int) (string, string) { return "203.0.113.60", fingerprintN(i) }},
		{"2001:db8:1:2::1", func(i int) (string, string) { return fmt.Sprintf("2001:db8:1:2::%x", i+1), fingerprintN(0) }},
	} {
		before, _ := liveRows(t, mgr)
		mgr.AddAutoNet(ctx, c.on, "", ScopeIPOnly, "probe_4xx", "10 pages not found", "deny", 2*86400)
		for i := 0; i < 20; i++ {
			ip, ja4 := c.client(i)
			mgr.AddWithSourceAction(ctx, ip, ja4, SourceHoneypot, "trap", "", "captcha_only")
		}
		if all, _ := liveRows(t, mgr); all-before != 4 {
			t.Errorf("%s: %d rows, want the rule's and three clients'", c.on, all-before)
		}
	}
}

// Of the wider bans on a client the nearest counts, as it does for the checks:
// one on the /64 that waits for the end of a hold is not what a client of an
// address with a longer ban of its own gets, and is none of the client's.
func TestTheNearestBanCovers(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	mgr := New(d, t.TempDir()+"/ban.list", 24*time.Hour)
	ctx := context.Background()
	trap := func(ip string, i int) {
		mgr.AddWithSourceAction(ctx, ip, fingerprintN(i), SourceHoneypot, "trap", "", "captcha_only")
	}
	for i := 0; i < 3; i++ {
		trap("2001:db8:1:2::5", i)
	}
	d.HoldWrites(true)
	mgr.AddAutoNet(ctx, "2001:db8:1:2::6", "", ScopeIPOnly, "probe_4xx", "10 pages not found", "pow_only", 600)
	trap("2001:db8:1:2::5", 4)
	if action, _, _ := mgr.IsBannedActionSource(ctx, "2001:db8:1:2::9", fingerprintN(9)); action != "pow_only" {
		t.Errorf("another address of the /64 gets %q, want the rule's pow_only", action)
	}
	if action, _, _ := mgr.IsBannedActionSource(ctx, "2001:db8:1:2::5", fingerprintN(9)); action != "captcha_only" {
		t.Errorf("the address gets %q, want its own ban's", action)
	}
	d.HoldWrites(false)
}

// A ban kept through a hold is announced when it is written, also where another
// client made it stricter meanwhile.
func TestAKeptBanMadeStricterIsAnnounced(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	mgr := New(d, t.TempDir()+"/ban.list", 24*time.Hour)
	ctx := context.Background()
	var said []string
	mgr.OnCreated = func(ip, ja4, source, _, _ string) { said = append(said, ip+" "+ja4+" "+source) }
	d.HoldWrites(true)
	mgr.AddAutoNet(ctx, "203.0.113.60", "", ScopeIPOnly, "probe_4xx", "10 pages not found", "pow_only", 86400)
	mgr.AddWithSourceAction(ctx, "203.0.113.60", fingerprintN(0), SourceHoneypot, "trap", "", "deny")
	d.HoldWrites(false)
	mgr.writeHeld()
	if want := []string{"203.0.113.60  " + SourceHoneypot}; !slices.Equal(said, want) {
		t.Errorf("announced: %q, want %q", said, want)
	}
}

// Both spellings of an address are one client: a trap's CAPTCHA on the one is no
// way out of a 403 on the other.
func TestAMilderBanOnTheOtherSpelling(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	mgr := New(d, t.TempDir()+"/ban.list", 24*time.Hour)
	ctx := context.Background()
	mgr.AddAuto(ctx, "::ffff:203.0.113.60", fingerprintN(0), ScopeIPJA4, "probe_4xx", "10 pages not found", "deny", 600)
	mgr.AddWithSourceAction(ctx, "203.0.113.60", fingerprintN(0), SourceHoneypot, "trap", "", "captcha_only")
	for _, ip := range []string{"203.0.113.60", "::ffff:203.0.113.60"} {
		if action, _, _ := mgr.IsBannedActionSource(ctx, ip, fingerprintN(0)); action != "deny" {
			t.Errorf("%s gets %q, want the 403", ip, action)
		}
	}
	// An operator's ban is in force before both as it is, and says nothing of what
	// the trap's asks for once it is over.
	if err := mgr.AddManualWithScope(ctx, "::ffff:203.0.113.61", fingerprintN(0), ScopeIPJA4, "", "op", "deny", 3600); err != nil {
		t.Fatal(err)
	}
	mgr.AddWithSourceAction(ctx, "203.0.113.61", fingerprintN(0), SourceHoneypot, "trap", "", "captcha_only")
	if r := readBanRow(t, mgr, "203.0.113.61", fingerprintN(0), ScopeIPJA4); r.action != "captcha_only" {
		t.Errorf("the trap's ban beside an operator's on the other spelling asks for %q, want its CAPTCHA", r.action)
	}
	if action, _, _ := mgr.IsBannedActionSource(ctx, "203.0.113.61", fingerprintN(0)); action != "deny" {
		t.Errorf("the client gets %q while the operator's ban runs, want the 403", action)
	}
}

// A ban kept through a hold stands for the row it is to refresh.  A rule's 403 on
// an address, refreshed during a hold with an hour and a half to go, was a day's
// again for the next trap, because its row had been placed for a day.
func TestAKeptBanStandsForItsRow(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	mgr := New(d, t.TempDir()+"/ban.list", 24*time.Hour)
	ctx := context.Background()
	const ip = "203.0.113.60"
	mgr.AddAuto(ctx, ip, "", ScopeIPOnly, SourceRateLimitAbuse, "budget", "deny", 86400)
	if _, err := d.Exec(`UPDATE unmask_ban SET banned_at = banned_at - 85000, expires_at = expires_at - 85000`); err != nil {
		t.Fatal(err)
	}
	mgr.reloadMirror()
	d.HoldWrites(true)
	mgr.AddAutoNet(ctx, ip, fingerprintN(0), ScopeIPJA4, "probe_4xx", "10 pages not found", "deny", 5400)
	mgr.AddWithSourceAction(ctx, ip, fingerprintN(1), SourceHoneypot, "trap", "", "captcha_only")
	now := time.Now().Unix()
	if b, ok := mgr.onKey(ip, "", ScopeIPOnly, now); !ok || b.e.expiresAt > now+5400 {
		t.Errorf("the ban on the address: %t, for %d more seconds, want the rule's 5400", ok, b.e.expiresAt-now)
	}
	if b, ok := mgr.onKey(ip, fingerprintN(1), ScopeIPJA4, now); !ok || b.e.expiresAt < now+86400-60 {
		t.Errorf("the trap's ban on its client: %t, for %d more seconds, want a day", ok, b.e.expiresAt-now)
	}
	d.HoldWrites(false)
}
