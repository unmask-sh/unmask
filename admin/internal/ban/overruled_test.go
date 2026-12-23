package ban

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// inFile looks a client up in the ban file the way the module does: the
// address with the fingerprint, the fingerprint, the address, the longest
// prefix around it.  "source|action", or "" for not banned.
func inFile(t *testing.T, banFile, ip, ja4 string) string {
	t.Helper()
	buf, err := os.ReadFile(banFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]string{}
	bits, prefix := -1, ""
	for l := range strings.Lines(string(buf)) {
		f := strings.SplitN(strings.TrimSpace(l), "|", 3)
		if len(f) != 3 {
			continue
		}
		lines[f[0]+"|"+f[1]] = f[2]
		if p, err := netip.ParsePrefix(f[0]); err == nil && p.Contains(netip.MustParseAddr(ip)) && p.Bits() > bits {
			bits, prefix = p.Bits(), f[2]
		}
	}
	for _, key := range []string{ip + "|" + ja4, "|" + ja4, ip + "|"} {
		if v, ok := lines[key]; ok {
			return v
		}
	}
	return prefix
}

// The narrower ban is looked up first, and a trap's is on one client.  With
// an operator's 403 on its address, its network or its fingerprint the client
// went on getting the trap's CAPTCHA page.  An operator's ban that asks at
// least as much holds, whichever was there first, during a schema update too;
// one that asks less leaves the trap's.  The checks answer what nginx reads,
// and with the operator's ban over, the automatic one is there again.
func TestAnOperatorsWiderBanHoldsOverAnAutomaticOne(t *testing.T) {
	ctx := context.Background()
	type key struct{ ip, ja4, scope string }
	const other = "t13d_other"
	client := key{"203.0.113.50", keyJA4, ScopeIPJA4}
	for _, c := range []struct {
		name       string
		automatic  key
		autoAction string
		operators  key
		opAction   string
		want       string // for the client of the automatic ban
		wantOther  string // for the same address with another fingerprint
	}{
		{"the client's network", client, "captcha_only", key{"203.0.113.0/24", "", ScopeIPOnly}, "deny", "manual|deny", "manual|deny"},
		{"its address", client, "captcha_only", key{"203.0.113.50", "", ScopeIPOnly}, "deny", "manual|deny", "manual|deny"},
		{"its fingerprint", client, "captcha_only", key{"", keyJA4, ScopeJA4Only}, "deny", "manual|deny", ""},
		{"asked for the same", client, "captcha_only", key{"203.0.113.0/24", "", ScopeIPOnly}, "captcha_only", "manual|captcha_only", "manual|captcha_only"},
		{"asked for less", client, "deny", key{"203.0.113.0/24", "", ScopeIPOnly}, "captcha_only", "honeypot|deny", "manual|captcha_only"},
		{"the network of an address", key{"203.0.113.50", "", ScopeIPOnly}, "captcha_only", key{"203.0.113.0/24", "", ScopeIPOnly}, "deny", "manual|deny", "manual|deny"},
		{"the network of a /64", key{"2001:db8:1:2::/64", "", ScopeIPOnly}, "captcha_only", key{"2001:db8:1::/48", "", ScopeIPOnly}, "deny", "manual|deny", "manual|deny"},
		{"a fingerprint seen on an address", key{"203.0.113.50", "", ScopeIPOnly}, "captcha_only", key{"", keyJA4, ScopeJA4Only}, "deny", "manual|deny", "honeypot|captcha_only"},
	} {
		for _, when := range []string{"after it", "before it", "in a schema update"} {
			want := c.want
			if when == "before it" {
				want = strings.Replace(want, "honeypot|deny", c.wantOther, 1) // a client the operator's ban covers gets no ban of its own
			}
			t.Run(c.name+" "+when, func(t *testing.T) {
				d, m, banFile := openMirrorTest(t)
				automatic := func() {
					m.AddAutoNet(ctx, c.automatic.ip, c.automatic.ja4, c.automatic.scope, SourceHoneypot, "trap", c.autoAction, 3600)
				}
				if when != "before it" {
					automatic()
				}
				d.HoldWrites(when == "in a schema update")
				defer d.HoldWrites(false)
				if err := m.AddManualWithScope(ctx, c.operators.ip, c.operators.ja4, c.operators.scope, "by hand", "op", c.opAction, 7200); err != nil {
					t.Fatal(err)
				}
				if when == "before it" {
					automatic()
				}
				ip := strings.Replace(c.automatic.ip, "::/64", "::5", 1)
				answers := func(at, want, wantOther string) {
					t.Helper()
					m.settle()
					for ja4, want := range map[string]string{keyJA4: want, other: wantOther} {
						checks := ""
						if action, source, banned := m.IsBannedActionSource(ctx, ip, ja4); banned {
							checks = source + "|" + action
						}
						if file := inFile(t, banFile, ip, ja4); file != want || checks != want {
							t.Errorf("%s, with %s: nginx reads %q, the checks answer %q; want %q", at, ja4, file, checks, want)
						}
					}
				}
				answers("both in force", want, c.wantOther)
				if when == "in a schema update" {
					d.HoldWrites(false)
					m.writeHeld()
					answers("after the update", want, c.wantOther)
				}
				if when == "before it" {
					return
				}
				for _, e := range m.Snapshot() {
					if e.BannedBy == "op" {
						if _, err := d.Exec(`UPDATE unmask_ban SET expires_at = ? WHERE id = ?`, time.Now().Unix()-1, e.ID); err != nil {
							t.Fatal(err)
						}
					}
				}
				m.minute()
				was, wasOther := SourceHoneypot+"|"+c.autoAction, ""
				if c.automatic.scope == ScopeIPOnly {
					wasOther = was
				}
				answers("the operator's ban has run out", was, wasOther)
			})
		}
	}
}

// What nginx reads in the file and what the checks answer is one thing, of
// whatever bans: an operator's and automatic ones, on a client, an address, a
// network or a fingerprint, in the table, kept for the end of a schema update,
// placed on a row's key, lifted and placed again.
func TestTheChecksAnswerWhatNginxReads(t *testing.T) {
	ctx := context.Background()
	d, _, banFile := openMirrorTest(t)
	rng := rand.New(rand.NewPCG(15, 2))
	const other = "t13d_other"
	keys := [][3]string{
		{"203.0.113.50", keyJA4, ScopeIPJA4}, {"203.0.113.50", other, ScopeIPJA4}, {"203.0.113.51", keyJA4, ScopeIPJA4},
		{"203.0.113.50", "", ScopeIPOnly}, {"203.0.113.50", keyJA4, ScopeIPOnly}, {"203.0.113.51", "", ScopeIPOnly},
		{"", keyJA4, ScopeJA4Only}, {"203.0.113.0/24", "", ScopeIPOnly}, {"203.0.0.0/16", "", ScopeIPOnly},
	}
	actions := []string{"deny", "captcha_only", "pow_only"}
	for round := range 25 {
		if _, err := d.Exec(`DELETE FROM unmask_ban`); err != nil {
			t.Fatal(err)
		}
		m := New(d, banFile, time.Hour)
		done := []string{}
		same := func() {
			t.Helper()
			m.settle()
			for _, ip := range []string{"203.0.113.50", "203.0.113.51", "203.0.113.52"} {
				for _, ja4 := range []string{keyJA4, other} {
					checks := ""
					if action, source, banned := m.IsBannedActionSource(ctx, ip, ja4); banned {
						checks = source + "|" + action
					}
					if file := inFile(t, banFile, ip, ja4); file != checks {
						t.Fatalf("round %d, %s with %s: nginx reads %q, the checks answer %q, after\n%s", round, ip, ja4, file, checks, strings.Join(done, "\n"))
					}
				}
			}
		}
		for step := range 12 {
			if step == 5 || step == 10 {
				d.HoldWrites(step == 5)
				if step == 10 {
					m.writeHeld()
				}
				done = append(done, fmt.Sprintf("writes held: %v", step == 5))
				same()
			}
			k, action := keys[rng.IntN(len(keys))], actions[rng.IntN(len(actions))]
			switch what := rng.IntN(5); {
			case what < 2:
				done = append(done, fmt.Sprint("automatic ", k, action))
				m.AddAutoNet(ctx, k[0], k[1], k[2], SourceHoneypot, "trap", action, 3600)
			case what < 4:
				done = append(done, fmt.Sprint("operator ", k, action))
				if err := m.AddManualWithScope(ctx, k[0], k[1], k[2], "by hand", "op", action, 7200); err != nil {
					t.Fatal(err)
				}
			default:
				list := m.Snapshot()
				if len(list) == 0 {
					continue
				}
				e := list[rng.IntN(len(list))]
				done = append(done, fmt.Sprintf("lifted %s|%s %s, kept %v", e.IP, e.JA4, e.Scope, e.Held))
				var err error
				if e.Held {
					_, err = m.LiftKept(ctx, e.IP, e.JA4, e.Scope)
				} else {
					_, err = m.Remove(ctx, e.ID)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			same()
		}
	}
}
