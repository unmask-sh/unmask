package ban

import (
	"context"
	"testing"
	"time"
)

// On is the ban in force on one request, with what the list says of it; a
// request that showed no fingerprint falls under the bans on its address
// alone.  OperatorsBan is the one a button would undo.
func TestOnAndOperatorsBan(t *testing.T) {
	ctx := context.Background()
	_, mgr, _ := openMirrorTest(t)
	mgr.AddWithSourceAction(ctx, "203.0.113.41", keyJA4, SourceHoneypot, "the trap /wp-login.php", "", "")
	if err := mgr.AddManualWithScope(ctx, "2001:db8:1:2::/64", "", ScopeIPOnly, "by hand", "op", "deny", 3600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddManualWithScope(ctx, "", "t13d_tool", ScopeJA4Only, "a tool", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	mgr.AddWithSourceAction(ctx, "2001:db8:5::9", keyJA4, SourceHoneypot, "a trap", "", "captcha_only")
	for network, action := range map[string]string{"2001:db8:5::/48": "deny", "2001:db8:6::/48": "captcha_only"} {
		if err := mgr.AddManualWithScope(ctx, network, "", ScopeIPOnly, "a network", "op", action, 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		ip, ja4, reason string // "" for not banned
	}{
		{"203.0.113.41", keyJA4, "the trap /wp-login.php"},
		{"203.0.113.41", "t13d_x", ""},
		{"203.0.113.41", "", ""},
		{"2001:db8:1:2::5", keyJA4, "by hand"},
		{"2001:db8:1:2::5", "", "by hand"},
		{"2001:db8:1:3::5", keyJA4, ""},
		{"203.0.113.42", "t13d_tool", "a tool"},
	} {
		e, ok := mgr.On(c.ip, c.ja4)
		if ok != (c.reason != "") || e.Reason != c.reason {
			t.Errorf("On(%s, %q) = %v with the reason %q, want %q", c.ip, c.ja4, ok, e.Reason, c.reason)
		}
		if ok && (time.Since(e.BannedAt) > time.Minute || (c.reason == "a tool") != e.ExpiresAt.IsZero()) {
			t.Errorf("On(%s, %q) = %+v: not when the list says it was placed, or ends", c.ip, c.ja4, e)
		}
	}
	if !mgr.IsFingerprintBanned("t13d_tool") || mgr.IsFingerprintBanned(keyJA4) || mgr.IsFingerprintBanned("") {
		t.Error("IsFingerprintBanned goes by something else than the bans on a fingerprint everywhere")
	}

	for _, c := range []struct {
		name, ip, ja4, scope string
		want                 bool
	}{
		{"the same prefix", "2001:db8:1:2::/64", "", ScopeIPOnly, true},
		{"the same fingerprint", "", "t13d_tool", ScopeJA4Only, true},
		{"a client of the fingerprint", "203.0.113.42", "t13d_tool", ScopeIPJA4, true},
		{"the scope left to the key", "203.0.113.42", "t13d_tool", "", true},
		{"a trap's ban", "203.0.113.41", keyJA4, ScopeIPJA4, false},
		{"nobody's", "203.0.113.43", keyJA4, ScopeIPJA4, false},
		{"an address of a client of the fingerprint", "203.0.113.42", "", ScopeIPOnly, false},
		{"an address in the operator's network", "2001:db8:5::8", "", ScopeIPOnly, true},
		{"a /64 of it", "2001:db8:5:7::/64", "", ScopeIPOnly, true},
		{"a client in it", "2001:db8:5::8", keyJA4, ScopeIPJA4, true},
		{"a client in it that a trap has banned too", "2001:db8:5::9", keyJA4, ScopeIPJA4, true},
		{"a network around it", "2001:db8::/32", "", ScopeIPOnly, false},
		{"an address in one that is asked for less than a 403", "2001:db8:6::8", "", ScopeIPOnly, false},
	} {
		if e, ok := mgr.OperatorsBan(c.ip, c.ja4, c.scope); ok != c.want || ok && e.BannedBy != "op" {
			t.Errorf("%s: OperatorsBan = %+v, %v; want %v", c.name, e, ok, c.want)
		}
	}
}
