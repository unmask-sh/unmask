package ban

import (
	"context"
	"testing"
)

// A ban lifted while a schema update holds the database's writes is lifted.
// The client had a row, and tripped again during the hold with a stricter
// action, so a kept ban stands on the same key; the list shows the one line
// for both, and the operator lifts it.  The kept ban goes with the row, then
// and when the update is over.
func TestLiftingARowTakesTheBanKeptOnItsKey(t *testing.T) {
	const ip, ja4 = "203.0.113.40", "t13d1516h2_8daaf6152771_02713d6af862"
	ctx := context.Background()
	for _, lifted := range []string{"during the hold", "after it, before the kept one is written"} {
		t.Run(lifted, func(t *testing.T) {
			d, m, _ := openMirrorTest(t)
			m.AddWithSourceAction(ctx, ip, ja4, SourceHoneypot, "trap", "", "captcha_only")
			d.HoldWrites(true)
			defer d.HoldWrites(false)
			m.AddWithSourceAction(ctx, ip, ja4, SourceHoneypot, "a stricter trap", "", "deny")
			m.AddWithSourceAction(ctx, "203.0.113.41", ja4, SourceHoneypot, "another client's", "", "deny")

			list := m.Snapshot()
			if len(list) != 2 {
				t.Fatalf("the list shows %d lines, want one for each client", len(list))
			}
			if lifted != "during the hold" {
				d.HoldWrites(false)
			}
			if _, err := m.Remove(ctx, list[0].ID); err != nil {
				t.Fatal(err)
			}
			if m.IsBanned(ctx, ip, ja4) {
				t.Error("the operator lifted the one ban the list showed, and the client is still banned")
			}
			d.HoldWrites(false)
			m.writeHeld()
			if m.IsBanned(ctx, ip, ja4) {
				t.Error("after the update the lifted ban is a row again")
			}
			if !m.IsBanned(ctx, "203.0.113.41", ja4) {
				t.Error("the other client's kept ban is gone too")
			}
			if _, err := m.Remove(ctx, list[0].ID); err == nil || err.Error() != "not found" {
				t.Errorf("lifting it again: %v, want not found", err)
			}
		})
	}
}
