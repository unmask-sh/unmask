package events

import (
	"context"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The address named beside a fingerprint is one a person reads and the hub
// parses, the busiest of the window; it was the column's packed bytes.
func TestSampleIPForJA4IsAnAddress(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for ja4, ips := range map[string][]string{
		"t13d1516h2_8daaf6152771_02713d6af862": {"203.0.113.7", "203.0.113.7", "198.51.100.4"},
		"t13d1517h2_8daaf6152771_02713d6af862": {"2001:db8::7"},
	} {
		for _, ip := range ips {
			if err := Insert(ctx, d, &Event{IPPacked: PackIP(ip), JA4: ja4, Phase: "serve"}); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := SampleIPForJA4(ctx, d, 60, ja4); err != nil || got != ips[0] {
			t.Errorf("%s: %q, %v; want %s", ja4, got, err, ips[0])
		}
	}
	if got, err := SampleIPForJA4(ctx, d, 60, "t13d0000h2_none"); err != nil || got != "" {
		t.Errorf("a fingerprint nobody had: %q, %v", got, err)
	}
}
