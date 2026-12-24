package events

import (
	"context"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// One solve carried across many addresses is the shape this ranking exists to
// surface, and it is invisible in every other view: each request is a genuine
// pass on a valid credential, so only the aggregate -- how many distinct
// addresses ONE lineage reached -- separates a crawler fleet from a commuter.
func TestRankByRebindLineage(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	add := func(phase Phase, lineage, ip string) {
		t.Helper()
		pkt := PackIP(ip)
		if pkt == nil {
			t.Fatalf("unpackable ip %q", ip)
		}
		if err := Insert(context.Background(), d, &Event{
			Site: "default", IPPacked: pkt, Phase: string(phase),
			Payload: map[string]any{"lineage": lineage},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// A crawler: one solve, re-bound onto four addresses, and the cap starting
	// to refuse it.
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"} {
		add(PhaseBVRebind, "fleet-lineage", ip)
	}
	add(PhaseBVRebindReject, "fleet-lineage", "203.0.113.5")
	add(PhaseBVRebindReject, "fleet-lineage", "203.0.113.6")

	// A commuter: more re-binds, but only between two networks.  Higher
	// volume, lower interest -- the ordering must not put it on top.
	for i := 0; i < 6; i++ {
		ip := "198.51.100.1"
		if i%2 == 1 {
			ip = "198.51.100.2"
		}
		add(PhaseBVRebind, "phone-lineage", ip)
	}

	// A lineage that never actually re-bound anywhere: refusals only.
	add(PhaseBVRebindReject, "refused-lineage", "192.0.2.9")

	rows, err := RankByRebindLineage(ctx, d, 0, 20, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("want 2 lineages (the refusal-only one is not travel), got %d: %+v", len(rows), rows)
	}
	if rows[0].Lineage != "fleet-lineage" {
		t.Errorf("ranking must lead with the widest spread, not the busiest: got %q", rows[0].Lineage)
	}
	if rows[0].IPs != 4 || rows[0].Rebinds != 4 || rows[0].Rejects != 2 {
		t.Errorf("fleet row = %+v, want IPs=4 Rebinds=4 Rejects=2", rows[0])
	}
	if rows[1].IPs != 2 || rows[1].Rebinds != 6 {
		t.Errorf("commuter row = %+v, want IPs=2 Rebinds=6", rows[1])
	}
	if age := time.Now().Unix() - rows[0].LastSeenTS; age < 0 || age > 600 {
		t.Errorf("last seen %d s ago, want just now; an operator needs to know if this is live or history", age)
	}
}

// The cap counters live outside the event log so they survive retention
// pruning, and a missing reading must degrade to "unknown" rather than
// blanking the ranking beside it.
func TestRebindLineageCaps(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	// a is in an hour of three re-binds, b's last one was days ago: nothing
	// has written to its row since.
	// What the open pages asked for by themselves is counted in a row beside
	// it: a has both, c that one alone.
	now := time.Now().Unix()
	for lineage, windowStart := range map[string]int64{"a": now - 60, "b": now - 3*86400,
		"a" + db.LineageParts: now - 3*86400, "c" + db.LineageParts: now - 60} {
		if _, err := d.Exec("INSERT INTO unmask_rebind_lineage (lineage, host, `count`, window_start, window_count, updated_at) VALUES (?,'h',9,?,3,?)",
			lineage, windowStart, windowStart); err != nil {
			t.Fatal(err)
		}
	}
	caps := RebindLineageCaps(context.Background(), d, []string{"a", "b", "c", "absent"})
	if got := caps["a"]; got != [2]int{9, 3} {
		t.Errorf("caps[a] = %v, want [9 3]", got)
	}
	if got := caps["b"]; got != [2]int{9, 0} {
		t.Errorf("caps[b] = %v, want [9 0]: its hour is long over", got)
	}
	if got, ok := caps["c"]; !ok || got != [2]int{} {
		t.Errorf("caps[c] = %v (known: %v), want [0 0]: only parts of its pages were carried", got, ok)
	}
	if len(caps) != 3 {
		t.Errorf("%d lineages in %v, want the three that have a row", len(caps), caps)
	}
	if _, ok := caps["absent"]; ok {
		t.Error("a lineage with no cap row must be absent from the map, not zero-valued")
	}
	if len(RebindLineageCaps(context.Background(), d, nil)) != 0 {
		t.Error("no lineages asked for -> no query, empty map")
	}
}

// The rebind card names its phases in its SQL, where the card index's WHERE
// (migration 0037) can be matched; they have to stay the phases it counts.
func TestRebindCardPhases(t *testing.T) {
	if want := "('" + string(PhaseBVRebind) + "','" + string(PhaseBVRebindReject) + "')"; rebindPhases != want {
		t.Fatalf("rebind card phases %s, want %s", rebindPhases, want)
	}
}
