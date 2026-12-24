package handlers

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
)

// The lineage table has to actually render, and render nothing when there is
// nothing to say.
//
// Parsing the template proves the braces balance, not that the block executes:
// a field named wrong on the row struct is a runtime error inside {{ range }},
// which surfaces as a half-written page in production and as a passing parse
// test here.  So this executes the real template against the real row type.
func TestHuntRebindLineageTable(t *testing.T) {
	tpl, err := loadDashboardTemplate()
	if err != nil {
		t.Fatalf("templates: %v", err)
	}
	render := func(rows []rebindLineageRow) string {
		var buf bytes.Buffer
		data := map[string]any{
			"Lang": i18n.LangEN, "RebindLineages": rows,
		}
		if err := tpl.ExecuteTemplate(&buf, "rebind_lineage_table", data); err != nil {
			t.Fatalf("the lineage table failed to execute: %v", err)
		}
		return buf.String()
	}

	out := render([]rebindLineageRow{{
		Lineage: "abcdef0123456789", Short: "abcdef01",
		IPs: 419, Rebinds: 900, Rejects: 12,
		Total: 900, Window: 4, CapKnown: true, AtCap: true,
		HourLimit: 4, CapLimit: 50, LastSeen: "2026-08-06 13:00:00",
	}})
	// The purpose line and the column help are part of the contract, not
	// decoration: the first cut of this card led with the mechanism and the
	// operator's first question was "what is this for".
	for _, want := range []string{"abcdef01", "419", "at-cap", "4/4",
		"lineage-purpose", "info-tip"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered table is missing %q", want)
		}
	}
	if strings.Contains(out, "abcdef0123456789") {
		t.Error("the full lineage id is opaque and long; the table shows the short form")
	}

	// One that has reached the limit on its re-binds in all is marked too,
	// with that count: its hour has gone by, and "0/4" in red says nothing.
	out = render([]rebindLineageRow{{
		Short: "cafebabe", IPs: 5, Rebinds: 16, CapKnown: true, Total: 16, CapLimit: 16, HourLimit: 4, Spent: true,
	}})
	if !strings.Contains(out, `<b class="at-cap">total 16/16</b>`) || strings.Contains(out, "0/4") {
		t.Error("a lineage at its limit in all must show that limit")
	}

	// A cap row that has been pruned must read as unknown, never as zero --
	// zero says "never re-bound", which is the opposite of being listed here.
	out = render([]rebindLineageRow{{
		Short: "deadbeef", IPs: 3, Rebinds: 3, CapKnown: false, HourLimit: 4,
	}})
	if !strings.Contains(out, "—") {
		t.Error("an unknown cap must render as an em dash, not a number")
	}

	// Nothing re-bound: no table at all.  An always-present empty table is one
	// the operator learns to skip.
	if out := render(nil); strings.Contains(out, "lineage-table") {
		t.Error("the table must not render when no lineage re-bound")
	}
}

// On the page: a lineage whose busy hour is long over is not "at the cap", and
// the last column is a moment the browser puts in the operator's time zone.
func TestLineageTableShowsThisHourAndTheOperatorsTime(t *testing.T) {
	h := withAllTables(t, newTestHandler(t))
	at := time.Now().Add(-5 * time.Hour).Truncate(time.Second)
	if err := events.Insert(t.Context(), h.DB, &events.Event{Site: "a.example", IPPacked: events.PackIP("192.0.2.1"),
		Phase: "bv_rebind", Payload: map[string]any{"lineage": "abcdef0123456789"}, OccurredAt: at}); err != nil {
		t.Fatal(err)
	}
	hourly := h.cfg().Rebind.MaxRebindsPerHourResolved()
	if _, err := h.DB.Exec("INSERT INTO unmask_rebind_lineage (lineage, host, `count`, window_start, window_count, updated_at) VALUES ('abcdef0123456789','h',?,?,?,?)",
		hourly, at.Unix(), hourly, at.Unix()); err != nil {
		t.Fatal(err)
	}
	body := pickedHostPage(t, h.AdminStats, "/unmask/admin/stats/default/?range=24h", "")
	i := strings.Index(body, "<code>abcdef01</code>")
	if i < 0 {
		t.Fatal("the lineage is not in the table")
	}
	row := body[i : i+strings.Index(body[i:], "</tr>")]
	if strings.Contains(row, "at-cap") || !strings.Contains(row, fmt.Sprintf(`<td class="num">0/%d</td>`, hourly)) {
		t.Errorf("five hours after its last re-bind the lineage is still at the cap: %s", row)
	}
	if want := fmt.Sprintf(`<time class="js-datetime" data-ts="%d">`, at.Unix()); !strings.Contains(row, want) {
		t.Errorf("the last column lacks %s: %s", want, row)
	}
}
