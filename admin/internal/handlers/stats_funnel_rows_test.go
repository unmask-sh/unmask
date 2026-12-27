package handlers

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/events"
)

// Every row of the funnel that a reason raised wears the force pill (the
// class the pill hangs on), whichever reason it is: the page named the ones it
// knew, and the two added since read as JA4 verdicts.  What such a row does
// not count is a dash in it, never a 0.
func TestStatsFunnelMarksEveryReasonsRow(t *testing.T) {
	h := pickedHostHandler(t)
	at := time.Now().UTC().Add(-20 * time.Minute)
	verdict := dashboard.BotVerdictNames(h.snapshotSettings().Nginx)[0]
	reasons := []string{"honeypot", "banned", "protected", "stale", "header", "ua_tls", "asn", "geo", "cloud_herd"}
	for i, reason := range append([]string{"rate_limit"}, reasons...) {
		for _, phase := range []string{"serve", "load"} {
			payload := map[string]any{"force_reason": reason}
			if reason == "rate_limit" && phase == "serve" {
				payload["rl"] = 1
			}
			if err := events.Insert(t.Context(), h.DB, &events.Event{Site: "a.example", Host: "web1", IPPacked: []byte{198, 51, 100, byte(i + 1)},
				Phase: phase, JA4Verdict: verdict, Payload: payload, OccurredAt: at}); err != nil {
				t.Fatal(err)
			}
		}
	}
	dashboard.ResetHourlyAggReadyForTest()
	body := pickedHostPage(t, h.AdminStats, "/unmask/admin/stats/default/?range=24h", "")

	cell := regexp.MustCompile(`(?s)<td class="bcd-num[^"]*">(.*?)</td>`)
	got := map[string][]string{}
	for _, m := range regexp.MustCompile(`(?s)<tr class="(bcd-axis|bcd-rl)">(.*?)</tr>`).FindAllStringSubmatch(body, -1) {
		name := regexp.MustCompile(`data-help-key="(?:captcha_force\.kind|verdict)\.(\w+)"`).FindStringSubmatch(m[2])
		if name == nil {
			t.Fatalf("a row of the class %s without a name: %s", m[1], m[2])
		}
		var cells []string
		for _, c := range cell.FindAllStringSubmatch(m[2], -1) {
			cells = append(cells, c[1])
		}
		got[name[1]] = append([]string{m[1]}, cells[len(cells)-3:]...) // class, uniq, silent, stealth
	}
	for _, reason := range reasons {
		if want := "bcd-axis — 0 —"; strings.Join(got[reason], " ") != want {
			t.Errorf("the %s row: %q, want %q (class, addresses, silent, stealth)", reason, got[reason], want)
		}
	}
	if want := "bcd-rl — 0 1"; strings.Join(got["rate_limit"], " ") != want {
		t.Errorf("the rate_limit row: %q, want %q", got["rate_limit"], want)
	}
	if len(got) != len(reasons)+1 {
		t.Errorf("%d rows beside the verdicts, want %d: %v", len(got), len(reasons)+1, got)
	}
}
