package handlers

import (
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
)

// The crawler card's challenged tab reads a table without a host.  With one
// picked, and before anything has been aggregated, it has no figure and says
// so: a row of zeros read "no crawler was challenged".
func TestCrawlerCardSaysWhenItHasNoFigure(t *testing.T) {
	h := pickedHostHandler(t)
	if err := events.Insert(t.Context(), h.DB, &events.Event{
		Site: "a.example", Host: "web1", IPPacked: events.PackIP("192.0.2.9"), Phase: "serve",
		UserAgent:  "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
		OccurredAt: time.Now().UTC().Add(-2 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	pane := regexp.MustCompile(`(?s)data-pane="served".*?(?:</table>|<p class="ai-nofigure">([^<]*)</p>)`)
	check := func(what, hosts, want string) {
		t.Helper()
		for _, page := range []struct {
			serve http.HandlerFunc
			url   string
		}{{h.AdminTopOverview, "/unmask/admin/"}, {h.AdminStats, "/unmask/admin/stats/default/?range=24h"}} {
			m := pane.FindStringSubmatch(pickedHostPage(t, page.serve, page.url, hosts))
			if m == nil {
				t.Fatalf("%s, %s: no challenged tab", what, page.url)
			}
			if m[1] != want {
				t.Errorf("%s, %s: the tab says %q, want %q", what, page.url, m[1], want)
			}
		}
	}
	check("nothing aggregated yet", "", i18n.T("ja", "ai_traffic.served_none"))
	t.Cleanup(dashboard.ResetHourlyAggReadyForTest)
	if err := dashboard.AggregateHourly(t.Context(), h.DB, nil); err != nil {
		t.Fatal(err)
	}
	check("no host picked", "", "")
	check("one of two picked", "web1", i18n.T("ja", "ai_traffic.served_no_host"))
	check("both picked", "web1,web2", "")
}
