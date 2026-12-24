package handlers

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
)

// TestHuntAddressFilter: the log's address box takes one address or a
// network, and shows, carries and hands to a rule the network it names.  What
// cannot be read as either stays in the box, over no rows and a line that says
// so: over the whole log it would look like a filter that was applied.
func TestHuntAddressFilter(t *testing.T) {
	h := newTestHandler(t)
	for _, ip := range []string{"x'CB007107'", "x'CB007109'", "x'C6336409'"} { // 203.0.113.7, 203.0.113.9, 198.51.100.9
		if _, err := h.DB.Exec(
			`INSERT INTO unmask_event (ip_address, host, phase, date_created) ` +
				`VALUES (` + ip + `, 'example.com', 'serve', datetime('now'))`); err != nil {
			t.Fatal(err)
		}
	}
	const ruleLink = `class="rank-act cr-from-filter"`
	for _, c := range []struct {
		ip, box, carried string // the filter, the box afterwards, the links' value
		rows             []string
		unread           bool
	}{
		{"203.0.113.7", "203.0.113.7", "203.0.113.7", []string{"203.0.113.7"}, false},
		{"203.0.113.", "203.0.113.0/24", "203.0.113.0%2F24", []string{"203.0.113.7", "203.0.113.9"}, false},
		{"203.0.113.0%2F24", "203.0.113.0/24", "203.0.113.0%2F24", []string{"203.0.113.7", "203.0.113.9"}, false},
		{"192.0.2.0%2F24", "192.0.2.0/24", "192.0.2.0%2F24", nil, false},
		{"203.0.113.777", "203.0.113.777", "203.0.113.777", nil, true},
		{"203", "203", "203", nil, true},
	} {
		r := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/hunt/?range=1h&ip="+c.ip, nil), "admin")
		rr := httptest.NewRecorder()
		h.AdminHuntIndex(rr, r)
		if rr.Code != http.StatusOK {
			t.Fatalf("ip=%s: status %d", c.ip, rr.Code)
		}
		body := rr.Body.String()

		var rows []string
		for _, m := range regexp.MustCompile(`data-ip="([0-9a-f.:]+)"`).FindAllStringSubmatch(body, -1) { // not the live rows' script
			if !slices.Contains(rows, m[1]) {
				rows = append(rows, m[1])
			}
		}
		slices.Sort(rows)
		if !slices.Equal(rows, c.rows) {
			t.Errorf("ip=%s: the log shows %v, want %v", c.ip, rows, c.rows)
		}
		if !strings.Contains(body, `name="ip"  placeholder="IP / CIDR" value="`+c.box+`"`) {
			t.Errorf("ip=%s: the box does not hold %q", c.ip, c.box)
		}
		if !strings.Contains(body, `href="?range=24h&amp;ip=`+c.carried+`"`) {
			t.Errorf("ip=%s: the range links do not carry %q", c.ip, c.carried)
		}
		if got := strings.Contains(body, i18n.Tf(i18n.LangEN, "hunt.filter.ip_unread", c.box)); got != c.unread {
			t.Errorf("ip=%s: the page says that the address cannot be read: %v, want %v", c.ip, got, c.unread)
		}
		// The rule made from the filter has the network as its condition; an
		// address nobody can read makes none.
		if got := strings.Contains(body, ruleLink); got == c.unread {
			t.Errorf("ip=%s: the way to a rule is offered: %v", c.ip, got)
		}
		if !c.unread && !strings.Contains(body, "c=ip%3A"+c.carried) {
			t.Errorf("ip=%s: the rule's condition is not %s", c.ip, c.carried)
		}
	}
}

// The log narrowed to somebody says how many of their beacons the per-address
// limit refused, whichever way they were named: one address, the network they
// are spread over, or its AS number.  A crawler that changes its address with
// every request is hunted by its network, and there the trail is thin for the
// same reason.
func TestHuntCountsTheRefusedBeaconsOfItsFilter(t *testing.T) {
	h := newTestHandler(t)
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "203.0.113.7:US:64500,198.51.100.9:US:64500,203.0.113.9:US:64501,2001:db8:1:2::1:US:64501")
	h.IPGeo = ipgeo.Open("", "")
	now := time.Now()
	for ip, n := range map[string]int{
		"203.0.113.7": 3, "203.0.113.9": 2, "198.51.100.9": 7,
		"2001:db8:1:2::1": 1, "2001:db8:1:2::2": 4,
	} {
		if err := events.Insert(t.Context(), h.DB, &events.Event{IPPacked: events.PackIP(ip), Phase: "load"}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			h.passTrace.drop(string(events.PackIP(ip)), now)
		}
	}
	h.passTrace.drop(string(events.PackIP("203.0.113.8")), now.Add(-passTraceDroppedKeep-time.Minute)) // over a day ago

	one, network := "hunt.filter.beacons_dropped", "hunt.filter.beacons_dropped_net"
	for _, c := range []struct {
		query, key string
		n          int // 0: the page says nothing
	}{
		{"ip=203.0.113.7", one, 3},
		{"ip=203.0.113.8", one, 0},
		{"ip=203.0.113.0%2F24", network, 5},
		{"ip=203.0.113.", network, 5},
		{"ip=2001:db8:1:2::%2F64", network, 5},
		{"ip=192.0.2.0%2F24", network, 0},
		{"ip=203.0.113.777", one, 0},
		{"asn=64500", network, 10},
		{"asn=64500&ip=203.0.113.0%2F24", network, 3},
		{"asn=64500&ip=203.0.113.7", one, 3},
		{"asn=64500&ip=203.0.113.9", one, 0}, // another network's
		{"asn=64999", network, 0},
		{"", one, 0},
	} {
		rr := httptest.NewRecorder()
		h.AdminHuntIndex(rr, asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/hunt/?range=1h&"+c.query, nil), "admin"))
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: status %d", c.query, rr.Code)
		}
		body := rr.Body.String()
		if c.n == 0 {
			if strings.Contains(body, "dropped by the per-address limit") {
				t.Errorf("%s: the page speaks of refused beacons, and there were none", c.query)
			}
			continue
		}
		if want := i18n.Tf(i18n.LangEN, c.key, c.n, i18n.Ago(i18n.LangEN, 0)); !strings.Contains(body, want) {
			t.Errorf("%s: the page lacks %q", c.query, want)
		}
	}
}
