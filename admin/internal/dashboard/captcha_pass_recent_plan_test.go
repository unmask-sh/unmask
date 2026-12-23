package dashboard

import (
	"context"
	"strings"
	"testing"
)

// TestLatestCaptchaPassesAreReadByTheirIDs: the list finds the newest passes in
// their index and reads those rows, whatever SQLite's statistics say of the
// table's size.  With those of a few dozen events -- a database analysed on the
// day it was installed -- the planner used to go through the date index from
// end to end, looking for the ids.
func TestLatestCaptchaPassesAreReadByTheirIDs(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	if err := d.RefreshIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	n := 0
	events := func(more int) {
		t.Helper()
		for i := 0; i < more; i++ {
			n++
			phase := "serve"
			if n%5 == 0 {
				phase = "bv_captcha_only"
			}
			// One a second, the last the newest.
			if _, err := d.ExecContext(ctx, `INSERT INTO unmask_event (site, host, ip_address, phase, date_created)
				VALUES ('s', 'h', ?, ?, datetime('now', '-1000 seconds', ? || ' seconds'))`, []byte{10, 0, byte(n / 256), byte(n)}, phase, n); err != nil {
				t.Fatal(err)
			}
		}
	}
	stmt := `SELECT ip_address FROM ` + captchaPassRecentRows(d, tsWindow(ctx, 24, "date_created"), "")
	check := func(when string) {
		t.Helper()
		plan := explainPlan(ctx, t, func(c context.Context, q string, a ...any) (rowsScanner, error) { return d.QueryContext(c, q, a...) }, stmt, 10)
		if strings.Contains(plan, "SCAN unmask_event") || !strings.Contains(plan, "SEARCH unmask_event USING INTEGER PRIMARY KEY (rowid=?)") {
			t.Errorf("%s: the rows are not read by their ids:\n  %s", when, plan)
		}
	}
	analyse := func() {
		t.Helper()
		if err := d.RefreshPlannerStats(ctx); err != nil {
			t.Fatal(err)
		}
	}

	check("no statistics")
	analyse()
	check("the statistics of an empty table")
	for _, more := range []int{5, 45, 150} {
		events(more)
		analyse()
		check("the statistics of a small table")
	}

	rows, err := CaptchaPassRecent(ctx, d, "", nil, 24, 3)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.IP)
	}
	if want := "10.0.0.200 10.0.0.195 10.0.0.190"; strings.Join(got, " ") != want {
		t.Errorf("the latest three passes = %v, want %s", got, want)
	}
}
