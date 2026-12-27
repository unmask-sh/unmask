package advisor

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/events"
)

// The default action of the ASN tab or of the country tab is no rule about the
// client: its row, and the model that reads it, are told of a rule only where
// one of the tab's rows challenged it.
func TestFacetsReadATabsDefaultAsNoRule(t *testing.T) {
	d := newTestDB(t)
	insertEvents(t, d, "198.51.100.82", "t13d_def", "serve", "Heavy/1", `{"force_reason":"asn","force_rule":"(default)","force_default":1}`, 4)
	insertEvents(t, d, "198.51.100.82", "t13d_def", "serve", "Heavy/1", `{"force_reason":"geo","force_rule":"US","force_default":1}`, 3)
	insertEvents(t, d, "198.51.100.82", "t13d_def", "serve", "Heavy/1", `{"force_reason":"none"}`, 2)
	insertEvents(t, d, "198.51.100.82", "t13d_def", "serve", "Heavy/1", `{"force_reason":"geo","force_rule":"US"}`, 1)
	f, err := keyFacets(context.Background(), d, "ip_address", packedIPs([]string{"198.51.100.82"}), 60)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := f["198.51.100.82"].Reasons, []ReasonCount{{Reason: "geo", Serves: 1}, {Serves: 9}}; !slices.Equal(got, want) {
		t.Errorf("reasons %+v, want %+v", got, want)
	}
}

// A client that sends a new path and a new user agent on every request has
// as many of each as requests.  What its row keeps is the first few --
// with the remainder counted -- and nothing behind them: the lists have no
// spare capacity holding the rest.
func TestFacetsOfAClientThatVariesEverything(t *testing.T) {
	d := newTestDB(t)
	const varied = 1500
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < varied; i++ {
		if _, err := tx.Exec(`INSERT INTO unmask_event
			(site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
			VALUES ('','','',0,?,?,?, '',0,'serve',0,0,'','',?,datetime('now'))`,
			events.PackIP("198.51.100.80"), fmt.Sprintf("agent/%d", i), "t13d_vary", fmt.Sprintf(`{"orig_path":"/p/%d"}`, i)); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// One user agent and one path stand out, the agent's requests spread
	// over three reasons: its count is the sum of them.
	insertEvents(t, d, "198.51.100.80", "t13d_vary", "serve", "Heavy/1", `{"orig_path":"/heavy","force_reason":"asn"}`, 10)
	insertEvents(t, d, "198.51.100.80", "t13d_vary", "serve", "Heavy/1", `{"orig_path":"/heavy","force_reason":"geo"}`, 10)
	insertEvents(t, d, "198.51.100.80", "t13d_vary", "serve", "Heavy/1", `{"orig_path":"/heavy"}`, 10)
	insertEvents(t, d, "198.51.100.80", "t13d_vary", "load", "Heavy/1", "", 5)

	f, err := keyFacets(context.Background(), d, "ip_address", packedIPs([]string{"198.51.100.80"}), 60)
	if err != nil {
		t.Fatal(err)
	}
	row := f["198.51.100.80"]
	if row.DistinctUAs != varied+1 || len(row.TopUAs) != topUAs || cap(row.TopUAs) != topUAs {
		t.Errorf("user agents: distinct %d, kept %d (cap %d); want %d, %d, %d", row.DistinctUAs, len(row.TopUAs), cap(row.TopUAs), varied+1, topUAs, topUAs)
	}
	if len(row.TopUAs) > 0 && row.TopUAs[0] != (UACount{UA: "Heavy/1", Requests: 35}) {
		t.Errorf("the most frequent agent: %+v, want Heavy/1 with 35 (three reasons and the loads)", row.TopUAs[0])
	}

	p, err := keyPaths(context.Background(), d, "ip_address", packedIPs([]string{"198.51.100.80"}), 60)
	if err != nil {
		t.Fatal(err)
	}
	paths := p["198.51.100.80"]
	if paths.Distinct != varied+1 || len(paths.Top) != topPaths || cap(paths.Top) != topPaths {
		t.Errorf("paths: distinct %d, kept %d (cap %d); want %d, %d, %d", paths.Distinct, len(paths.Top), cap(paths.Top), varied+1, topPaths, topPaths)
	}
	if len(paths.Top) > 0 && (paths.Top[0].Path != "/heavy" || paths.Top[0].Hits != 30) {
		t.Errorf("the most requested path: %+v, want /heavy with 30", paths.Top[0])
	}
	// The ties among the varied paths rank by path, as the sort did.
	if len(paths.Top) == topPaths && (paths.Top[1].Path != "/p/0" || paths.Top[2].Path != "/p/1") {
		t.Errorf("ties by path: %+v", paths.Top)
	}
}

// topN keeps the first n in rank order whatever order they come in, and
// counts all.
func TestTopNKeepsTheFirstInRankOrder(t *testing.T) {
	less := func(a, b int) bool { return a > b }
	for _, in := range [][]int{{1, 2, 3, 4, 5, 6}, {6, 5, 4, 3, 2, 1}, {3, 6, 1, 5, 2, 4}} {
		tn := newTopN(3, less)
		for _, v := range in {
			tn.offer(v)
		}
		got := tn.result()
		if len(got) != 3 || got[0] != 6 || got[1] != 5 || got[2] != 4 || tn.offered != 6 {
			t.Errorf("%v -> %v (offered %d)", in, got, tn.offered)
		}
	}
	tn := newTopN(3, less)
	tn.offer(7)
	if got := tn.result(); len(got) != 1 || cap(got) != 1 || got[0] != 7 {
		t.Errorf("one item: %v cap %d", got, cap(got))
	}
}
