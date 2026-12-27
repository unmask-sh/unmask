package advisor

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
)

// A serve row is written for a blocked page too: a country, a ban, a rate
// limit set to deny.  There is no challenge on it, so whoever was refused
// thirty times read as a client that was served thirty challenges and never
// ran the JavaScript, the challenge as what stopped it, and the fingerprint of
// people a rule turns away as a herd that does not pass.
func TestRefusalPagesAreNotChallenges(t *testing.T) {
	d := newTestDB(t)
	opt := Options{MinServes: 5, MinScanner: 3, HerdMinIPs: 3, Limit: 50}
	const deny = `{"deny":1,"force_reason":"geo_deny","orig_path":"/"}`
	const abroad, bot, probe, odd = "203.0.113.60", "203.0.113.61", "203.0.113.62", "203.0.113.63"
	insertEvents(t, d, abroad, "t13d_abroad", "serve", "Mozilla/5.0", deny, 40)
	insertEvents(t, d, bot, "t13d_mixed", "serve", "curl/8", `{"force_reason":"none","orig_path":"/"}`, 6)
	insertEvents(t, d, bot, "t13d_mixed", "serve", "curl/8", deny, 500)
	for _, p := range []string{"/.env", "/wp-config.php.save", "/.git/config"} {
		insertEvent(t, d, probe, "t13d_probe", "serve", "curl/8", `{"deny":1,"force_reason":"geo_deny","orig_path":"`+p+`"}`)
	}
	// One fingerprint, people of four addresses: they pass where they are
	// challenged, and a rule turns them away elsewhere.
	for i := 1; i <= 4; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		insertEvents(t, d, ip, "t13d_people", "serve", "Mozilla/5.0", `{"force_reason":"none"}`, 5)
		insertEvents(t, d, ip, "t13d_people", "load", "Mozilla/5.0", "", 5)
		insertEvents(t, d, ip, "t13d_people", "bv_pow_only", "Mozilla/5.0", "", 2)
		insertEvents(t, d, ip, "t13d_people", "serve", "Mozilla/5.0", deny, 60)
	}
	// What a client sends cannot make its challenges read as refusals.
	for i := 0; i < 6; i++ {
		if err := events.Insert(t.Context(), d, &events.Event{IPPacked: events.PackIP(odd), JA4: "t13d_odd", Phase: "serve", UserAgent: `"deny":1`,
			Payload: map[string]any{"force_reason": "none", "orig_path": `/?q="deny":1`}, OccurredAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}

	cands, err := Candidates(context.Background(), d, nil, Exclusions{}, opt)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Candidate{}
	for _, c := range cands {
		by[c.Target] = c
	}
	if c, ok := by[abroad]; ok {
		t.Errorf("an address a rule refused 40 times is a candidate: %+v", c.Signals)
	}
	if c, ok := by["t13d_people"]; ok {
		t.Errorf("a fingerprint that passes 8 of its 20 challenges is a candidate for the refusals beside them: %+v", c)
	}
	c, ok := by[bot]
	if !ok || !hasSignal(c, "challenge_hammering") || c.Serves != 6 || c.Refused != 500 || c.JSNotRun() != 6 || c.RefusedOnly() {
		t.Errorf("the client that never ran the JavaScript of 6 challenges: %+v", c)
	}
	for _, s := range c.Signals {
		if s.ID == "challenge_hammering" && s.A != 6 {
			t.Errorf("the signal counts %d challenges, want 6", s.A)
		}
	}
	if c := by[probe]; !hasSignal(c, "scanner_paths") || c.Serves != 0 || c.Refused != 3 || !c.RefusedOnly() {
		t.Errorf("a scanner a rule refuses: %+v (want its probes counted, and the rule named as what stops it)", c)
	}
	if c := by[odd]; c.Serves != 6 || c.Refused != 0 {
		t.Errorf("a client that sends the marker of a refusal: %d challenges, %d refusals; want 6 and 0", c.Serves, c.Refused)
	}

	// The digest says which it was.
	body := FormatDigest(Digest{Total: 2, New: []Candidate{by[bot], by[probe]}}, "")
	for _, want := range []string{"6 challenges served, 0 completed, 500 refused\n", "0 challenges served, 0 completed, 3 refused,", "-- refused by a rule or a ban\n", "-- contained by the challenge\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("the digest does not say %q:\n%s", want, body)
		}
	}
}

// The volume a ban would save is without what a rule refuses anyway.
func TestRefusalsAreNoVolume(t *testing.T) {
	passing := Candidate{Requests: 1300, Refused: 1200, Serves: 20, Passes: 10}
	if passing.volumeIsCost() {
		t.Error("100 requests beside 1200 refusals are called a cost")
	}
	if passing.Refused = 0; !passing.volumeIsCost() {
		t.Error("1300 requests that were answered are no cost")
	}
	held := Candidate{Requests: 20000, Refused: 19000, Serves: 1000}
	if !held.HeldBelowCost() {
		t.Error("a client the challenge holds counts as costly for its refusals")
	}
}

// The model is shown the busiest addresses.  Those a rule refuses are stopped
// already, and a country set to deny would push everybody else out.
func TestPoolIsRankedWithoutTheRefused(t *testing.T) {
	d := newTestDB(t)
	orig := LookupPTR
	LookupPTR = func(context.Context, string) []string { return nil }
	t.Cleanup(func() { LookupPTR = orig })
	for i := 0; i < poolIPs+5; i++ {
		insertEvents(t, d, fmt.Sprintf("198.51.100.%d", i+1), fmt.Sprintf("t13d_%02d", i), "serve", fmt.Sprintf("Abroad/%d", i), `{"deny":1,"force_reason":"geo_deny"}`, 4)
	}
	insertEvents(t, d, "203.0.113.70", "t13d_seen", "serve", "Mozilla/5.0", `{"force_reason":"none"}`, 2)
	insertEvents(t, d, "203.0.113.70", "t13d_seen", "serve", "Mozilla/5.0", `{"deny":1,"force_reason":"geo_deny"}`, 1)
	pool, err := BuildPool(context.Background(), d, nil, Exclusions{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if row, ok := pool.ipRow("203.0.113.70"); !ok || row.Serves != 2 || row.Refused != 1 || row.JSNotRun != 2 {
		t.Errorf("the address that was challenged: in the pool %v, %+v", ok, row)
	}
	if len(pool.UAs) == 0 || pool.UAs[0].UA != "Mozilla/5.0" || pool.UAs[0].Serves != 2 || pool.UAs[0].Refused != 1 {
		t.Errorf("the user agents: %+v", pool.UAs)
	}
}
