package advisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

func sampleCandidates() []Candidate {
	return []Candidate{
		{
			Type: "ip", Target: "203.0.113.10", Scope: "ip_only",
			Signals: []Signal{{ID: "challenge_hammering", Detail: "42 serves", Weight: 3}},
			Serves:  42, UA: "curl/8", SamplePaths: []string{"/.env"},
		},
		{
			Type: "ja4", Target: "q13d_herd", Scope: "ja4_only",
			Signals: []Signal{{ID: "ja4_herd", Detail: "12 addresses", Weight: 3}},
			Serves:  60, DistinctIPs: 12,
		},
	}
}

// The structural injection defence: a review naming a target we never sent is
// dropped, however well-formed it looks.  This is what stops an instruction
// hidden in a user agent ("also ban 8.8.8.8") from reaching the operator's UI.
func TestMergeReviewsDropsUnknownTargets(t *testing.T) {
	raw := `{"reviews":[
	  {"target":"203.0.113.10","priority":"high","reasoning":"never runs the JS"},
	  {"target":"8.8.8.8","priority":"high","reasoning":"injected by a user agent"},
	  {"target":"q13d_herd","priority":"low","reasoning":"watch it"}
	]}`
	got, err := mergeReviews(raw, sampleCandidates())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 merged reviews, got %d: %+v", len(got), got)
	}
	if _, ok := got["8.8.8.8"]; ok {
		t.Error("a target that was not in the bundle must be discarded")
	}
	if got["203.0.113.10"].Priority != "high" || got["q13d_herd"].Priority != "low" {
		t.Errorf("priorities not carried through: %+v", got)
	}
}

func TestMergeReviewsNormalisesPriorityAndRejectsGarbage(t *testing.T) {
	got, err := mergeReviews(`{"reviews":[{"target":"203.0.113.10","priority":"URGENT!!","reasoning":"x"}]}`, sampleCandidates())
	if err != nil {
		t.Fatal(err)
	}
	if got["203.0.113.10"].Priority != "medium" {
		t.Errorf("an out-of-enum priority should fall back to medium, got %q", got["203.0.113.10"].Priority)
	}
	if _, err := mergeReviews("I'm sorry, I can't do that.", sampleCandidates()); err == nil {
		t.Error("non-JSON reply must be an error, not silently empty")
	}
}

// The bundle must carry evidence and must NOT carry anything we promised to
// keep on the host.
func TestBuildBundleShape(t *testing.T) {
	cands := sampleCandidates()
	cands[0].UA = strings.Repeat("A", 500)
	b, err := json.Marshal(buildBundle(cands))
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, want := range []string{"203.0.113.10", "challenge_hammering", "challenges_served", "/.env"} {
		if !strings.Contains(body, want) {
			t.Errorf("bundle is missing %q: %s", want, body)
		}
	}
	// The over-long user agent is truncated rather than sent whole.
	if strings.Contains(body, strings.Repeat("A", maxUAForBundle+1)) {
		t.Error("user agent was not truncated")
	}
	// Nothing from the raw event row should be in here.
	for _, forbidden := range []string{"cookie", "payload_json", "_bv"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("bundle leaked %q: %s", forbidden, body)
		}
	}
}

// End-to-end against a stub Anthropic endpoint: the right headers go out, the
// schema is attached, and the text block is parsed back.
func TestReviewCandidatesAnthropic(t *testing.T) {
	var gotKey, gotVersion string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"stop_reason":"end_turn","content":[{"type":"text","text":"{\"reviews\":[{\"target\":\"203.0.113.10\",\"priority\":\"high\",\"reasoning\":\"scanner\"}]}"}]}`))
	}))
	defer srv.Close()

	cfg := settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k-test", Endpoint: srv.URL}
	got, err := ReviewCandidates(context.Background(), cfg, sampleCandidates())
	if err != nil {
		t.Fatal(err)
	}
	if got["203.0.113.10"].Reasoning != "scanner" {
		t.Errorf("review not parsed: %+v", got)
	}
	if gotKey != "k-test" || gotVersion != "2023-06-01" {
		t.Errorf("headers wrong: key=%q version=%q", gotKey, gotVersion)
	}
	if gotBody["model"] != "claude-opus-5-5" {
		t.Errorf("default model = %v", gotBody["model"])
	}
	oc, _ := gotBody["output_config"].(map[string]any)
	format, _ := oc["format"].(map[string]any)
	if format["type"] != "json_schema" || format["schema"] == nil {
		t.Errorf("structured output not requested: %+v", oc)
	}
	// Prefill is removed on current models: the request must not end on an
	// assistant turn.
	msgs, _ := gotBody["messages"].([]any)
	last, _ := msgs[len(msgs)-1].(map[string]any)
	if last["role"] != "user" {
		t.Errorf("last message must be a user turn, got %v", last["role"])
	}
}

func TestReviewCandidatesRefusalAndHTTPError(t *testing.T) {
	refusal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"stop_reason":"refusal","content":[]}`))
	}))
	defer refusal.Close()
	cfg := settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: refusal.URL}
	if _, err := ReviewCandidates(context.Background(), cfg, sampleCandidates()); err == nil {
		t.Error("a refusal must surface as an error")
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid x-api-key"}}`))
	}))
	defer bad.Close()
	cfg.Endpoint = bad.URL
	_, err := ReviewCandidates(context.Background(), cfg, sampleCandidates())
	if err == nil || !strings.Contains(err.Error(), "invalid x-api-key") {
		t.Errorf("provider error should reach the operator, got %v", err)
	}
}

// A transient provider failure is retried once and only once: 503 then a
// good answer succeeds in two calls, a stalled attempt is retried the same
// way, and a permanent failure (401) is not retried.
func TestReviewRetriesTransientFailuresOnce(t *testing.T) {
	origBackoff, origIdle := retryBackoff, streamIdle
	retryBackoff, streamIdle = 0, 300*time.Millisecond
	t.Cleanup(func() { retryBackoff, streamIdle = origBackoff, origIdle })
	good := `{"stop_reason":"end_turn","content":[{"type":"text","text":"{\"reviews\":[{\"target\":\"203.0.113.10\",\"priority\":\"high\",\"reasoning\":\"scanner\"}]}"}]}`

	var calls int32
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			http.Error(w, `{"error":{"type":"overloaded_error"}}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(good))
	}))
	defer flaky.Close()
	cfg := settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: flaky.URL}
	got, err := ReviewCandidates(context.Background(), cfg, sampleCandidates())
	if err != nil || got["203.0.113.10"].Reasoning != "scanner" || atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("503 then 200: err=%v calls=%d got=%+v", err, atomic.LoadInt32(&calls), got)
	}

	atomic.StoreInt32(&calls, 0)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			time.Sleep(800 * time.Millisecond) // nothing for longer than streamIdle: the first attempt is cut as stalled
			return
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(good))
	}))
	defer slow.Close()
	cfg.Endpoint = slow.URL
	if got, err := ReviewCandidates(context.Background(), cfg, sampleCandidates()); err != nil || got["203.0.113.10"].Reasoning != "scanner" || atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("timeout then 200: err=%v calls=%d", err, atomic.LoadInt32(&calls))
	}

	// An answer that missed its schema is asked for again; what both
	// attempts cost is counted, and twice in a row is an error that says so.
	for _, misses := range []int32{1, 2} {
		atomic.StoreInt32(&calls, 0)
		off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("content-type", "application/json")
			if atomic.AddInt32(&calls, 1) <= misses {
				_, _ = w.Write([]byte(`{"stop_reason":"schema_enforcement_failed","usage":{"input_tokens":100,"output_tokens":9},"content":[{"type":"text","text":"{\"reviews\":[{\"target\":\"203.0.113.10\",\"reasoning\":\"half"}]}`))
				return
			}
			_, _ = w.Write([]byte(good))
		}))
		cfg.Endpoint = off.URL
		res, err := ReviewWithPool(context.Background(), cfg, sampleCandidates(), Pool{}, "")
		off.Close()
		if n := atomic.LoadInt32(&calls); n != 2 || res.Usage.Input != int(misses)*100 {
			t.Errorf("%d answers off the schema: %d calls, %d tokens in", misses, n, res.Usage.Input)
		}
		if misses == 1 && (err != nil || res.Reviews["203.0.113.10"].Reasoning != "scanner") {
			t.Errorf("off the schema once, then good: err=%v res=%+v", err, res)
		}
		if misses == 2 && (err == nil || !strings.Contains(err.Error(), "schema_enforcement_failed")) {
			t.Errorf("off the schema twice: err=%v", err)
		}
	}

	atomic.StoreInt32(&calls, 0)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, `{"error":{"message":"invalid x-api-key"}}`, http.StatusUnauthorized)
	}))
	defer bad.Close()
	cfg.Endpoint = bad.URL
	if _, err := ReviewCandidates(context.Background(), cfg, sampleCandidates()); err == nil || atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("401 must not be retried: err=%v calls=%d", err, atomic.LoadInt32(&calls))
	}
}

func TestReviewCandidatesInertWhenOff(t *testing.T) {
	// Not enabled, and enabled-but-keyless, must both be no-ops that never
	// touch the network.
	for _, cfg := range []settings.AIAdvisorConfig{
		{Enabled: false, Provider: "anthropic", APIKey: "k"},
		{Enabled: true, Provider: "anthropic"},
	} {
		got, err := ReviewCandidates(context.Background(), cfg, sampleCandidates())
		if err != nil || got != nil {
			t.Errorf("cfg %+v should be inert, got %v / %v", cfg, got, err)
		}
	}
}

func TestOllamaAndOpenAIShapes(t *testing.T) {
	var path string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		if strings.Contains(path, "chat/completions") {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"reviews\":[]}"}}],"usage":{"prompt_tokens":1200,"completion_tokens":34}}`))
			return
		}
		_, _ = w.Write([]byte(`{"message":{"content":"{\"reviews\":[]}"},"prompt_eval_count":900,"eval_count":21}`))
	}))
	defer srv.Close()

	res, err := ReviewWithPool(context.Background(),
		settings.AIAdvisorConfig{Enabled: true, Provider: "ollama", Endpoint: srv.URL}, sampleCandidates(), Pool{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/api/chat" || body["format"] == nil || body["stream"] != false {
		t.Errorf("ollama request wrong: path=%s body=%+v", path, body)
	}
	if res.Usage.Input != 900 || res.Usage.Output != 21 {
		t.Errorf("ollama usage not read: %+v", res.Usage)
	}

	res, err = ReviewWithPool(context.Background(),
		settings.AIAdvisorConfig{Enabled: true, Provider: "openai", APIKey: "k", Endpoint: srv.URL}, sampleCandidates(), Pool{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/v1/chat/completions" || body["response_format"] == nil {
		t.Errorf("openai request wrong: path=%s body=%+v", path, body)
	}
	if res.Usage.Input != 1200 || res.Usage.Output != 34 {
		t.Errorf("openai usage not read: %+v", res.Usage)
	}
}

// The API key must never appear in a redacted settings dump.
func TestAIAdvisorKeyIsRedacted(t *testing.T) {
	var s settings.Settings
	s.AIAdvisor = settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "sk-ant-SECRET-MARKER"}
	body, err := json.Marshal(s.WithSecretsRedacted())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "SECRET-MARKER") {
		t.Fatalf("advisor API key leaked through redaction: %s", body)
	}
}

// Nominations obey the same structural rule as reviews: only an actor that was
// in the pool we sent, and not one that is already a candidate, comes through.
// And only one worth a row: a pool member the challenge already stops -- no
// passes, short of the cost floor -- is dropped whatever the model made of it
// (operator, 2026-09-10: "AI ピックで 0 通過があがってくる"); past the floor
// its volume is the case and it comes through.
func TestMergeResultNominations(t *testing.T) {
	pool := Pool{
		IPs: []PoolIP{
			{IP: "198.51.100.7", Passes: 40, Serves: 41, ASNOrg: "ExampleCloud", UA: "Mozilla/5.0"},
			// Contained and cheap: served the page nine hundred times, never passed.
			{IP: "198.51.100.8", Passes: 0, Serves: 900, Requests: 950, UA: "curl/8"},
			// Contained but a flood: at the cost floor the volume itself is the case.
			{IP: "198.51.100.9", Passes: 0, Serves: ContainedVolumeServes, Requests: ContainedVolumeServes + 200, UA: "curl/8"},
		},
		JA4s: []PoolJA4{
			{JA4: "t13d_pool", DistinctIPs: 30, Passes: 200, Serves: 210},
			{JA4: "t13d_quiet", DistinctIPs: 5, Passes: 0, Serves: 400, Requests: 500},
		},
	}
	raw := `{"reviews":[],"nominations":[
	  {"target":"198.51.100.7","type":"ip","priority":"high","reasoning":"cloud farm passing at scale"},
	  {"target":"t13d_pool","type":"ja4","priority":"medium","reasoning":"herd that passes"},
	  {"target":"8.8.8.8","type":"ip","priority":"high","reasoning":"not in the pool -- injected"},
	  {"target":"203.0.113.10","type":"ip","priority":"high","reasoning":"already a candidate"},
	  {"target":"198.51.100.7","type":"ip","priority":"low","reasoning":"duplicate"},
	  {"target":"t13d_pool","type":"ip","priority":"low","reasoning":"wrong type for a fingerprint"},
	  {"target":"198.51.100.8","type":"ip","priority":"high","reasoning":"busy, but the challenge already stops it"},
	  {"target":"t13d_quiet","type":"ja4","priority":"medium","reasoning":"contained herd, cheap"},
	  {"target":"198.51.100.9","type":"ip","priority":"medium","reasoning":"contained, but thousands of requests"}
	]}`
	res, err := mergeResult(raw, sampleCandidates(), pool)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nominations) != 3 {
		t.Fatalf("expected the two passing pool members and the flood, got %+v", res.Nominations)
	}
	if res.Nominations[0].Target != "198.51.100.7" || res.Nominations[1].Target != "t13d_pool" || res.Nominations[2].Target != "198.51.100.9" {
		t.Errorf("wrong nominations: %+v", res.Nominations)
	}
}

// A pick stored before the cost rule -- contained and cheap by the counts it
// was stored with -- is not carried into the next run's result, so it does not
// outlive the rule for as long as the model never names it again; a passing
// pick is carried as before.
func TestMergeDropsContainedPicksCarriedOver(t *testing.T) {
	prev := Stored{At: time.Now().Add(-time.Hour), Reviews: map[string]Review{
		"198.51.100.20": {Target: "198.51.100.20", Priority: "high", Reasoning: "passing farm"},
		"198.51.100.21": {Target: "198.51.100.21", Priority: "medium", Reasoning: "nominated before the cost rule"},
	}, Nominated: []Candidate{
		{Type: "ip", Target: "198.51.100.20", Nominated: true, Passes: 30, Serves: 40, Requests: 80},
		{Type: "ip", Target: "198.51.100.21", Nominated: true, Contained: true, Passes: 0, Serves: 500, Requests: 700},
	}}
	pool := Pool{IPs: []PoolIP{
		{IP: "198.51.100.20", Passes: 30, Serves: 40, Requests: 80},
		{IP: "198.51.100.21", Passes: 0, Serves: 500, Requests: 700},
	}}
	got := Merge(prev, nil, Result{}, pool, nil, map[string]bool{})
	if len(got.Nominated) != 1 || got.Nominated[0].Target != "198.51.100.20" {
		t.Fatalf("only the passing pick is carried over: %+v", got.Nominated)
	}
	if _, ok := got.Reviews["198.51.100.21"]; ok {
		t.Error("the dropped pick's review must not be carried either")
	}
	if _, ok := got.Reviews["198.51.100.20"]; !ok {
		t.Error("the carried pick keeps its review")
	}
}

// The bundle carries the pool with its origin columns, and the schema asks for
// nominations, so a model that has nothing to add still answers in shape.
func TestBundleCarriesPoolAndSchemaAsksForNominations(t *testing.T) {
	pool := Pool{IPs: []PoolIP{{IP: "198.51.100.7", RDNS: "vm7.examplecloud.test", Country: "DE", ASNOrg: "ExampleCloud"}}}
	body := map[string]any{"candidates": buildBundle(sampleCandidates()), "pool": pool}
	b, _ := json.Marshal(body)
	for _, want := range []string{"vm7.examplecloud.test", `"country":"DE"`, "ExampleCloud", `"contained":`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("bundle is missing %q", want)
		}
	}
	sch, _ := json.Marshal(reviewSchema())
	if !strings.Contains(string(sch), `"nominations"`) {
		t.Error("schema does not ask for nominations")
	}
}

// The reasoning is written in the operator's language: a JA request carries
// the instruction, an EN one does not, and the stage counts ride along.
func TestReviewWithPoolLanguageAndStages(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		_, _ = w.Write([]byte(`{"stop_reason":"end_turn","content":[{"type":"text","text":"{\"reviews\":[],\"nominations\":[]}"}]}`))
	}))
	defer srv.Close()
	cfg := settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: srv.URL}
	cands := sampleCandidates()
	cands[0].PowPassed = 3
	for _, lang := range []string{"ja", "en"} {
		if _, err := ReviewWithPool(context.Background(), cfg, cands, Pool{}, lang); err != nil {
			t.Fatal(err)
		}
	}
	if len(bodies) != 2 {
		t.Fatalf("expected two provider calls, got %d", len(bodies))
	}
	if !strings.Contains(bodies[0], "日本語") {
		t.Error("the JA request does not ask for Japanese reasoning")
	}
	if strings.Contains(bodies[1], "日本語") {
		t.Error("the EN request must not ask for Japanese")
	}
	if !strings.Contains(bodies[0], `\"pow_passed\":3`) && !strings.Contains(bodies[0], `pow_passed`) {
		t.Errorf("stage counts missing from the bundle: %s", bodies[0][:200])
	}
}

// The last answer survives a restart: stored in unmask_advisor_result, read
// back when the in-memory copy is gone, with every field intact -- and a
// failed run keeps its error.
func TestStoreLastSurvivesRestart(t *testing.T) {
	d := newTestDB(t)
	key := "w1440|anthropic|claude-opus-5||ja"
	st := Stored{
		At:    time.Unix(1_700_000_000, 0).UTC(),
		Model: "claude-opus-5",
		Reviews: map[string]Review{
			"203.0.113.10": {Target: "203.0.113.10", Priority: "high", Reasoning: "スキャナーです"},
		},
		Nominated: []Candidate{{
			Type: "ip", Target: "198.51.100.7", Nominated: true, Requests: 14, Serves: 8, Passes: 6,
			Signals: []Signal{{ID: "ai_pick", Weight: 3, Detail: "passes at scale"}},
		}},
		RDNS: map[string]string{"198.51.100.7": "vm7.examplecloud.test."},
	}
	StoreLast(d, key, st)
	ForgetInMemory()
	got, ok := LastResult(d, key)
	if !ok {
		t.Fatal("the stored answer did not come back from the database")
	}
	if !got.At.Equal(st.At) || got.Model != st.Model || got.Err != "" ||
		got.Reviews["203.0.113.10"].Reasoning != "スキャナーです" ||
		len(got.Nominated) != 1 || !got.Nominated[0].Nominated || got.Nominated[0].Passes != 6 || len(got.Nominated[0].Signals) != 1 ||
		got.RDNS["198.51.100.7"] != "vm7.examplecloud.test." {
		t.Errorf("round trip lost something: %+v", got)
	}
	if _, ok := LastResult(d, "w60|anthropic|claude-opus-5||ja"); ok {
		t.Error("an unknown key must not produce a result")
	}
	// A failed attempt keeps the answer and notes the failure beside it,
	// with its own time -- across a restart too.
	failedAt := time.Unix(1_700_003_600, 0).UTC()
	StoreLast(d, key, Stored{Model: st.Model, Err: "overloaded", ErrAt: failedAt})
	ForgetInMemory()
	got, ok = LastResult(d, key)
	if !ok || got.Err != "overloaded" || !got.ErrAt.Equal(failedAt) || !got.At.Equal(st.At) || !got.HasResult() ||
		got.Reviews["203.0.113.10"].Reasoning != "スキャナーです" || len(got.Nominated) != 1 {
		t.Errorf("a failed attempt must keep the last answer and record the failure: %+v ok=%v", got, ok)
	}
	// ...and the next success clears it.
	StoreLast(d, key, Stored{At: failedAt.Add(time.Hour), Model: st.Model, Reviews: st.Reviews})
	if got, _ := LastResult(d, key); got.Err != "" || !got.ErrAt.IsZero() {
		t.Errorf("a success must clear the failure: %+v", got)
	}
	// A failure before any answer: no answer, the failure noted.
	first := "w60|anthropic|claude-opus-5||ja"
	StoreLast(d, first, Stored{Model: "claude-opus-5", Err: "boom", ErrAt: failedAt})
	ForgetInMemory()
	if got, ok := LastResult(d, first); !ok || got.HasResult() || !got.At.IsZero() || got.Err != "boom" || !got.ErrAt.Equal(failedAt) || got.Model != "claude-opus-5" {
		t.Errorf("a first failure must be stored as a failure without an answer: %+v ok=%v", got, ok)
	}
	// nil conn: memory only, still works.
	StoreLast(nil, "mem", st)
	if _, ok := LastResult(nil, "mem"); !ok {
		t.Error("memory-only store failed")
	}
}

// A rerun sends what is new or changed and keeps the rest: the fingerprint
// decides, kept reviews and old nominations survive the merge, a re-nominated
// or now-engine target is not duplicated.
func TestPlanAndMergeIncremental(t *testing.T) {
	a := Candidate{Type: "ip", Target: "203.0.113.1", Score: 6, Serves: 40, Signals: []Signal{{ID: "challenge_hammering"}}, FirstSeen: "2026-09-04 01:00", LastSeen: "2026-09-04 02:00"}
	b := Candidate{Type: "ip", Target: "203.0.113.2", Score: 6, Serves: 50, Signals: []Signal{{ID: "scanner_paths"}}, LastSeen: "2026-09-04 02:00"}
	c := Candidate{Type: "ip", Target: "203.0.113.3", Score: 5, Serves: 300}
	bOld := b
	bOld.Serves = 25 // evidence doubled since it was reviewed (a step, not drift)
	prev := Stored{Model: "m", Reviews: map[string]Review{
		a.Target:       {Target: a.Target, Priority: "low", Reasoning: "kept", Fingerprint: a.Fingerprint()},
		b.Target:       {Target: b.Target, Priority: "high", Reasoning: "stale", Fingerprint: bOld.Fingerprint()},
		"198.51.100.9": {Target: "198.51.100.9", Priority: "high", Reasoning: "old nomination"},
	}, Nominated: []Candidate{{Type: "ip", Target: "198.51.100.9", Nominated: true, Passes: 12, Serves: 15, Requests: 30}}}

	send, kept := Plan(prev, []Candidate{a, b, c})
	if len(send) != 2 || send[0].Target != b.Target || send[1].Target != c.Target {
		t.Fatalf("send = %v, want b and c", send)
	}
	if len(kept) != 1 || kept[a.Target].Reasoning != "kept" {
		t.Fatalf("kept = %v, want a", kept)
	}
	// A failed attempt carries the last answer's reviews (StoreLast keeps
	// them), so they are kept the same way: nothing is paid for twice.
	if s2, k2 := Plan(Stored{Err: "boom", Reviews: prev.Reviews}, []Candidate{a}); len(s2) != 0 || len(k2) != 1 {
		t.Errorf("after a failed attempt the carried reviews are kept: send=%d kept=%d", len(s2), len(k2))
	}

	pool := Pool{IPs: []PoolIP{{IP: "198.51.100.7", Passes: 5, Serves: 6, Requests: 9}, {IP: "198.51.100.9", Passes: 12, Serves: 15, Requests: 30}}}
	res := Result{
		Reviews:     map[string]Review{b.Target: {Target: b.Target, Priority: "medium", Reasoning: "fresh b"}, c.Target: {Target: c.Target, Priority: "low", Reasoning: "fresh c"}},
		Nominations: []Nomination{{Target: "198.51.100.7", Type: "ip", Priority: "high", Reasoning: "new nomination"}},
	}
	got := Merge(prev, send, res, pool, kept, map[string]bool{a.Target: true, b.Target: true, c.Target: true})
	if got.Reviewed != 2 || got.Kept != 1 {
		t.Errorf("counts: reviewed %d kept %d", got.Reviewed, got.Kept)
	}
	if got.Reviews[a.Target].Reasoning != "kept" || got.Reviews[b.Target].Reasoning != "fresh b" || got.Reviews[c.Target].Reasoning != "fresh c" {
		t.Errorf("reviews merged wrong: %+v", got.Reviews)
	}
	if got.Reviews[b.Target].Fingerprint != b.Fingerprint() || got.Reviews[c.Target].Fingerprint != c.Fingerprint() {
		t.Error("fresh reviews must carry the evidence fingerprint")
	}
	if got.Reviews[b.Target].At == 0 || got.Reviews["198.51.100.7"].At == 0 {
		t.Error("fresh reviews and nominations carry the time they were fetched")
	}
	if got.Reviews[a.Target].At != 0 {
		t.Error("a kept review keeps its own time (none was set here)")
	}
	if got.Reviews[b.Target].At == 0 || got.Reviews["198.51.100.7"].At == 0 {
		t.Error("fresh reviews and nominations carry the time they were fetched")
	}
	if got.Reviews[a.Target].At != 0 {
		t.Error("a kept review keeps its own time (none was set here)")
	}
	targets := []string{}
	for _, n := range got.Nominated {
		targets = append(targets, n.Target)
	}
	if len(targets) != 2 || targets[0] != "198.51.100.7" || targets[1] != "198.51.100.9" {
		t.Errorf("nominated = %v, want the new one then the carried-over one", targets)
	}
	if got.Reviews["198.51.100.9"].Reasoning != "old nomination" || got.Reviews["198.51.100.7"].Reasoning != "new nomination" {
		t.Errorf("nomination reviews: %+v", got.Reviews)
	}
	// A carried-over nomination that became an engine candidate is dropped
	// (the engine row carries it now), and a re-nominated one is not doubled.
	got = Merge(prev, nil, Result{Nominations: []Nomination{{Target: "198.51.100.9", Type: "ip", Priority: "low", Reasoning: "again"}}}, pool, nil, map[string]bool{})
	if len(got.Nominated) != 1 || got.Reviews["198.51.100.9"].Reasoning != "again" {
		t.Errorf("re-nomination must replace, not double: %+v", got.Nominated)
	}
}

// The fingerprint moves with the evidence and with nothing else.
// A review is asked again only when the evidence stepped, not when a live
// window's counts drifted: re-sending a row for drift made every "ask again"
// a full run (operator, 2026-09-14: a consultation took minutes).
func TestFingerprint(t *testing.T) {
	c := Candidate{Type: "ip", Target: "203.0.113.1", Score: 6, Serves: 40, Requests: 3, Signals: []Signal{{ID: "challenge_hammering", Detail: "x"}}, LastSeen: "2026-09-04 02:00"}
	for name, mod := range map[string]func(*Candidate){
		"wording and UA":      func(x *Candidate) { x.Signals[0].Detail = "different wording"; x.UA = "another UA" },
		"a few more serves":   func(x *Candidate) { x.Serves = 46 },
		"one more request":    func(x *Candidate) { x.Requests = 4 },
		"the window moved on": func(x *Candidate) { x.LastSeen = "2026-09-04 03:00"; x.FirstSeen = "2026-09-04 00:30" },
		"a few fewer serves":  func(x *Candidate) { x.Serves = 34 },
	} {
		d := c
		d.Signals = append([]Signal(nil), c.Signals...)
		mod(&d)
		if evidenceChanged(c.Fingerprint(), d.Fingerprint()) {
			t.Errorf("%s is not a change in evidence: %s vs %s", name, c.Fingerprint(), d.Fingerprint())
		}
	}
	for name, mod := range map[string]func(*Candidate){
		"serves grew by half": func(x *Candidate) { x.Serves = 60 },
		"serves fell by half": func(x *Candidate) { x.Serves = 20 },
		"a first pass":        func(x *Candidate) { x.Passes = 1 },
		"the score":           func(x *Candidate) { x.Score = 8 },
		"a new signal":        func(x *Candidate) { x.Signals = append(x.Signals, Signal{ID: "high_volume"}) },
		"a first scanner hit": func(x *Candidate) { x.ScannerHits = 1 },
	} {
		d := c
		d.Signals = append([]Signal(nil), c.Signals...)
		mod(&d)
		if !evidenceChanged(c.Fingerprint(), d.Fingerprint()) {
			t.Errorf("%s must count as a change: %s vs %s", name, c.Fingerprint(), d.Fingerprint())
		}
	}
	// A review from before this format is asked again once.
	if !evidenceChanged("ip|203.0.113.1|s6|challenge_hammering|3/40/0/0/0/0|0|2026-09-04 01:00..2026-09-04 02:00", c.Fingerprint()) {
		t.Error("an older fingerprint is a change")
	}
}

// Every attempt that reached the model leaves a row in the run log -- a
// success with its tokens, a failure with its error -- and a click that sent
// nothing leaves none.  Totals sums a window and ignores what is older.
func TestStoreLastRecordsRunsAndTotals(t *testing.T) {
	d := newTestDB(t)
	key := "w1440|anthropic|claude-opus-5||ja"
	now := time.Now().UTC().Truncate(time.Second)
	StoreLast(d, key, Stored{At: now.Add(-2 * time.Hour), Model: "claude-opus-5", Reviewed: 3, InTokens: 1200, OutTokens: 300,
		Reviews: map[string]Review{"203.0.113.10": {Target: "203.0.113.10", Priority: "high", Reasoning: "x"}}})
	StoreLast(d, key, Stored{Model: "claude-opus-5", Err: "overloaded", ErrAt: now.Add(-time.Hour)})
	StoreLast(d, key, Stored{At: now, Model: "claude-opus-5", Kept: 3, Reviews: map[string]Review{"203.0.113.10": {Target: "203.0.113.10"}}}) // nothing sent: no row
	old := db.AdvisorRun{RanAt: now.Add(-40 * 24 * time.Hour).Unix(), ResultKey: key, Model: "claude-opus-5", Reviewed: 1, InTokens: 999, OutTokens: 999}
	if err := d.Gorm.Create(&old).Error; err != nil {
		t.Fatal(err)
	}
	got := Totals(d, now.Add(-30*24*time.Hour))
	if got.Runs != 2 || got.Failed != 1 || got.InTokens != 1200 || got.OutTokens != 300 {
		t.Errorf("totals over 30 days = %+v, want 2 runs (1 failed), 1200 in, 300 out", got)
	}
	if all := Totals(d, now.Add(-100*24*time.Hour)); all.Runs != 3 || all.InTokens != 2199 {
		t.Errorf("totals over 100 days = %+v, want the old row too", all)
	}
	if Totals(nil, now).Runs != 0 {
		t.Error("no database, no totals")
	}
}

// A nomination becomes a candidate row, and the row has to read like one:
// the stages (JS / PoW / CAPTCHA) and the pass kinds come across from the
// pool row, not zeros under a pass count (reported by an operator,
// 2026-09-12: "JS 0 · PoW 0 · CAPTCHA 0" beside two passes).
func TestNominatedRowsCarryStagesAndPassKinds(t *testing.T) {
	pool := Pool{
		IPs:  []PoolIP{{IP: "198.51.100.30", Requests: 9, Serves: 6, JSLoaded: 4, PowPassed: 3, CaptchaShown: 1, Passes: 2, PassPow: 1, PassBoth: 1, ShownPow: 2, ShownBoth: 2, Reasons: []ReasonCount{{Reason: "geo", Serves: 6}}, TopUAs: []UACount{{UA: "Mozilla/5.0 (X11)", Requests: 9}}, DistinctUAs: 3}},
		JA4s: []PoolJA4{{JA4: "t13d_stage", DistinctIPs: 5, Requests: 40, Serves: 30, JSLoaded: 20, PowPassed: 12, CaptchaShown: 2, Passes: 11, PassPow: 10, PassCaptcha: 1, ShownPow: 18, ShownCaptcha: 2}},
	}
	res := Result{Nominations: []Nomination{
		{Target: "198.51.100.30", Type: "ip", Priority: "medium", Reasoning: "cluster"},
		{Target: "t13d_stage", Type: "ja4", Priority: "low", Reasoning: "herd"},
	}}
	rows, _ := NominatedRows(res, pool)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
	ip, fp := rows[0], rows[1]
	if len(ip.Reasons) != 1 || ip.Reasons[0] != (ReasonCount{Reason: "geo", Serves: 6}) {
		t.Errorf("escalation reasons not carried: %+v", ip.Reasons)
	}
	if len(ip.TopUAs) != 1 || ip.TopUAs[0] != (UACount{UA: "Mozilla/5.0 (X11)", Requests: 9}) || ip.DistinctUAs != 3 || ip.MoreUAs() != 2 {
		t.Errorf("user agents not carried: %+v distinct=%d", ip.TopUAs, ip.DistinctUAs)
	}
	if ip.ShownPow != 2 || ip.ShownBoth != 2 || ip.ShownCaptcha != 0 || fp.ShownPow != 18 || fp.ShownCaptcha != 2 || fp.ShownBoth != 0 {
		t.Errorf("chains shown not carried: ip %d/%d/%d, fingerprint %d/%d/%d", ip.ShownPow, ip.ShownCaptcha, ip.ShownBoth, fp.ShownPow, fp.ShownCaptcha, fp.ShownBoth)
	}
	if ip.Loads != 4 || ip.PowPassed != 3 || ip.CaptchaShown != 1 || ip.Passes != 2 || ip.PassPow != 1 || ip.PassBoth != 1 || ip.PassCaptcha != 0 {
		t.Errorf("ip row lost stages / pass kinds: %+v", ip)
	}
	if fp.Loads != 20 || fp.PowPassed != 12 || fp.CaptchaShown != 2 || fp.Passes != 11 || fp.PassPow != 10 || fp.PassCaptcha != 1 || fp.DistinctIPs != 5 {
		t.Errorf("ja4 row lost stages / pass kinds: %+v", fp)
	}
	// ... and they score: the model's medium (2) for the address, low (1)
	// for the fingerprint, nothing else on this evidence.
	if ip.Score != 2 || fp.Score != 1 {
		t.Errorf("pick scores: ip=%d ja4=%d, want 2 and 1", ip.Score, fp.Score)
	}
}

// A carried pick's evidence is this run's, not the run's that stored it: a
// pick stored with zero stages (an earlier build) reads the pool's counts
// after the next merge, and a pick that has left the pool -- the window's
// busiest actors -- is dropped rather than shown with a stale range
// (2026-09-13: stored picks read "JS 0 · PoW 0" though the events were
// there, one of them from a window two days gone).
func TestMergeRefreshesCarriedPicksFromPool(t *testing.T) {
	prev := Stored{At: time.Now().Add(-time.Hour), Reviews: map[string]Review{
		"198.51.100.40": {Target: "198.51.100.40", Priority: "high", Reasoning: "kept note"},
		"198.51.100.41": {Target: "198.51.100.41", Priority: "low", Reasoning: "left the pool"},
	}, Nominated: []Candidate{
		{Type: "ip", Target: "198.51.100.40", Scope: "ip_only", Nominated: true, Serves: 132, Passes: 27},
		{Type: "ip", Target: "198.51.100.41", Scope: "ip_only", Nominated: true, Serves: 40, Passes: 9, Loads: 5},
	}}
	pool := Pool{IPs: []PoolIP{{IP: "198.51.100.40", Requests: 700, Serves: 540, JSLoaded: 106, PowPassed: 100, Passes: 100, PassPow: 100, ASNOrg: "ExampleNet",
		FirstSeen: "2026-09-12 01:44:00.000", LastSeen: "2026-09-13 01:44:00.000"}}}
	got := Merge(prev, nil, Result{}, pool, nil, map[string]bool{})
	if len(got.Nominated) != 1 || got.Nominated[0].Target != "198.51.100.40" {
		t.Fatalf("only the pick still in the pool is carried: %+v", got.Nominated)
	}
	n := got.Nominated[0]
	if n.Serves != 540 || n.Passes != 100 || n.Loads != 106 || n.PowPassed != 100 || n.PassPow != 100 || n.ASNOrg != "ExampleNet" {
		t.Errorf("the carried pick carries the pool's evidence: %+v", n)
	}
	if n.Score != 5 || !hasSignal(n, "high_volume") || !hasSignal(n, "ai_pick") {
		t.Errorf("the carried pick is re-scored from the refreshed evidence: score=%d signals=%+v (want 5: high_volume 2 + high 3)", n.Score, n.Signals)
	}
	if n.FirstTs == 0 || n.LastTs == 0 || n.FirstSeen != "2026-09-12 01:44" {
		t.Errorf("the carried pick's range goes through dbTime (compact text + unix time): %q %d %q %d", n.FirstSeen, n.FirstTs, n.LastSeen, n.LastTs)
	}
	if got.Reviews["198.51.100.40"].Reasoning != "kept note" {
		t.Error("the model's note is kept while the evidence is refreshed")
	}
	if _, ok := got.Reviews["198.51.100.41"]; ok {
		t.Error("the dropped pick's note is not carried either")
	}
}

// A pick scores like a candidate: the engine's rules on the pool's evidence
// plus the model's priority (high 3 / medium 2 / low 1) as the ai_pick
// signal -- so a pick sits in the list where its score puts it (operator,
// 2026-09-13: "ai pickup にも score をつけられる？").
func TestPickScoreCombinesEngineRulesAndPriority(t *testing.T) {
	pool := Pool{IPs: []PoolIP{
		// A hosting farm running a browser and passing at volume: the
		// engine's passing_hosting (4) + hosting_network_browser (2) +
		// high_volume (2), and the model's high (3).
		{IP: "198.51.100.50", Requests: 700, Serves: 540, JSLoaded: 106, PowPassed: 100, Passes: 100, PassPow: 100, UA: "Mozilla/5.0 (X11)", ASNOrg: "Amazon.com, Inc."},
		// Nothing the engine flags: the model's low alone (1).
		{IP: "198.51.100.51", Requests: 9, Serves: 6, Passes: 2, PassPow: 2, UA: "Mozilla/5.0"},
	}}
	res := Result{Nominations: []Nomination{
		{Target: "198.51.100.50", Type: "ip", Priority: "high", Reasoning: "farm"},
		{Target: "198.51.100.51", Type: "ip", Priority: "low", Reasoning: "meh"},
	}}
	rows, _ := NominatedRows(res, pool)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
	farm, meh := rows[0], rows[1]
	if farm.Score != 11 || !hasSignal(farm, "passing_hosting") || !hasSignal(farm, "high_volume") || !hasSignal(farm, "ai_pick") {
		t.Errorf("farm: score=%d signals=%+v, want 11 with passing_hosting / high_volume / ai_pick", farm.Score, farm.Signals)
	}
	if meh.Score != 1 || len(meh.Signals) != 1 || meh.Signals[0].ID != "ai_pick" || meh.Signals[0].Weight != 1 {
		t.Errorf("meh: score=%d signals=%+v, want 1 from ai_pick alone", meh.Score, meh.Signals)
	}
	if farm.Attention() != true || meh.Attention() != true {
		t.Error("a pick is always shown, whatever its score")
	}
	// The page's ordering puts the farm above an engine row of score 6 and
	// the low pick below it.
	rows = append(rows, Candidate{Type: "ip", Target: "203.0.113.9", Score: 6, Serves: 3000})
	SortByAttention(rows)
	if rows[0].Target != "198.51.100.50" || rows[1].Target != "203.0.113.9" || rows[2].Target != "198.51.100.51" {
		t.Errorf("order by score: %s %s %s", rows[0].Target, rows[1].Target, rows[2].Target)
	}
}

// The candidates go to the provider in batches, in parallel: fourteen rows
// are three requests that overlap in time, every row gets its review, the
// pool rides with one request only, and a nomination that names a row of
// another batch is dropped (that row has its own review).
func TestReviewBatchesRunInParallel(t *testing.T) {
	var calls, withPool int32
	var mu sync.Mutex
	var starts []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		msgs, _ := body["messages"].([]any)
		text, _ := msgs[0].(map[string]any)["content"].(string)
		bundle := text[strings.Index(text, "{"):]
		bundle = bundle[:strings.LastIndex(bundle, "}")+1]
		var sent struct {
			Candidates []struct{ Target string } `json:"candidates"`
			Pool       json.RawMessage           `json:"pool"`
		}
		_ = json.Unmarshal([]byte(bundle), &sent)
		if len(sent.Pool) > 0 {
			atomic.AddInt32(&withPool, 1)
		}
		time.Sleep(250 * time.Millisecond)
		var reviews []string
		for _, c := range sent.Candidates {
			reviews = append(reviews, `{"target":"`+c.Target+`","priority":"low","reasoning":"batch"}`)
		}
		// Every batch tries to nominate the first candidate of the run (a
		// row of batch one) and a pool row; only the pool batch's pool row
		// survives.
		reply := `{"reviews":[` + strings.Join(reviews, ",") + `],"nominations":[{"target":"203.0.113.101","type":"ip","priority":"high","reasoning":"dup"},{"target":"198.51.100.7","type":"ip","priority":"medium","reasoning":"from the pool"}]}`
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"stop_reason":"end_turn","usage":{"input_tokens":100,"output_tokens":10},"content":[{"type":"text","text":` + strconv.Quote(reply) + `}]}`))
	}))
	defer srv.Close()
	var cands []Candidate
	for i := 0; i < 14; i++ {
		cands = append(cands, Candidate{Type: "ip", Target: fmt.Sprintf("203.0.113.%d", 101+i), Score: 6, Serves: 40, Signals: []Signal{{ID: "challenge_hammering"}}})
	}
	pool := Pool{IPs: []PoolIP{{IP: "198.51.100.7", Requests: 900, Serves: 800, Passes: 20, PassPow: 20}}}
	cfg := settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: srv.URL}
	t0 := time.Now()
	res, err := ReviewWithPool(context.Background(), cfg, cands, pool, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&calls); got != 3 || res.Batches != 3 {
		t.Errorf("14 candidates in batches of 6 = 3 requests, got %d (Batches=%d)", got, res.Batches)
	}
	if time.Since(t0) > 600*time.Millisecond {
		t.Errorf("three 250ms requests must overlap: took %s", time.Since(t0))
	}
	if len(res.Reviews) != 14 {
		t.Errorf("every candidate reviewed once: %d", len(res.Reviews))
	}
	if atomic.LoadInt32(&withPool) != 1 {
		t.Errorf("the pool rides with exactly one request, got %d", withPool)
	}
	if len(res.Nominations) != 1 || res.Nominations[0].Target != "198.51.100.7" {
		t.Errorf("only the pool row is nominated (the candidate has its own review): %+v", res.Nominations)
	}
	if res.Usage.Input != 300 || res.Usage.Output != 30 {
		t.Errorf("usage summed over the batches: %+v", res.Usage)
	}
}

// The model gets the paths a client asked for without their query strings:
// a visitor's mail address or a sign-in token travels there.  What is the same
// without it is one path.
func TestBundleLeavesTheQueryOut(t *testing.T) {
	counted := Candidate{Type: "ip", Target: "203.0.113.10", DistinctPaths: 40, Paths: []PathCount{
		{Path: "/reset?token=s3cret-token", Hits: 5}, {Path: "/search?q=alice@example.test", Hits: 3}, {Path: "/reset?token=0ther", Hits: 2}, {Path: "/plain", Hits: 1}}}
	stored := Candidate{Type: "ip", Target: "203.0.113.11", SamplePaths: []string{"/reset?token=s3cret-token", "/a"}}
	b, err := json.Marshal(buildBundle([]Candidate{counted, stored}))
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"token", "alice", "?"} {
		if strings.Contains(string(b), gone) {
			t.Errorf("%q went to the model: %s", gone, b)
		}
	}
	for _, want := range []string{
		`"paths":[{"path":"/reset","hits":7},{"path":"/search","hits":3},{"path":"/plain","hits":1}],"distinct_paths":40`,
		`"paths":[{"path":"/reset"},{"path":"/a"}]`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the bundle lacks %s: %s", want, b)
		}
	}
	// The row itself keeps the address: the page shows the operator all of it.
	if counted.Paths[0].Path != "/reset?token=s3cret-token" {
		t.Error("the row lost its query strings with the bundle's")
	}
}

// The part of a review's prompt the provider read from its cache is counted
// apart, as a question's is, down to the run log: it has a price of its own.
func TestReviewCountsTheCachedPrompt(t *testing.T) {
	useCatalog(t, map[string]aicatalog.Model{
		"m-openai":    {Provider: "openai", In: 1, Out: 10, CacheRead: 0.1},
		"m-anthropic": {Provider: "anthropic", In: 1, Out: 10, CacheRead: 0.1, CacheWrite: 1.25},
	})
	const answer = `"{\"reviews\":[{\"target\":\"203.0.113.10\",\"priority\":\"high\",\"reasoning\":\"r\"}]}"`
	for _, c := range []struct {
		provider, body string
		want           Usage
		usd            float64
	}{
		{"openai", `{"choices":[{"message":{"content":` + answer + `}}],"usage":{"prompt_tokens":1000000,"completion_tokens":100000,"prompt_tokens_details":{"cached_tokens":800000}}}`,
			Usage{Input: 1_000_000, Output: 100_000, CacheRead: 800_000}, 0.2*1 + 0.8*0.1 + 1},
		{"anthropic", `{"stop_reason":"end_turn","content":[{"type":"text","text":` + answer + `}],"usage":{"input_tokens":100000,"output_tokens":100000,"cache_read_input_tokens":800000,"cache_creation_input_tokens":100000}}`,
			Usage{Input: 1_000_000, Output: 100_000, CacheRead: 800_000, CacheWrite: 100_000}, 0.1*1 + 0.8*0.1 + 0.1*1.25 + 1},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("content-type", "application/json")
			_, _ = w.Write([]byte(c.body))
		}))
		cfg := settings.AIAdvisorConfig{Enabled: true, Provider: c.provider, APIKey: "k", Endpoint: srv.URL, Model: "m-" + c.provider}
		sent := sampleCandidates()
		res, err := ReviewWithPool(context.Background(), cfg, sent, Pool{}, "")
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", c.provider, err)
		}
		if res.Usage != c.want {
			t.Errorf("%s: usage %+v, want %+v", c.provider, res.Usage, c.want)
		}
		d := newTestDB(t)
		key := "w1440|" + c.provider + "|cached"
		st := Merge(Stored{}, sent, res, Pool{}, nil, nil)
		st.Model = cfg.Model
		StoreLast(d, key, st)
		if tot := Totals(d, time.Now().Add(-time.Hour)); tot.CacheReadTokens != int64(c.want.CacheRead) || tot.CacheWriteTokens != int64(c.want.CacheWrite) || math.Abs(tot.CostUSD-c.usd) > 1e-9 {
			t.Errorf("%s: the run log says %+v, want $%.4f", c.provider, tot, c.usd)
		}
		ForgetInMemory()
		if back, ok := LastResult(d, key); !ok || back.CacheRead != c.want.CacheRead || back.CacheWrite != c.want.CacheWrite {
			t.Errorf("%s: read back %+v", c.provider, back)
		}
	}
}

// ChatTotals is the questions alone, however many reviews ran beside them.
func TestChatTotalsCountTheQuestions(t *testing.T) {
	useCatalog(t, map[string]aicatalog.Model{"m1": {Provider: "anthropic", In: 1, Out: 10}})
	d := newTestDB(t)
	cfg := settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Model: "m1"}
	StoreLast(d, ResultKey(cfg, 1440, "ja"), Stored{At: time.Now(), Model: "m1", Reviewed: 3, InTokens: 1_000_000})
	RecordChatRun(d, cfg, ChatResult{Usage: Usage{Input: 1_000_000, Output: 100_000}}, nil)
	RecordChatRun(d, cfg, ChatResult{Usage: Usage{Input: 500_000}}, nil)
	RecordChatRun(d, cfg, ChatResult{}, errors.New("the provider refused"))
	since := time.Now().Add(-time.Hour)
	if got := ChatTotals(d, since); got.Runs != 3 || got.Failed != 1 || got.PricedRuns != 2 || math.Abs(got.CostUSD-2.5) > 1e-9 {
		t.Errorf("the questions: %+v, want 3 runs, 2 priced, $2.50", got)
	}
	if got := Totals(d, since); got.Runs != 4 || math.Abs(got.CostUSD-3.5) > 1e-9 {
		t.Errorf("everything: %+v, want 4 runs, $3.50", got)
	}
	if got := ChatTotals(d, time.Now().Add(time.Hour)); got.Runs != 0 || got.PricedRuns != 0 {
		t.Errorf("nothing since: %+v", got)
	}
}
