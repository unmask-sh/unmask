package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/advisor"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

func advisorPage(t *testing.T, h *Handler, query string) string {
	t.Helper()
	rr := httptest.NewRecorder()
	h.AdminAdvisorIndex(rr, jaRequest(http.MethodGet, "/unmask/admin/advisor/?window=24"+query, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d", rr.Code)
	}
	return rr.Body.String()
}

// "No candidates: nothing crossed the thresholds" is a finding.  With a list
// that is still computed, one that failed, or one whose every candidate the
// default view hides, the page said it all the same.
func TestAdvisorSaysNoCandidatesOnlyWhenThereAreNone(t *testing.T) {
	empty := i18n.T(i18n.LangJA, "advisor.empty")
	t.Run("none", func(t *testing.T) {
		h := newTestHandler(t)
		advisor.ResetCandidateCache()
		if body := advisorPage(t, h, ""); !strings.Contains(body, empty) || strings.Contains(body, `class="hidden-note"`) {
			t.Error("an empty window does not say there are no candidates")
		}
	})
	t.Run("only hidden ones", func(t *testing.T) {
		h := newTestHandler(t)
		advisor.ResetCandidateCache()
		seedEvents(t, h, "203.0.113.81", "Mozilla/5.0", "serve", `{"orig_path":"/.env"}`, 4)
		body := advisorPage(t, h, "")
		if strings.Contains(body, "203.0.113.81") {
			t.Fatal("the lone probe is shown by default: the page has nothing hidden to test")
		}
		if strings.Contains(body, empty) {
			t.Error("the page says no candidate was found, and hides one")
		}
		if !strings.Contains(body, i18n.Tf(i18n.LangJA, "advisor.hidden_note", 1)) || !strings.Contains(body, `/admin/advisor/?window=24&amp;min=all">`) {
			t.Error("the page does not say how many it hides, or how to see them")
		}
		if all := advisorPage(t, h, "&min=all"); !strings.Contains(all, "203.0.113.81") || strings.Contains(all, `class="hidden-note"`) {
			t.Error("the full list does not show it")
		}
	})
	t.Run("being computed", func(t *testing.T) {
		h := newTestHandler(t)
		advisor.ResetCandidateCache()
		defer advisor.SetComputeWaitForTest(0)()
		body := advisorPage(t, h, "")
		if !strings.Contains(body, `id="adv-computing"`) {
			t.Skip("the list landed before the page was drawn")
		}
		if strings.Contains(body, empty) {
			t.Error("the page says no candidate was found while it is still looking")
		}
	})
	t.Run("failed", func(t *testing.T) {
		h := newTestHandler(t)
		advisor.ResetCandidateCache()
		if _, err := h.DB.Exec(`ALTER TABLE unmask_event RENAME TO unmask_event_gone`); err != nil {
			t.Fatal(err)
		}
		body := advisorPage(t, h, "")
		if !strings.Contains(body, `class="banner bad">`+i18n.T(i18n.LangJA, "advisor.engine_err")) {
			t.Fatal("the page does not say that the extraction failed")
		}
		if strings.Contains(body, empty) {
			t.Error("the page says no candidate was found after it could not look")
		}
	})
}

// A client a rule refuses: its blocked pages are counted apart from the
// challenges, and what stops it is named.
func TestAdvisorShowsRefusalsApart(t *testing.T) {
	h := newTestHandler(t)
	advisor.ResetCandidateCache()
	seedEvents(t, h, "203.0.113.82", "curl/8", "serve", `{"orig_path":"/.env","force_reason":"geo_deny","deny":1}`, 4)
	seedEvents(t, h, "203.0.113.83", "curl/8", "serve", `{"orig_path":"/.git/config","force_reason":"none"}`, 40)
	seedEvents(t, h, "203.0.113.83", "curl/8", "serve", `{"orig_path":"/","force_reason":"banned","ban":1,"deny":1}`, 7)
	body := advisorPage(t, h, "&min=all")
	row := func(ip string) string {
		i := strings.Index(body, `<span class="ipclick" data-ip="`+ip+`">`)
		if i < 0 {
			t.Fatalf("%s has no row", ip)
		}
		return body[i : i+strings.Index(body[i:], "</tr>")]
	}
	refused := row("203.0.113.82")
	for _, want := range []string{
		`<span class="state contained">` + i18n.T(i18n.LangJA, "advisor.state.refused") + `</span>`,
		`<div class="tf-main"><strong>0</strong> 配信`,
		`昇格 geo_deny 4</span>`,
		`<span class="tf-stage">JS 0 · 未実行 0</span><span class="tf-stage">遮断 4</span>`,
	} {
		if !strings.Contains(refused, want) {
			t.Errorf("the refused client's row has no %q:\n%s", want, refused)
		}
	}
	both := row("203.0.113.83")
	for _, want := range []string{
		`<span class="state contained">` + i18n.T(i18n.LangJA, "advisor.state.contained") + `</span>`,
		`<div class="tf-main"><strong>40</strong> 配信`,
		`<span class="tf-stage">JS 0 · 未実行 40</span><span class="tf-stage">遮断 7</span>`,
		"challenge を 40 回配信、JS は一度も実行されず",
	} {
		if !strings.Contains(both, want) {
			t.Errorf("the row of the client that got challenges too has no %q:\n%s", want, both)
		}
	}
}

// advisorRow is the page's table row for the address.
func advisorRow(t *testing.T, body, ip string) string {
	t.Helper()
	i := strings.Index(body, `data-ip="`+ip+`"`)
	if i < 0 {
		return ""
	}
	return body[i : i+strings.Index(body[i:], "</tr>")]
}

// More candidates than the page's rows: the default view takes the most urgent
// of those worth attention, says how many more there are, and offers the rest
// under "all".  It cut the whole list first, and low scores that come ahead in
// the order (whatever passes does) pushed rows worth attention out of sight,
// and out of what the model was asked about.
func TestAdvisorListsTheRowsWorthAttention(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.AIAdvisor = settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: "http://127.0.0.1:9"}
	h.settingsPtr.Store(&cur)
	// Low scores that pass, and as many again as the page has rows, plus two,
	// that pass at a volume.
	const low, loud = 3, advisor.PageRows + 2
	for i := 1; i <= low; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		seedEvents(t, h, ip, "curl/8", "serve", `{"orig_path":"/.env"}`, 4)
		seedEvents(t, h, ip, "curl/8", "bv_pow_only", `{}`, 4)
	}
	for i := 1; i <= loud; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		seedEvents(t, h, ip, "curl/8", "serve", `{"orig_path":"/.env"}`, advisor.VolumeServes+loud-i) // the first the most
		seedEvents(t, h, ip, "curl/8", "bv_pow_only", `{}`, 200)
	}
	advisor.ResetCandidateCache()
	key := advisor.ResultKey(cur.AIAdvisor, 24*60, string(i18n.LangJA))
	advisor.StoreLast(h.DB, key, advisor.Stored{At: time.Now(), Model: "m", Reviews: map[string]advisor.Review{}})

	note := i18n.Tf(i18n.LangJA, "advisor.beyond_note", advisor.PageRows, 2)
	missing := i18n.T(i18n.LangJA, "advisor.ai_missing")
	body := advisorPage(t, h, "")
	for i := 1; i <= loud; i++ {
		if row := advisorRow(t, body, fmt.Sprintf("203.0.113.%d", i)); (row != "") != (i <= advisor.PageRows) {
			t.Errorf("the default view, row %d: listed %v", i, row != "")
		} else if row != "" && (!strings.Contains(row, missing) || !strings.Contains(row, `data-ai="1"`)) {
			t.Errorf("row %d is one a run asks about, and does not say so", i)
		}
	}
	if !strings.Contains(body, note) || !strings.Contains(body, i18n.Tf(i18n.LangJA, "advisor.hidden_note", low)) {
		t.Error("the page does not say what it leaves out")
	}
	all := advisorPage(t, h, "&min=all")
	for i := 1; i <= loud; i++ {
		row := advisorRow(t, all, fmt.Sprintf("203.0.113.%d", i))
		if row == "" {
			t.Errorf("under all, row %d is missing", i)
		} else if asked := strings.Contains(row, missing) && strings.Contains(row, "badge-new"); asked != (i <= advisor.PageRows) {
			t.Errorf("under all, row %d says a run would review it: %v", i, asked)
		}
	}
	if advisorRow(t, all, "198.51.100.1") == "" || strings.Contains(all, note) || strings.Contains(all, `class="hidden-note"`) {
		t.Error("the full view: not everything, or a note on what it leaves out")
	}
	// What a run would send is those rows, neither fewer nor others.
	prep, err := h.planAdvisorAI(context.Background(), cur.AIAdvisor, 24, string(i18n.LangJA))
	if err != nil {
		t.Fatal(err)
	}
	if len(prep.send) != advisor.PageRows || prep.send[0].Target != "203.0.113.1" || !prep.send[advisor.PageRows-1].Attention() {
		t.Errorf("a run sends %d rows", len(prep.send))
	}
	// Dismissing one brings the next up, as the note says.
	dismissAdvice(t, h, "203.0.113.1")
	body = advisorPage(t, h, "")
	if advisorRow(t, body, "203.0.113.1") != "" || advisorRow(t, body, fmt.Sprintf("203.0.113.%d", advisor.PageRows+1)) == "" {
		t.Error("a row was dismissed, and the next one did not come up")
	}
	if !strings.Contains(body, i18n.Tf(i18n.LangJA, "advisor.beyond_note", advisor.PageRows, 1)) {
		t.Error("the note does not say that one is left")
	}
}

// dismissAdvice puts the operator's dismissal of an address on record.
func dismissAdvice(t *testing.T, h *Handler, ip string) {
	t.Helper()
	if err := h.DB.Gorm.Create(&db.AdvisorDismiss{TargetType: "ip", Target: ip, DismissedAt: time.Now().Unix()}).Error; err != nil {
		t.Fatal(err)
	}
}

// Under "all" is every candidate there is.  The list kept sixty of them,
// dismissed ones included: with those sixty dismissed the page said that there
// were no candidates, whatever came after them.
func TestAdvisorListReachesTheLastCandidate(t *testing.T) {
	h := newTestHandler(t)
	const n = 3*advisor.PageRows + 5
	addr := func(i int) string { return fmt.Sprintf("203.0.113.%d", i) }
	for i := 1; i <= n; i++ {
		seedEvents(t, h, addr(i), "curl/8", "serve", `{"orig_path":"/.env"}`, 4)
	}
	advisor.ResetCandidateCache()
	// The addresses, and the fingerprint they share.
	if got := strings.Count(advisorPage(t, h, "&min=all"), `class="ttype ttype-`); got != n+1 {
		t.Errorf("%d rows under all, want %d", got, n+1)
	}
	if !strings.Contains(advisorPage(t, h, ""), i18n.Tf(i18n.LangJA, "advisor.hidden_note", n+1)) {
		t.Error("the default view does not count every row it hides")
	}
	for i := 1; i < n; i++ {
		dismissAdvice(t, h, addr(i))
	}
	if body := advisorPage(t, h, "&min=all"); advisorRow(t, body, addr(n)) == "" || strings.Contains(body, i18n.T(i18n.LangJA, "advisor.empty")) {
		t.Error("the others are dismissed, and the one that is left is not on the page")
	}
}

// A window with more candidates than the extraction reads says so, in either
// view: what it lists and counts is of those it read.
func TestAdvisorSaysWhenTheWindowHoldsMore(t *testing.T) {
	h := newTestHandler(t)
	note := i18n.Tf(i18n.LangJA, "advisor.full_note", advisor.ReadIPs, advisor.ReadJA4s)
	for i := 1; i <= advisor.ReadIPs; i++ {
		seedEvents(t, h, fmt.Sprintf("203.0.113.%d", i), "curl/8", "serve", `{"orig_path":"/.env"}`, 4)
		if i < advisor.ReadIPs-1 {
			continue
		}
		advisor.ResetCandidateCache()
		for _, view := range []string{"", "&min=all"} {
			if got := strings.Contains(advisorPage(t, h, view), note); got != (i == advisor.ReadIPs) {
				t.Errorf("%d addresses, view %q: the page says that there may be more: %v", i, view, got)
			}
		}
	}
	// With every one of those dismissed it does not say that there are none.
	if err := h.DB.Gorm.Create(&db.AdvisorDismiss{TargetType: "ja4", Target: "t13d_x", DismissedAt: time.Now().Unix()}).Error; err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= advisor.ReadIPs; i++ {
		dismissAdvice(t, h, fmt.Sprintf("203.0.113.%d", i))
	}
	body := advisorPage(t, h, "&min=all")
	if strings.Contains(body, `class="ttype ttype-`) || !strings.Contains(body, note) || !strings.Contains(body, i18n.T(i18n.LangJA, "advisor.empty_full")) || strings.Contains(body, i18n.T(i18n.LangJA, "advisor.empty")) {
		t.Error("every address read is dismissed, and the page says that nothing in the window crossed the thresholds")
	}
}

// A run leaves the dismissed out, so a dismissed row does not say it is new,
// nor that asking again brings it a review: pressed as often as one likes, it
// did not.  A review from before the dismissal stays on it.
func TestAdvisorDismissedRowPromisesNoReview(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.AIAdvisor = settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: "http://127.0.0.1:9"}
	h.settingsPtr.Store(&cur)
	for _, ip := range []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"} {
		seedEvents(t, h, ip, "curl/8", "serve", `{"orig_path":"/.env"}`, advisor.ContainedVolumeServes)
	}
	advisor.ResetCandidateCache()
	key := advisor.ResultKey(cur.AIAdvisor, 24*60, string(i18n.LangJA))
	advisor.StoreLast(h.DB, key, advisor.Stored{At: time.Now(), Model: "m", Reviews: map[string]advisor.Review{
		"203.0.113.12": {Target: "203.0.113.12", Priority: "low", Reasoning: "from before the dismissal"}}})
	for _, ip := range []string{"203.0.113.11", "203.0.113.12"} {
		dismissAdvice(t, h, ip)
	}
	missing := i18n.T(i18n.LangJA, "advisor.ai_missing")
	body := advisorPage(t, h, "&show_dismissed=1")
	if row := advisorRow(t, body, "203.0.113.10"); !strings.Contains(row, missing) || !strings.Contains(row, "badge-new") {
		t.Error("the open row does not say it has no review yet")
	}
	for _, ip := range []string{"203.0.113.11", "203.0.113.12"} {
		row := advisorRow(t, body, ip)
		if !strings.Contains(row, `class="state dismissed"`) {
			t.Fatalf("%s is not listed as dismissed", ip)
		}
		if strings.Contains(row, missing) || strings.Contains(row, "badge-new") || strings.Contains(row, `data-ai="1"`) {
			t.Errorf("%s was dismissed, and its row promises a review", ip)
		}
	}
	if !strings.Contains(advisorRow(t, body, "203.0.113.12"), "from before the dismissal") {
		t.Error("the review from before the dismissal is gone")
	}
	prep, err := h.planAdvisorAI(context.Background(), cur.AIAdvisor, 24, string(i18n.LangJA))
	if err != nil {
		t.Fatal(err)
	}
	if len(prep.send) != 1 || prep.send[0].Target != "203.0.113.10" {
		t.Errorf("a run sends %d rows, want the open one", len(prep.send))
	}
}

// What the model picked is on the page even when the engine has the address in
// its own list at a score too low to show: one row, marked as the pick.
func TestAdvisorPickOfALowScoreIsShown(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.AIAdvisor = settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: "http://127.0.0.1:9"}
	h.settingsPtr.Store(&cur)
	seedEvents(t, h, "203.0.113.30", "curl/8", "serve", `{"orig_path":"/.env"}`, 4)
	seedEvents(t, h, "203.0.113.30", "curl/8", "bv_pow_only", `{}`, 4)
	advisor.ResetCandidateCache()
	if body := advisorPage(t, h, ""); advisorRow(t, body, "203.0.113.30") != "" {
		t.Fatal("the engine's own row is shown by default: nothing to test")
	}
	pick := advisor.Candidate{Type: "ip", Target: "203.0.113.30", Scope: "ip_only", Nominated: true, Requests: 8, Serves: 4, Passes: 4, Score: 3,
		Signals: []advisor.Signal{{ID: "ai_pick"}}, LastTs: time.Now().Unix()}
	advisor.StoreLast(h.DB, advisor.ResultKey(cur.AIAdvisor, 24*60, string(i18n.LangJA)), advisor.Stored{At: time.Now(), Model: "m",
		Nominated: []advisor.Candidate{pick},
		Reviews:   map[string]advisor.Review{"203.0.113.30": {Target: "203.0.113.30", Priority: "high", Reasoning: "one of a group"}}})
	for _, view := range []string{"", "&min=all"} {
		body := advisorPage(t, h, view)
		row := advisorRow(t, body, "203.0.113.30")
		if !strings.Contains(body, `class="ai-pick"`) || !strings.Contains(row, "one of a group") || !strings.Contains(row, "/.env") {
			t.Errorf("view %q: the pick is not on the page with its review and its paths", view)
		}
		if n := strings.Count(body, `<span class="ipclick" data-ip="203.0.113.30">`); n != 1 {
			t.Errorf("view %q: %d rows for one address", view, n)
		}
	}
}

// The same for a row worth attention that ranks below those the page lists:
// the pick was dropped for the engine's row, which the default view left out,
// so what the model picked was on no page.  Among the listed ones it is the
// engine's row, with the review.
func TestAdvisorPickBelowTheListedRows(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.AIAdvisor = settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: "http://127.0.0.1:9"}
	h.settingsPtr.Store(&cur)
	const rows = advisor.PageRows + 2
	addr := func(i int) string { return fmt.Sprintf("203.0.113.%d", i) }
	for i := 1; i <= rows; i++ {
		seedEvents(t, h, addr(i), "curl/8", "serve", `{"orig_path":"/.env"}`, advisor.VolumeServes+rows-i) // the first the most
		seedEvents(t, h, addr(i), "curl/8", "bv_pow_only", `{}`, 200)
	}
	advisor.ResetCandidateCache()
	st := advisor.Stored{At: time.Now(), Model: "m", Reviews: map[string]advisor.Review{}}
	for _, i := range []int{1, rows} {
		st.Nominated = append(st.Nominated, advisor.Candidate{Type: "ip", Target: addr(i), Scope: "ip_only", Nominated: true, Requests: 900, Serves: 700, Passes: 200, Score: 6,
			Signals: []advisor.Signal{{ID: "ai_pick"}}, LastTs: time.Now().Unix()})
		st.Reviews[addr(i)] = advisor.Review{Target: addr(i), Priority: "high", Reasoning: "one of a group"}
	}
	advisor.StoreLast(h.DB, advisor.ResultKey(cur.AIAdvisor, 24*60, string(i18n.LangJA)), st)
	for _, view := range []string{"", "&min=all"} {
		body := advisorPage(t, h, view)
		for _, i := range []int{1, rows} {
			if n := strings.Count(body, `<span class="ipclick" data-ip="`+addr(i)+`">`); n != 1 {
				t.Errorf("view %q: %d rows for %s", view, n, addr(i))
			} else if !strings.Contains(advisorRow(t, body, addr(i)), "one of a group") {
				t.Errorf("view %q: %s is without its review", view, addr(i))
			}
		}
		if n := strings.Count(body, `class="ai-pick"`); n != 1 {
			t.Errorf("view %q: %d rows are marked as picks, want the one below the engine's own", view, n)
		}
	}
	// The next run keeps it a pick, and asks about the engine's.
	prep, err := h.planAdvisorAI(context.Background(), cur.AIAdvisor, 24, string(i18n.LangJA))
	if err != nil {
		t.Fatal(err)
	}
	if !prep.current[addr(1)] || prep.current[addr(rows)] || len(prep.current) != advisor.PageRows {
		t.Errorf("a run counts %d rows as the engine's own, the first %v, the last %v", len(prep.current), prep.current[addr(1)], prep.current[addr(rows)])
	}
}
