package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/advisor"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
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
