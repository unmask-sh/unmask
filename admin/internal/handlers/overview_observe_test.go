package handlers

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// observeHandler builds a handler on a migrated DB, in monitor mode or not.
func observeHandler(t *testing.T, observe bool) *Handler {
	t.Helper()
	conn, err := db.Open(settings.DB{
		Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "o.sqlite"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	h := &Handler{DB: conn, UserRepo: &user.Repository{DB: conn}}
	var s settings.Settings
	s.Secret.BVSecret = "test-secret"
	s.Secret.AdminSecret = "test-admin-secret"
	if observe {
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
	}
	h.SetSettings(s)
	return h
}

// seedModuleLog writes this minute's access-log counts, by kind, the way the
// aggregator files them: in monitor mode nginx lets a judged request through,
// logs ob=1, and the line lands under observe_pass.
func seedModuleLog(t *testing.T, h *Handler, kinds map[string]int) {
	t.Helper()
	now := time.Now().Unix() / 60
	for kind, cnt := range kinds {
		if _, err := h.DB.Exec(`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'default', ?, ?)`,
			now, kind, cnt); err != nil {
			t.Fatal(err)
		}
	}
}

func renderOverview(t *testing.T, h *Handler) string {
	t.Helper()
	r := jaRequest(http.MethodGet, "/unmask/admin/", nil)
	r.AddCookie(issueSessionCookie(h.adminSecret(), "/unmask", 1, "superadmin", false, false, stampOf(t, h, 1)))
	// The handler is called without AuthMiddleware, so the account goes
	// into the context here: the reasons card draws its links to bot hunt
	// and the settings for an administrator only.
	r = asRole(r, "superadmin")
	rr := httptest.NewRecorder()
	h.AdminTopOverview(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("overview status %d", rr.Code)
	}
	return rr.Body.String()
}

// heroHasObserveClass reports whether the hero DIV carries the observe class.
// Scoped to the element: the stylesheet in the same document defines
// .hero-observe, so a substring search over the page matches either way.
func heroHasObserveClass(body string) bool {
	m := regexp.MustCompile(`<div class="hero([^"]*)"`).FindStringSubmatch(body)
	return m != nil && strings.Contains(m[1], "hero-observe")
}

// heroValue reads the big number out of the hero card.
func heroValue(body string) string {
	m := regexp.MustCompile(`(?s)<div class="value">(.*?)</div>`).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(m[1], ""))
}

// TestObserveModeDoesNotClaimQuiet: in observe mode no challenge is ever fired,
// so "challenges fired minus challenges passed" is structurally zero -- and the
// card then announced "all quiet, no attacks" to an install being scanned
// continuously.  On the host where this surfaced, the headline read 0 while the
// judgement log held tens of thousands of bot verdicts.
func TestObserveModeDoesNotClaimQuiet(t *testing.T) {
	h := observeHandler(t, true)
	seedModuleLog(t, h, map[string]int{"total": 20, "observe_pass": 12})
	body := renderOverview(t, h)

	if strings.Contains(body, "攻撃はゼロ") || strings.Contains(body, "no attacks") {
		t.Error("observe mode still tells the operator there are no attacks")
	}
	if got := heroValue(body); got != "12件" {
		t.Errorf("hero value = %q, want the 12 judgements it would have stopped", got)
	}
	// The card must say the stopping is switched off, or the number reads as
	// though unmask acted on it.
	if !strings.Contains(body, "監視モード") {
		t.Error("the card does not say observe mode is on")
	}
	if !heroHasObserveClass(body) {
		t.Error("the card keeps the defending-red styling while defence is off")
	}
}

// TestLiveModeKeepsTheOriginalHeadline: with observe mode off the card answers
// its original question, and an install with genuinely no blocks may still say
// so.
func TestLiveModeKeepsTheOriginalHeadline(t *testing.T) {
	h := observeHandler(t, false)
	body := renderOverview(t, h)

	if strings.Contains(body, "監視モード") {
		t.Error("a live install is labelled observe mode")
	}
	if heroHasObserveClass(body) {
		t.Error("a live install got the observe styling")
	}
	if got := heroValue(body); got != "0件" {
		t.Errorf("hero value = %q, want 0 for an install with no blocks", got)
	}
}

// TestObserveCountIgnoresPassVerdicts: only judgements that would have stopped
// someone belong in the number.  Counting every observed request would report
// total traffic and overstate what going live would change.
func TestObserveCountIgnoresPassVerdicts(t *testing.T) {
	h := observeHandler(t, true)
	seedModuleLog(t, h, map[string]int{"total": 12, "observe_pass": 3, "crawler_pass": 4, "pow": 5})
	if got := heroValue(renderOverview(t, h)); got != "3件" {
		t.Errorf("hero value = %q, want only the 3 that would have been stopped", got)
	}
}

// TestObserveModeLeavesForwardAuthEventsOut: the forward-auth check recorded
// its monitor-mode judgements as events (phase=check).  That mode is gone, so
// what going live would stop is what the module logs; rows a forward-auth
// install wrote before the upgrade stay in the event log and out of this
// number.
func TestObserveModeLeavesForwardAuthEventsOut(t *testing.T) {
	h := observeHandler(t, true)
	for i := 0; i < 3; i++ {
		if _, err := h.DB.Exec(`INSERT INTO unmask_event
			(site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
			 phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
			VALUES ('','','',0,x'7f000001','','','',0,'check',0,0,'','',
			 '{"action":"challenge","observe_only":1,"would_be_action":"challenge","would_be_reason":"ua:target:http-library"}',
			 datetime('now'))`); err != nil {
			t.Fatal(err)
		}
	}
	seedModuleLog(t, h, map[string]int{"total": 9, "observe_pass": 5, "crawler_pass": 1})
	body := renderOverview(t, h)
	if !heroHasObserveClass(body) {
		t.Fatal("observe mode is on but the hero is not in its observe state")
	}
	// The value carries the unit ("5件" / "5 requests"): compare the number.
	if got := regexp.MustCompile(`^[0-9,]+`).FindString(heroValue(body)); got != "5" {
		t.Errorf("hero = %q, want 5 (the module-log passes alone)", heroValue(body))
	}
}
