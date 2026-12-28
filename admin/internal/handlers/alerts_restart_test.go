package handlers

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// overBlockAlerts is a daemon that writes its alerts to the list of h, and the
// rows of the breaker on it, the newest first, once there are want of them.
func overBlockAlerts(t *testing.T, h *Handler) (daemon func() *Handler, rows func(want int) []notice.Entry) {
	t.Helper()
	daemon = func() *Handler {
		d := failsafeHandler(t, t.TempDir())
		d.DB, d.Notices = h.DB, h.Notices
		d.Notifier = notifier.New(notifier.Config{}).WithInbox(h.Notices)
		return d
	}
	rows = func(want int) []notice.Entry {
		t.Helper()
		var out []notice.Entry
		for i := 0; i < 60; i++ {
			var err error
			if out, err = h.Notices.List(t.Context(), 1, notice.KindOverBlock, 10, 0); err != nil {
				t.Fatal(err)
			}
			if len(out) >= want {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		return out
	}
	return daemon, rows
}

// "One mail is sent when this starts, and one when it ends", and the mail
// names a restart of the daemon as a step.  The daemon that starts knows from
// the list that the alert is out: it tells the end, and does not tell the start
// a second time.
func TestTheEndOfAnOverBlockIsToldAfterARestart(t *testing.T) {
	h := failsafeHandler(t, t.TempDir())
	daemon, rows := overBlockAlerts(t, h)
	ctx := t.Context()
	now := time.Now().UTC().Add(-time.Minute)
	for i := 1; i <= 4; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		obEvent(t, h, ip, "load", "/a", "", now)
		obEvent(t, h, ip, "bv_pow_only", "/a", "", now)
		obEvent(t, h, ip, "serve", "/a", "none", now.Add(time.Second))
	}
	daemon().checkOverBlock(ctx, true)
	if r := rows(1); len(r) != 1 || !r[0].Bool("tripped") {
		t.Fatalf("the trip is not on the list: %+v", r)
	}

	// Restarted while visitors are stuck: nothing new to say.
	second := daemon()
	second.checkOverBlock(ctx, true)
	if !second.overBlockTripped.Load() {
		t.Error("visitors are stuck, and the daemon that started does not have it so")
	}
	time.Sleep(200 * time.Millisecond)
	if r := rows(1); len(r) != 1 {
		t.Errorf("a restart told the start again: %d rows", len(r))
	}

	// Restarted, and the trouble over.
	if _, err := h.DB.Exec(`UPDATE unmask_event SET date_created = datetime('now', '-1 day')`); err != nil {
		t.Fatal(err)
	}
	third := daemon()
	rename := func(from, to string) {
		t.Helper()
		if _, err := h.DB.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("unmask_notice", "unmask_notice_away") // its first pass cannot read the list, the next one can
	third.checkOverBlock(ctx, true)
	rename("unmask_notice_away", "unmask_notice")
	third.checkOverBlock(ctx, true)
	third.checkOverBlock(ctx, true)
	if r := rows(2); len(r) != 2 || r[0].Bool("tripped") {
		t.Errorf("visitors get through again, and the list's last word is that they are stuck: %+v", r)
	}

	// An alert from long ago whose end nobody told is not ended now.
	if _, err := h.DB.Exec(`DELETE FROM unmask_notice WHERE id = (SELECT MAX(id) FROM unmask_notice)`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.DB.Exec(`UPDATE unmask_notice SET created_at = created_at - 90000`); err != nil {
		t.Fatal(err)
	}
	daemon().checkOverBlock(ctx, true)
	time.Sleep(200 * time.Millisecond)
	if r := rows(1); len(r) != 1 {
		t.Errorf("the end of an alert of the day before yesterday was told: %d rows", len(r))
	}
}

// The alert says whether its pass-through is open, and comes once more where
// that opens later.  Scripts that fail a CAPTCHA can have the alert out for
// days, and nobody learned that the proof of work was off.  Ended with the
// alert, the pass-through is what the last word is about: hardly anyone was
// asked for a challenge while it was open.
func TestTheOverBlockAlertTellsOfItsPassThrough(t *testing.T) {
	h := failsafeHandler(t, t.TempDir())
	daemon, rows := overBlockAlerts(t, h)
	ctx, now := t.Context(), time.Now().UTC().Add(-time.Minute)
	start := func() *Handler {
		d := daemon()
		d.updateSettingsInMemory(func(s *settings.Settings) { s.OverBlock.AutoPassthrough = true })
		return d
	}
	said := func(n int, tripped, open bool, title, sentence string) {
		t.Helper()
		rows(n)
		time.Sleep(200 * time.Millisecond) // for one too many
		r := rows(n)
		if len(r) != n {
			t.Fatalf("%d rows on the list, want %d", len(r), n)
		}
		got, body, _ := noticeText(r[0], i18n.LangEN, "/unmask")
		if r[0].Bool("tripped") != tripped || r[0].Bool("passthrough_open") != open || got != i18n.T(i18n.LangEN, title) || !strings.HasSuffix(body, " "+i18n.T(i18n.LangEN, sentence)) {
			t.Errorf("row %d: tripped %v, open %v, %q, %q; want %v, %v, %s, %s", n, r[0].Bool("tripped"), r[0].Bool("passthrough_open"), got, body, tripped, open, title, sentence)
		}
	}

	d := start()
	for i := 1; i <= 4; i++ {
		obCaptchaFailed(t, h, fmt.Sprintf("192.0.2.%d", i), now)
	}
	d.checkOverBlock(ctx, true)
	said(1, true, false, "mail.overblock.title_tripped", "mail.overblock.passthrough_waits")

	for i := 1; i <= 4; i++ {
		obLoop(t, h, fmt.Sprintf("203.0.113.%d", i), now)
	}
	d.checkOverBlock(ctx, true)
	said(2, true, true, "mail.overblock.title_open", "mail.overblock.protection_passthrough")

	// Another look, and a restart: nothing new to say.
	d.checkOverBlock(ctx, true)
	d = start()
	d.checkOverBlock(ctx, true)
	if !d.overBlockPassthrough() {
		t.Error("restarted while visitors are stuck, and the pass-through is closed")
	}
	said(2, true, true, "mail.overblock.title_open", "mail.overblock.protection_passthrough")

	if _, err := h.DB.Exec(`UPDATE unmask_event SET date_created = datetime('now', '-1 day')`); err != nil {
		t.Fatal(err)
	}
	d.checkOverBlock(ctx, true)
	said(3, false, true, "mail.overblock.title_closed", "mail.overblock.passthrough_closed")

	// A row from before the state was recorded: with the setting on, it was
	// open for as long as the alert was out.
	for tripped, title := range map[bool]string{true: "mail.overblock.title_open", false: "mail.overblock.title_closed"} {
		old := notice.Entry{Kind: notice.KindOverBlock, Detail: map[string]any{"tripped": tripped, "auto_passthrough": true}}
		if got, _, _ := noticeText(old, i18n.LangEN, "/unmask"); got != i18n.T(i18n.LangEN, title) {
			t.Errorf("an older row, tripped %v: %q, want %s", tripped, got, title)
		}
	}
}
