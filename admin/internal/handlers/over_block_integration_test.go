package handlers

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// textMailer hands the text part of each alert mail to a channel.
type textMailer chan string

func (m textMailer) Enabled() bool                       { return true }
func (m textMailer) Send(to, subject, body string) error { return nil }
func (m textMailer) SendAlt(to, subject, text, html string) error {
	m <- text
	return nil
}

// obEvent writes one event of a page that asks for the proof of work alone.
func obEvent(t *testing.T, h *Handler, ip, phase, path, reason string, at time.Time) {
	t.Helper()
	obEventOf(t, h, settings.RateChallengePoWOnly, ip, phase, path, reason, at)
}

// obEventOf writes one challenge event for the breaker tests, of a page with
// this chain.  A pass and a failed answer carry the daemon's marks, as the
// beacon handler writes them for a pass it vouched for and an answer its
// verify refused (the breaker counts no other; over_block_beacon_test.go
// drives the handlers).
func obEventOf(t *testing.T, h *Handler, chain, ip, phase, path, reason string, at time.Time) {
	t.Helper()
	pl := map[string]any{"orig_path": path}
	if reason != "" {
		pl["force_reason"] = reason
	}
	switch phase {
	case "serve":
		pl["ch_mode"] = chain
	case "load":
		pl["chmode"] = chain
	case "verify_ng":
		pl["verify_refused"] = 1
	case "bv_pow_only", "bv_captcha_only", "bv_pow_then_captcha":
		pl["pass_verified"] = 1
	}
	if err := events.Insert(context.Background(), h.DB, &events.Event{
		IPPacked: events.PackIP(ip), Site: "s1", Phase: phase, UserAgent: "Mozilla/5.0 Chrome/126", Payload: pl, OccurredAt: at,
	}); err != nil {
		t.Fatal(err)
	}
}

// TestCheckOverBlockTripsAndPassesThrough drives the monitor end to end against
// a real (isolated) DB: a challenge loop -> checkOverBlock reads it -> the
// breaker trips -> the auto-passthrough gate ServeChallenge reads opens.
// An isolated DB is used deliberately: the signal is global, so the shared
// docker e2e would mix a synthetic loop with the other scenarios' traffic (and
// a real trip would passthrough-leak into them).
func TestCheckOverBlockTripsAndPassesThrough(t *testing.T) {
	h := newTestHandler(t)
	// On by default (Disabled=false); auto-passthrough is opted in for this test.
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.OverBlock = settings.OverBlockConfig{AutoPassthrough: true}
	})
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Minute)

	// A loop: four visitors run the challenge, pass, and are shown it again on
	// the same page a second later -- their pass is not honoured.
	for i := 1; i <= 4; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		obEvent(t, h, ip, "load", "/a", "", now)
		obEvent(t, h, ip, "bv_pow_only", "/a", "", now)
		obEvent(t, h, ip, "serve", "/a", "none", now.Add(time.Second))
	}

	h.checkOverBlock(ctx, true)
	if !h.overBlockTripped.Load() {
		t.Fatal("breaker did not trip on four visitors whose pass was not honoured")
	}
	if !h.overBlockPassthrough() {
		t.Error("overBlockPassthrough() is false while tripped + auto_passthrough -- ServeChallenge would still challenge")
	}
	hh, err := h.OverBlockHealth(ctx)
	if err != nil || !hh.Tripped || hh.Stuck != 4 || hh.Loaders != 4 || hh.StuckPct != 100 {
		t.Errorf("banner signal = %+v (%v), want 4 of 4 stuck", hh, err)
	}

	// Disabling the breaker must clear the tripped state so it can't latch (and
	// auto-passthrough recovers on the next request).
	h.updateSettingsInMemory(func(s *settings.Settings) { s.OverBlock.Disabled = true })
	h.checkOverBlock(ctx, true)
	if h.overBlockTripped.Load() {
		t.Error("disabling the breaker did not clear the tripped state")
	}
	if h.overBlockPassthrough() {
		t.Error("overBlockPassthrough() still true after the breaker was disabled")
	}
}

// obLoop: a visitor of a proof-of-work page whose pass is not honoured.
func obLoop(t *testing.T, h *Handler, ip string, at time.Time) {
	t.Helper()
	obEvent(t, h, ip, "load", "/a", "", at)
	obEvent(t, h, ip, "bv_pow_only", "/a", "", at)
	obEvent(t, h, ip, "serve", "/a", "none", at.Add(time.Second))
}

// obCaptchaFailed: a client that fails the CAPTCHA of a protected page.
func obCaptchaFailed(t *testing.T, h *Handler, ip string, at time.Time) {
	t.Helper()
	obEventOf(t, h, settings.RateChallengeCaptchaOnly, ip, "serve", "/members/", "protected", at)
	obEventOf(t, h, settings.RateChallengeCaptchaOnly, ip, "load", "/members/", "protected", at)
	obEventOf(t, h, settings.RateChallengeCaptchaOnly, ip, "verify_ng", "/members/", "protected", at.Add(time.Second))
}

// The pass-through goes by who is stuck at a proof of work, the one challenge
// it takes off.  Scripts that fail a CAPTCHA raise the alert where nobody else
// ran a challenge, and that is the case exactly while it is open: they opened
// it, and it did not close any more.
func TestCheckOverBlockPassesThroughForAProofOfWorkAlone(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Minute)
	for _, c := range []struct {
		name          string
		seed          func(t *testing.T, h *Handler)
		alert, passes bool
	}{
		{"scripts that fail a CAPTCHA", func(t *testing.T, h *Handler) {
			for i := 1; i <= 4; i++ {
				obCaptchaFailed(t, h, fmt.Sprintf("192.0.2.%d", i), now)
			}
		}, true, false},
		{"visitors stuck at the proof of work besides", func(t *testing.T, h *Handler) {
			for i := 1; i <= 4; i++ {
				obCaptchaFailed(t, h, fmt.Sprintf("192.0.2.%d", i), now)
				obLoop(t, h, fmt.Sprintf("203.0.113.%d", i), now)
			}
		}, true, true},
		{"the same, and it has been open for half an hour", func(t *testing.T, h *Handler) {
			for i := 1; i <= 4; i++ {
				obCaptchaFailed(t, h, fmt.Sprintf("192.0.2.%d", i), now)
				obLoop(t, h, fmt.Sprintf("203.0.113.%d", i), now.Add(-30*time.Minute))
			}
		}, true, true},
		{"the same, and it has been open for an hour", func(t *testing.T, h *Handler) {
			for i := 1; i <= 4; i++ {
				obCaptchaFailed(t, h, fmt.Sprintf("192.0.2.%d", i), now)
				obLoop(t, h, fmt.Sprintf("203.0.113.%d", i), now.Add(-61*time.Minute))
			}
		}, true, false},
		{"most get past the proof of work", func(t *testing.T, h *Handler) {
			for i := 1; i <= 9; i++ {
				obCaptchaFailed(t, h, fmt.Sprintf("192.0.2.%d", i), now)
			}
			for i := 1; i <= 3; i++ {
				obLoop(t, h, fmt.Sprintf("203.0.113.%d", i), now)
			}
			for i := 11; i <= 14; i++ {
				obEvent(t, h, fmt.Sprintf("203.0.113.%d", i), "load", "/a", "", now)
				obEvent(t, h, fmt.Sprintf("203.0.113.%d", i), "bv_pow_only", "/a", "", now)
			}
		}, true, false},
		{"two are stuck at the proof of work, fewer than it takes", func(t *testing.T, h *Handler) {
			for i := 1; i <= 4; i++ {
				obCaptchaFailed(t, h, fmt.Sprintf("192.0.2.%d", i), now)
			}
			for i := 1; i <= 2; i++ {
				obLoop(t, h, fmt.Sprintf("203.0.113.%d", i), now)
			}
		}, true, false},
		{"stuck at the proof of work, and the alert is not out", func(t *testing.T, h *Handler) {
			for i := 1; i <= 3; i++ {
				obLoop(t, h, fmt.Sprintf("203.0.113.%d", i), now)
			}
			for i := 1; i <= 9; i++ {
				obEventOf(t, h, settings.RateChallengeCaptchaOnly, fmt.Sprintf("192.0.2.%d", i), "load", "/members/", "protected", now)
			}
		}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newTestHandler(t)
			h.updateSettingsInMemory(func(s *settings.Settings) {
				s.OverBlock = settings.OverBlockConfig{AutoPassthrough: true}
			})
			c.seed(t, h)
			h.checkOverBlock(ctx, true)
			if alert, passes := h.overBlockTripped.Load(), h.overBlockPassthrough(); alert != c.alert || passes != c.passes {
				t.Fatalf("alert %v, pass-through %v; want %v, %v", alert, passes, c.alert, c.passes)
			}
			// Without the setting nobody is let in, from the next request on.
			h.updateSettingsInMemory(func(s *settings.Settings) { s.OverBlock.AutoPassthrough = false })
			if h.overBlockPassthrough() {
				t.Error("switched off, and still letting visitors in")
			}
			h.checkOverBlock(ctx, true)
			if h.overBlockPassing.Load() || h.overBlockTripped.Load() != c.alert {
				t.Errorf("switched off: pass-through %v, alert %v; want false, %v", h.overBlockPassing.Load(), h.overBlockTripped.Load(), c.alert)
			}
		})
	}
}

// The hour's reading stands for a quarter of an hour where it cannot be
// renewed.  It stood for as long as the reads failed, and with it the alert and
// the pass-through, though the last ten minutes showed nobody stuck.
func TestCheckOverBlockDropsAnOldReadingOfTheHour(t *testing.T) {
	for _, c := range []struct {
		age  time.Duration
		want bool
	}{{time.Minute, true}, {longReadingFor, false}} {
		h := newTestHandler(t)
		h.updateSettingsInMemory(func(s *settings.Settings) { s.OverBlock.AutoPassthrough = true })
		h.overBlockLong.Store(&overBlockReading{
			events.StuckReport{Minutes: 60, Loaders: 4, Stuck: 4, Rechallenged: 4, ProofLoaders: 4, ProofStuck: 4},
			time.Now().Add(-c.age)})
		h.checkOverBlock(context.Background(), false)
		if alert, passes := h.overBlockTripped.Load(), h.overBlockPassthrough(); alert != c.want || passes != c.want {
			t.Errorf("a reading of %v ago: alert %v, pass-through %v; want %v for both", c.age, alert, passes, c.want)
		}
	}
}

// The dashboard says that visitors are stuck while the alert is out, for the
// install that sends neither mail nor webhook, and nothing of the breaker
// otherwise.  A redesign of the page had dropped it.
func TestOverviewShowsTheOverBlockAlarm(t *testing.T) {
	h := withAllTables(t, newTestHandler(t))
	const banner = `id="over-block"`
	both := func(want bool, texts ...string) {
		t.Helper()
		for _, q := range []string{"", "?partial=day", "?range=7d"} {
			body := renderOverviewQuery(t, h, q)
			if strings.Contains(body, banner) != want {
				t.Errorf("overview%s: the alarm shown: %v, want %v", q, !want, want)
			}
			for _, s := range texts {
				if !strings.Contains(body, s) {
					t.Errorf("overview%s lacks %q", q, s)
				}
			}
		}
	}
	both(false)
	now := time.Now().UTC().Add(-time.Minute)
	for i := 1; i <= 4; i++ {
		obLoop(t, h, fmt.Sprintf("203.0.113.%d", i), now)
	}
	obEvent(t, h, "203.0.113.9", "load", "/a", "", now)
	h.checkOverBlock(context.Background(), true)
	const figures = "4 of the 5 addresses that ran the challenge could not get through (80%)"
	both(true, i18n.T(i18n.LangEN, "mail.overblock.title_tripped"), figures, "/admin/hunt/?range=1h")
	// Of the pass-through it says what it is doing, and nothing where there is
	// none.
	open, closed := i18n.T(i18n.LangEN, "mail.overblock.protection_passthrough"), i18n.T(i18n.LangEN, "mail.overblock.passthrough_waits")
	says := func(state string, wantOpen, wantClosed bool) {
		t.Helper()
		if body := renderOverviewQuery(t, h, ""); strings.Contains(body, open) != wantOpen || strings.Contains(body, closed) != wantClosed {
			t.Errorf("%s: open said %v, closed said %v; want %v, %v", state, !wantOpen, !wantClosed, wantOpen, wantClosed)
		}
	}
	says("not configured", false, false)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.OverBlock.AutoPassthrough = true })
	says("configured, and the breaker has not looked since", false, true)
	h.checkOverBlock(context.Background(), true)
	says("open", true, false)
	// The figures cannot be read: it is there without them.
	for _, name := range [][2]string{{"unmask_event", "unmask_event_away"}, {"unmask_event_away", "unmask_event"}} {
		if _, err := h.DB.Exec(`ALTER TABLE ` + name[0] + ` RENAME TO ` + name[1]); err != nil {
			t.Fatal(err)
		}
		if body := renderOverviewQuery(t, h, ""); !strings.Contains(body, banner) || strings.Contains(body, figures) != (name[1] == "unmask_event") {
			t.Errorf("the log named %s: the alarm %v, its figures %v", name[1], strings.Contains(body, banner), strings.Contains(body, figures))
		}
	}
	h.updateSettingsInMemory(func(s *settings.Settings) { s.OverBlock.Disabled = true })
	h.checkOverBlock(context.Background(), true)
	both(false)
}

// TestCheckOverBlockQuietOnScannerTraffic: what set off the old breaker
// (2026-10-07) -- one address hammering a site with a browser's user-agent,
// hundreds of challenges and none of them run, while the visitors in the
// window passed -- must leave it quiet.  So must the stuck addresses of an
// ordinary day.
func TestCheckOverBlockQuietOnScannerTraffic(t *testing.T) {
	h := newTestHandler(t)
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < 200; i++ {
		obEvent(t, h, "192.0.2.66", "serve", "/.env", "none", now)
	}
	for i := 1; i <= 30; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		obEvent(t, h, ip, "load", "/", "", now)
		obEvent(t, h, ip, "bv_pow_only", "/", "", now)
	}
	// Two of them drop the cookie and are shown the challenge again.
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		obEvent(t, h, ip, "serve", "/", "none", now.Add(time.Second))
	}
	h.checkOverBlock(ctx, true)
	if h.overBlockTripped.Load() {
		t.Error("breaker tripped on a scanner and two stuck addresses among thirty that passed")
	}
}

// A quiet site: three visitors in an hour, every one of them stuck.  Ten
// minutes never holds three, so the short window cannot say it; the hour can.
func TestCheckOverBlockLongWindow(t *testing.T) {
	h := newTestHandler(t)
	ctx := context.Background()
	for i, ago := range []time.Duration{50 * time.Minute, 30 * time.Minute, 5 * time.Minute} {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		at := time.Now().UTC().Add(-ago)
		obEvent(t, h, ip, "serve", "/a", "none", at)
		obEvent(t, h, ip, "load", "/a", "", at)
		obEvent(t, h, ip, "verify_ng", "/a", "", at.Add(time.Second))
	}
	mail := make(chan string, 1)
	h.Notifier = notifier.New(notifier.Config{}).WithMail(textMailer(mail), func() []notifier.Recipient {
		return []notifier.Recipient{{Email: "ops@example.com"}}
	}, nil)
	h.checkOverBlock(ctx, false) // the long window not read yet: read once all the same
	if !h.overBlockTripped.Load() {
		t.Fatal("breaker did not trip on three stuck visitors of three in the hour")
	}
	// The mail reports the hour it tripped on, the challenges served in it
	// included (the long window is read without them until it trips).
	select {
	case text := <-mail:
		for _, want := range []string{"In the last 60 minutes, 3 of the 3 addresses", "3 served to 3 addresses"} {
			if !strings.Contains(text, want) {
				t.Errorf("the mail lacks %q:\n%s", want, text)
			}
		}
	case <-time.After(2 * time.Second):
		t.Error("no mail on the trip")
	}
	hh, _ := h.OverBlockHealth(ctx)
	if hh.WindowMin != 60 || hh.Stuck != 3 {
		t.Errorf("banner signal = %+v, want the hour's 3 stuck", hh)
	}
}
