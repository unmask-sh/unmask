package notifier

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
)

var stuckReport = OverBlockReport{
	Tripped: true, Minutes: 10, Stuck: 5, Loaders: 6, StuckPct: 83,
	Rechallenged: 3, VerifyFailed: 2, Passed: 4, Serves: 120, ServeIPs: 40, Loads: 9,
	MinStuck: 3, MinPct: 50,
	Examples: []OverBlockExample{
		{IP: "203.0.113.5", Site: "shop.example", Path: "/cart", Rechallenged: 4},
		{IP: "2001:db8::7", Site: "shop.example", Path: "/", VerifyFailed: 2},
	},
	AdminURL: "https://admin.example/unmask",
}

// The trip mail says what is happening in plain words, the figures it was
// decided on, the addresses stuck, that protection is unchanged, and where to
// look -- in both parts, in the reader's language.  The one it replaces was a
// single line of "browser-grade challenge serves" and a ratio.
func TestRenderOverBlockTripped(t *testing.T) {
	for _, c := range []struct {
		lang i18n.Lang
		want []string
	}{
		{i18n.LangEN, []string{"Visitors may be stuck at the challenge", "5 of the 6 addresses that ran the challenge could not get through (83%)",
			"3 passed it and were shown it again", "2 had their answer fail verification", "203.0.113.5", "shop.example/cart", "shown again 4 times",
			"Protection is unchanged", "unmask doctor", "restart nginx", "3 addresses and 50%"}},
		{i18n.LangJA, []string{"challenge を通れない訪問者がいる可能性があります", "challenge を実行した 6 アドレスのうち 5 アドレス (83%) が通れていません",
			"3 アドレスは、通過したのに", "2 アドレスは、回答の検証に失敗しました", "2001:db8::7", "検証失敗 2 回", "保護は変わっていません",
			"unmask doctor", "3 アドレス以上かつ 50% 以上"}},
	} {
		subject, text, html := renderOverBlock(stuckReport, c.lang, "web1", stuckReport.AdminURL)
		if !strings.HasPrefix(subject, "[unmask:web1] ") || !strings.Contains(subject, i18n.T(c.lang, "mail.overblock.title_tripped")) {
			t.Errorf("%s subject = %q", c.lang, subject)
		}
		for _, w := range c.want {
			if !strings.Contains(text, w) {
				t.Errorf("%s text lacks %q:\n%s", c.lang, w, text)
			}
			if !strings.Contains(html, strings.ReplaceAll(w, "&", "&amp;")) {
				t.Errorf("%s html lacks %q", c.lang, w)
			}
		}
		if !strings.Contains(text, "https://admin.example/unmask/admin/hunt/?range=1h") || !strings.Contains(html, `href="https://admin.example/unmask/admin/hunt/?range=1h"`) {
			t.Errorf("%s: no link to the bot hunt", c.lang)
		}
		if strings.Contains(html, "<script") || strings.Contains(html, "<img") || strings.Contains(html, "http://") {
			t.Errorf("%s html fetches or runs something", c.lang)
		}
	}
	// Without the admin's address there is no link, and the mail says where to look.
	_, text, html := renderOverBlock(stuckReport, i18n.LangEN, "", "")
	if strings.Contains(text, "/admin/hunt/") || strings.Contains(html, "href=") || !strings.Contains(text, i18n.T(i18n.LangEN, "mail.overblock.check_hunt")) {
		t.Errorf("no admin URL: the mail should point at the bot hunt in words:\n%s", text)
	}
	// A visitor-supplied path is escaped in the HTML part.
	r := stuckReport
	r.Examples = []OverBlockExample{{IP: "203.0.113.9", Site: "s", Path: "/<script>alert(1)</script>", Rechallenged: 1}}
	if _, _, h := renderOverBlock(r, i18n.LangEN, "", ""); strings.Contains(h, "<script>alert") {
		t.Error("a path from the log reached the HTML unescaped")
	}
}

// The recovery mail: what it fell to, against where the alert fires.
func TestRenderOverBlockCleared(t *testing.T) {
	r := OverBlockReport{Minutes: 10, Stuck: 1, Loaders: 40, StuckPct: 2, MinStuck: 3, MinPct: 50}
	subject, text, _ := renderOverBlock(r, i18n.LangEN, "web1", "")
	if !strings.Contains(subject, "Visitors get past the challenge again") || !strings.Contains(text, "1 of the 40 addresses") || !strings.Contains(text, "below the alert's line of 3 addresses and 50%") {
		t.Errorf("cleared: %q\n%s", subject, text)
	}
	_, ja, _ := renderOverBlock(r, i18n.LangJA, "web1", "")
	if !strings.Contains(ja, "challenge を通れるようになりました") || !strings.Contains(ja, "下回りました") {
		t.Errorf("cleared (ja):\n%s", ja)
	}
}

// With auto_passthrough the mail says whether the pass-through is open, not
// that it is set: what it lets in and what not, or when it would open.  Ended
// with the alert, it does not say that visitors get past the challenge.
func TestRenderOverBlockPassThrough(t *testing.T) {
	keys := []string{"protection_unchanged", "protection_passthrough", "passthrough_waits", "passthrough_closed"}
	for _, c := range []struct {
		tripped, auto, open bool
		title, says, footer string
	}{
		{true, false, false, "title_tripped", "protection_unchanged", "footer"},
		{true, true, true, "title_open", "protection_passthrough", "footer_auto"},
		{true, true, false, "title_tripped", "passthrough_waits", "footer_auto"},
		{false, true, true, "title_closed", "passthrough_closed", "footer_auto"},
		{false, true, false, "title_cleared", "", "footer_auto"},
		{false, false, false, "title_cleared", "", "footer"},
	} {
		r := stuckReport
		r.Tripped, r.AutoPassthrough, r.PassOpen = c.tripped, c.auto, c.open
		for _, lang := range []i18n.Lang{i18n.LangEN, i18n.LangJA} {
			subject, text, html := renderOverBlock(r, lang, "", "")
			title, foot := i18n.T(lang, "mail.overblock."+c.title), i18n.T(lang, "mail.overblock."+c.footer)
			if subject != "[unmask] "+title || !strings.HasSuffix(text, foot+"\n") || !strings.Contains(html, foot) || !strings.Contains(overBlockLine(r, lang, ""), title) {
				t.Errorf("%+v, %s: subject %q\n%s", c, lang, subject, text)
			}
			for _, k := range keys {
				if s := i18n.T(lang, "mail.overblock."+k); strings.Contains(text, s) != (k == c.says) || strings.Contains(html, s) != (k == c.says) {
					t.Errorf("%+v, %s: says %s: %v", c, lang, k, k != c.says)
				}
			}
		}
	}
}

// langMailer records who got which subject.
type langMailer struct {
	mu   sync.Mutex
	sent map[string]string // address -> subject
}

func (m *langMailer) Enabled() bool                          { return true }
func (m *langMailer) Send(to, subject, body string) error    { return m.record(to, subject) }
func (m *langMailer) SendAlt(to, subject, _, _ string) error { return m.record(to, subject) }
func (m *langMailer) record(to, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent[to] = subject
	return nil
}
func (m *langMailer) wait(n int) map[string]string {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		if len(m.sent) >= n {
			defer m.mu.Unlock()
			return m.sent
		}
		m.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sent
}

// Each recipient gets the mail in its own language: an account's is the one
// it last saw the admin in; an address the operator listed by hand gets its
// account's if it has one, and the notifications' default otherwise.
func TestOverBlockMailLanguagePerRecipient(t *testing.T) {
	en, ja := i18n.T(i18n.LangEN, "mail.overblock.title_tripped"), i18n.T(i18n.LangJA, "mail.overblock.title_tripped")

	m := &langMailer{sent: map[string]string{}}
	New(Config{Lang: "ja"}).WithMail(m, func() []Recipient {
		return []Recipient{{Email: "en@x", Lang: "en"}, {Email: "ja@x", Lang: "ja"}, {Email: "new@x"}}
	}, nil).OverBlock(stuckReport)
	got := m.wait(3)
	if !strings.Contains(got["en@x"], en) || !strings.Contains(got["ja@x"], ja) || !strings.Contains(got["new@x"], ja) {
		t.Errorf("accounts: %v (new@x has no language yet: the default, ja)", got)
	}

	m = &langMailer{sent: map[string]string{}}
	New(Config{MailTo: []string{"ops@x", "alice@x"}}).WithMail(m, nil, func(email string) string {
		if email == "alice@x" {
			return "ja"
		}
		return ""
	}).OverBlock(stuckReport)
	got = m.wait(2)
	if !strings.Contains(got["ops@x"], en) || !strings.Contains(got["alice@x"], ja) {
		t.Errorf("mail_to: %v (ops@x is no account's: the default, en; alice@x is an account's: ja)", got)
	}
}
