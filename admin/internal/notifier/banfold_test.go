package notifier

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// banPost is what the generic hook received: the event and, for a summary,
// its count and named addresses.
type banPost struct {
	Event   string           `json:"event"`
	Count   int64            `json:"count"`
	IPs     []string         `json:"ips"`
	Sources map[string]int64 `json:"sources"`
	IP      string           `json:"ip"`
}

// banRig is a notifier with ban events on, a generic hook, one mail
// recipient, a clock the test moves and the summary's timer in the test's
// hands.
type banRig struct {
	n     *Notifier
	posts chan banPost
	mails chan string
	clk   time.Time

	mu      sync.Mutex
	timers  []func()        // the functions scheduled, in order
	delays  []time.Duration // and when they were to run
	stopped int             // how many timers were cancelled
}

func newBanRig(t *testing.T) *banRig {
	t.Helper()
	r := &banRig{posts: make(chan banPost, 256), mails: make(chan string, 256)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var p banPost
		_ = json.Unmarshal(b, &p)
		r.posts <- p
	}))
	t.Cleanup(srv.Close)
	m := &chanMailer{sent: r.mails}
	r.n = New(Config{URL: srv.URL, Format: FormatGeneric, BanEvents: true}).
		WithMail(m, func() []Recipient { return []Recipient{{Email: "ops@example.com"}} }, nil)
	// 10 minutes into an hour.
	r.clk = time.Date(2026, 12, 9, 14, 10, 0, 0, time.UTC)
	r.n.now = func() time.Time {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.clk
	}
	r.n.schedule = func(d time.Duration, f func()) func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.timers = append(r.timers, f)
		r.delays = append(r.delays, d)
		return func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.stopped++
			return true
		}
	}
	return r
}

func (r *banRig) setClock(c time.Time) {
	r.mu.Lock()
	r.clk = c
	r.mu.Unlock()
}

// drain collects what the hook and the mailer got until quiet settles.
func (r *banRig) drain() (posts []banPost, mails []string) {
	for {
		select {
		case p := <-r.posts:
			posts = append(posts, p)
		case s := <-r.mails:
			mails = append(mails, s)
		case <-time.After(300 * time.Millisecond):
			return posts, mails
		}
	}
}

func countEvent(posts []banPost, event string) int {
	n := 0
	for _, p := range posts {
		if p.Event == event {
			n++
		}
	}
	return n
}

// Fifty bans in one hour: the first five go out one by one (a post and a
// mail each), the other 45 wait, and the hour's end sends them as one
// summary that counts them, by source, and names the first few.
func TestBanNoticesPastTheHoursFirstFewFoldIntoOneSummary(t *testing.T) {
	r := newBanRig(t)
	for i := 0; i < 50; i++ {
		src := "honeypot"
		if i%10 == 9 {
			src = "manual"
		}
		r.n.BanCreated(fmt.Sprintf("203.0.113.%d", i+1), "t13d", src, "hit /wp-login.php", "")
	}
	posts, mails := r.drain()
	if got := countEvent(posts, EventBanCreated); got != banSentEach || len(posts) != banSentEach {
		t.Fatalf("posts before the hour ends: %d ban_created of %d, want %d", got, len(posts), banSentEach)
	}
	if len(mails) != banSentEach {
		t.Fatalf("mails before the hour ends: %d, want %d", len(mails), banSentEach)
	}
	r.mu.Lock()
	timers, delays := len(r.timers), append([]time.Duration(nil), r.delays...)
	r.mu.Unlock()
	if timers != 1 || delays[0] != 50*time.Minute {
		t.Fatalf("summary timers %d %v, want one at the hour's end (50m)", timers, delays)
	}

	r.timers[0]()
	posts, mails = r.drain()
	if len(posts) != 1 || posts[0].Event != EventBanSummary {
		t.Fatalf("at the hour's end: %+v, want one ban_summary", posts)
	}
	s := posts[0]
	if s.Count != 45 || s.Sources["honeypot"]+s.Sources["manual"] != 45 || s.Sources["manual"] != 5 {
		t.Errorf("summary count %d sources %v, want 45 (40 honeypot, 5 manual)", s.Count, s.Sources)
	}
	if len(s.IPs) != banNamedMax || s.IPs[0] != "203.0.113.6" {
		t.Errorf("summary names %v, want the first %d held, from 203.0.113.6", s.IPs, banNamedMax)
	}
	if len(mails) != 1 || !strings.Contains(mails[0], "45 more") || !strings.Contains(mails[0], "14:00-15:00 UTC") {
		t.Errorf("summary mail subjects %q", mails)
	}
}

// The first ban of a new hour sends the summary of the hour before when its
// timer has not yet, cancels that timer, and goes out on its own; the old
// timer firing late sends nothing twice.
func TestBanNoticeOfANewHourSendsTheHourBefore(t *testing.T) {
	r := newBanRig(t)
	for i := 0; i < banSentEach+2; i++ {
		r.n.BanCreated(fmt.Sprintf("198.51.100.%d", i+1), "", "honeypot", "", "")
	}
	r.drain()
	r.setClock(time.Date(2026, 12, 9, 15, 0, 1, 0, time.UTC))
	r.n.BanCreated("198.51.100.99", "", "honeypot", "", "")
	posts, _ := r.drain()
	if countEvent(posts, EventBanSummary) != 1 || countEvent(posts, EventBanCreated) != 1 || len(posts) != 2 {
		t.Fatalf("new hour: %+v, want the old hour's summary and the new ban", posts)
	}
	for _, p := range posts {
		if p.Event == EventBanSummary && p.Count != 2 {
			t.Errorf("old hour's summary counts %d, want 2", p.Count)
		}
		if p.Event == EventBanCreated && p.IP != "198.51.100.99" {
			t.Errorf("the new hour's ban is %q", p.IP)
		}
	}
	r.mu.Lock()
	stopped := r.stopped
	r.mu.Unlock()
	if stopped != 1 {
		t.Errorf("the old hour's timer was cancelled %d times, want 1", stopped)
	}
	r.timers[0]()
	if posts, mails := r.drain(); len(posts)+len(mails) != 0 {
		t.Errorf("the old timer, firing late, sent %+v %q", posts, mails)
	}
}

// Switched off after the bans were held: the summary is dropped.  The list
// still got every ban.
func TestBanSummaryFollowsTheSwitch(t *testing.T) {
	r := newBanRig(t)
	var listed int
	var mu sync.Mutex
	r.n.WithInbox(inboxFunc(func(event string, fields map[string]any) {
		mu.Lock()
		listed++
		mu.Unlock()
	}))
	for i := 0; i < banSentEach+3; i++ {
		r.n.BanCreated(fmt.Sprintf("192.0.2.%d", i+1), "", "honeypot", "", "")
	}
	r.drain()
	cfg := r.n.currentCfg()
	cfg.BanEvents = false
	r.n.SetConfig(cfg)
	r.timers[0]()
	if posts, mails := r.drain(); len(posts)+len(mails) != 0 {
		t.Errorf("switched off, the summary still went: %+v %q", posts, mails)
	}
	mu.Lock()
	defer mu.Unlock()
	if listed != banSentEach+3 {
		t.Errorf("the list got %d bans, want %d", listed, banSentEach+3)
	}
}

// A ban's reason is the URL the visitor asked for, host included: the text
// writes it as code, so a chat service does not make a link of it, and a
// backtick in it cannot end the code early.
func TestBanReasonIsWrittenAsCode(t *testing.T) {
	reason := untrusted("wp-login: https://evil.example/wp-login.php?a=`b` [x](https://evil.example)", reasonMax)
	text := formatBanText("203.0.113.9", "", "honeypot", reason, "", "")
	want := "\n• reason: `wp-login: https://evil.example/wp-login.php?a='b' [x](https://evil.example)`"
	if !strings.Contains(text, want) {
		t.Errorf("text %q lacks %q", text, want)
	}
	discord, _ := buildPayload(FormatDiscord, EventBanCreated, nil, text)
	var dp struct{ Content string }
	if err := json.Unmarshal(discord, &dp); err != nil {
		t.Fatal(err)
	}
	if strings.Count(dp.Content, "`")%2 != 0 {
		t.Errorf("discord content has an unclosed code span: %s", dp.Content)
	}
}
