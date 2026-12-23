package ban

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A write of the file reads the whole table and is made on the caller's
// goroutine -- for a trap's ban, the one that reads the access log.  One that
// failed is tried again at the loop's tick, not at every ban; it is said once
// in the log, and to the pages (FlushFailing) until a write succeeds, which
// then has all the bans placed meanwhile.
func TestAFailedWriteOfTheFileWaitsForTheTick(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	// A file where the directory belongs: nobody writes there, root included.
	inTheWay := filepath.Join(t.TempDir(), "nginx")
	if err := os.WriteFile(inTheWay, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	banFile := filepath.Join(inTheWay, "ban.list")
	m := New(d, banFile, 24*time.Hour)
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	ban := func(i int) {
		m.AddWithSourceAction(context.Background(), fmt.Sprintf("203.0.113.%d", 60+i), keyJA4, SourceHoneypot, "trap", "", "deny")
	}
	failedAt := func() time.Time {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.flushFailedAt
	}

	ban(0)
	first := failedAt()
	if first.IsZero() {
		t.Fatal("the write into a directory that is a file did not fail")
	}
	for i := 1; i < 5; i++ {
		ban(i)
	}
	if at := failedAt(); !at.Equal(first) {
		t.Error("the bans after the one whose write failed tried to write the list again")
	}
	if since, why := m.FlushFailing(); why == "" || !since.Equal(first) {
		t.Errorf("FlushFailing = %v, %q; want the first failure and its reason", since, why)
	}
	// The loop's tick tries whatever the time, and fails again: said already.
	_ = m.flush()
	if n := strings.Count(out.String(), "ban: writing the ban file:"); n != 1 {
		t.Errorf("the failure is in the log %d times, want once:\n%s", n, out.String())
	}
	if since, _ := m.FlushFailing(); !since.Equal(first) {
		t.Error("the second failure moved the time the failing began")
	}
	for i := range 5 {
		if !m.IsBanned(context.Background(), fmt.Sprintf("203.0.113.%d", 60+i), keyJA4) {
			t.Errorf("ban %d is not in force for the checks", i)
		}
	}

	// The way is clear, and a minute has gone by.
	if err := os.Remove(inTheWay); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.flushFailedAt = m.flushFailedAt.Add(-flushRetry)
	m.mu.Unlock()
	ban(5)
	m.settle()
	buf, _ := os.ReadFile(banFile)
	if n := strings.Count(string(buf), "|"+keyJA4+"|honeypot|deny\n"); n != 6 {
		t.Errorf("the file has %d of the 6 bans:\n%s", n, buf)
	}
	if _, why := m.FlushFailing(); why != "" {
		t.Errorf("still failing: %q", why)
	}
	if n := strings.Count(out.String(), "ban: the ban file is written again"); n != 1 {
		t.Errorf("the end of it is in the log %d times, want once", n)
	}
}
