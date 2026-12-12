package handlers

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// The challenge page's beacon does not wait out the busy timeout against
// another writer's lock.  It is answered at its own bound; beacons arriving
// together do not wait in a row behind it, each for a connection and then
// for the lock; and the rows are written once the lock is free.  Waited
// out, one beacon took the busy timeout's five seconds and eight sent
// together between ten seconds and a minute.
func TestBeaconDoesNotWaitForTheWriteLock(t *testing.T) {
	h := passTraceHandler(t)
	const host, ip = "example.com", "203.0.113.9"
	// A write that waited would take five seconds; the bound is a third of
	// one, and a loaded runner has the rest.
	const ceiling = 2500 * time.Millisecond
	ctx := context.Background()
	holder, err := h.DB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			_, _ = holder.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	start := time.Now()
	rr := passBeacon(h, ip, host, "load", "")
	if took := time.Since(start); took > ceiling {
		t.Errorf("one beacon was answered after %v with the write lock held", took)
	}
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":1`) {
		t.Fatalf("the beacon was answered %d %s, want 200 ok", rr.Code, rr.Body.String())
	}

	var wg sync.WaitGroup
	start = time.Now()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			passBeacon(h, ip, host, "load", "")
		}()
	}
	wg.Wait()
	if took := time.Since(start); took > ceiling {
		t.Errorf("eight beacons sent together were answered after %v with the write lock held", took)
	}

	// The lock is let go before the rows are counted: on a pool of two the
	// holder has one connection and the flusher, waiting for the lock, the
	// other, and a read would wait for one of them.
	if _, err := holder.ExecContext(ctx, `ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	released = true
	deadline := time.Now().Add(20 * time.Second)
	for countPassRows(t, h, "load", "") < 9 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := countPassRows(t, h, "load", ""); n != 9 {
		t.Errorf("%d rows once the lock was free, want the 9 beacons", n)
	}
}
