package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cloudherd"
)

// What the daemon found is there after a restart: written while it runs, and
// what is left when it stops.
func TestTheHerdsOutliveTheDaemon(t *testing.T) {
	was := cloudherd.StatePath
	t.Cleanup(func() { cloudherd.StatePath = was })
	cloudherd.StatePath = filepath.Join(t.TempDir(), "cloud-herds.json")

	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	w := loadCloudHerds() // no file yet
	see := func(provider string) {
		for i := range cloudherd.MinAddresses {
			w.See(cloudherd.Visit{Provider: provider, ASN: 45102, UA: ua, Addr: netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})}, time.Now())
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); saveCloudHerds(ctx, w, 10*time.Millisecond) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop) // before the path is put back
	see("alibaba")
	held := func(provider string) bool { return loadCloudHerds().Holds(provider, ua, time.Now()) }
	for end := time.Now().Add(5 * time.Second); !held("alibaba"); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not written while the daemon runs")
		}
	}
	stop()

	// A daemon that stops before its next look: the last word is written.
	see("no-such-cloud")
	see("ovh")
	saveCloudHerds(ctx, w, time.Hour)
	if !held("alibaba") || !held("ovh") {
		t.Error("what was found last is not kept")
	}
	// A provider the catalog has no row for (any more) is not taken up.
	if held("no-such-cloud") {
		t.Error("a herd of a provider that is not in the catalog")
	}

	// A file that cannot be read is said and does not keep the daemon from
	// starting.
	if err := os.WriteFile(cloudherd.StatePath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := loadCloudHerds(); w == nil || len(w.Herds(time.Now())) != 0 {
		t.Error("no watch from a broken file")
	}
}
