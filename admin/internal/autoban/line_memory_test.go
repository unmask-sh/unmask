package autoban

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

func retainedHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// lineRequest is a request as the reader hands it on: every field a
// substring of the one line it was read from, as long as the User-Agent
// makes it.
func lineRequest(ip, path, ua string) nginxlog.Request {
	line := "ip=" + ip + " ja4=t13d1516h2_8daaf6152771_d8a2da3f94cd site=shop.example.com lp=" + path + " ua=" + ua
	field := func(name string) string {
		i := strings.Index(line, " "+name+"=")
		if name == "ip" {
			i = -1
		}
		v := line[i+len(name)+2:]
		if j := strings.IndexByte(v, ' '); j >= 0 && name != "ua" {
			v = v[:j]
		}
		return v
	}
	return nginxlog.Request{IP: field("ip"), JA4: field("ja4"), Site: field("site"), Status: 404,
		Path: field("lp"), Why: nginxlog.LetCookie, UA: field("ua")}
}

// feedRetained runs the probe rule over clients that each ask for perClient
// missing paths with the User-Agent ua, and returns what stays allocated
// with the engine still alive.
func feedRetained(t *testing.T, clients, perClient int, ua string) uint64 {
	t.Helper()
	r := newRig(t, settings.AutoBanObserve)
	before := retainedHeap()
	for i := 0; i < clients; i++ {
		ip := fmt.Sprintf("10.8.%d.%d", i/256, i%256)
		for j := 0; j < perClient; j++ {
			r.e.Request(lineRequest(ip, fmt.Sprintf("/probe-%d.php", j), ua))
		}
	}
	after := retainedHeap()
	runtime.KeepAlive(r)
	if after < before {
		return 0
	}
	return after - before
}

// The rule keeps a few paths of each client it counts, and a finding keeps
// the client's address, fingerprint and User-Agent.  Kept as the line
// carried them they kept the whole line alive -- as long as the client's
// User-Agent made it -- so the rule's bounds, which count clients and paths,
// did not bound its bytes.  The same requests with a User-Agent of some
// kilobytes keep about what they keep with a short one: of clients that
// stay under the number (samples), and of clients that reach it (findings).
func TestProbeKeepsNoLineAlive(t *testing.T) {
	short := "scanner/1.0"
	long := "Mozilla/5.0 " + strings.Repeat(`\xE3\x81\x82`, 1400)
	for _, c := range []struct {
		name               string
		clients, perClient int
	}{
		{"sample paths", 1000, probeSamples},
		{"findings", tripsKept, settings.AutoBanProbeSeedPaths},
	} {
		withShort := feedRetained(t, c.clients, c.perClient, short)
		withLong := feedRetained(t, c.clients, c.perClient, long)
		t.Logf("%s: %d clients x %d paths keep %d KB with a %d-byte User-Agent, %d KB with a %d-byte one",
			c.name, c.clients, c.perClient, withShort/1024, len(short), withLong/1024, len(long))
		if withLong > 3*withShort+1<<20 {
			t.Errorf("%s: the requests with a long User-Agent keep %d KB, against %d KB with a short one: the rule keeps the lines alive",
				c.name, withLong/1024, withShort/1024)
		}
	}
}
