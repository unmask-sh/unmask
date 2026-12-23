package ban

import (
	"os"
	"strings"
	"testing"
	"time"
)

// A range that becomes a CDN's while the daemon runs -- the operator adds it in
// the settings, the hub's list brings it -- takes the bans in it out of nginx's
// file at the next look, and a range that goes brings them back.  The file was
// written for a ban placed or lifted only: the site's own images stayed away
// until the next one, though the page said the ban was not in force.
func TestTheBanFileFollowsTheCDNRanges(t *testing.T) {
	const cdnIP, ja4 = "198.51.100.8", "t13d230900_bfd000000000_000000000000"
	mgr, banFile := egressManager(t)
	inFile := func() bool {
		b, err := os.ReadFile(banFile)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), cdnIP+"|")
	}
	of := func(cdn string) func(string) (string, bool) {
		return func(ip string) (string, bool) { return cdn, cdn != "" && strings.HasPrefix(ip, "198.51.100.") }
	}
	mgr.SetEgress(of(""))
	mgr.Add(cdnIP, ja4)
	mgr.settle()
	if !inFile() {
		t.Fatal("the ban is not in the file before the range is known")
	}
	mgr.minute() // the row as it is written: nothing to do from here on

	mgr.SetEgress(of("own"))
	mgr.minute()
	if inFile() {
		t.Error("a range was added, and nginx's file still bans the CDN's address")
	}
	if n := mgr.EgressSkipped(); n != 1 {
		t.Errorf("EgressSkipped = %d, want 1", n)
	}
	// Nothing changed since: the file is left alone, for nginx to read once.
	was, err := os.Stat(banFile)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	mgr.minute()
	if is, err := os.Stat(banFile); err != nil || !is.ModTime().Equal(was.ModTime()) {
		t.Errorf("the file was written again though nothing changed (%v)", err)
	}

	mgr.SetEgress(of(""))
	mgr.minute()
	if !inFile() {
		t.Error("the range is gone, and the ban did not come back into the file")
	}
}
