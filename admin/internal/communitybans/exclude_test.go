package communitybans

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Excluding a row takes it out of the file nginx reads, there and then: the
// operator reloads nginx next, and the hub, whose pull used to do this, may
// be out of reach.  The other rows stay, and so does what this install
// remembers about them.
func TestExcludeTakesOneRowOutOfTheMapFiles(t *testing.T) {
	dir := t.TempDir()
	in := time.Now().Unix() + 3600
	rows := []FeedEntry{
		{Match: MatchIPOnly, IP: "203.0.113.9", Promoted: true, ExpiresAt: in},
		{Match: MatchIPOnly, IP: "203.0.113.10", Promoted: true, ExpiresAt: in},
		{Match: MatchIPOnly, IP: "2001:db8::9", Promoted: true, ExpiresAt: in},
		{Match: MatchJA4, JA4: botJA4b, Promoted: true, ExpiresAt: in},
		{Match: MatchIPJA4, IP: "203.0.113.9", JA4: botJA4b, Promoted: true, ExpiresAt: in},
		{Match: MatchIPJA4, IP: "2001:db8::9", JA4: botJA4b, Promoted: true, ExpiresAt: in},
	}
	if err := WriteMapFiles(FeedDocument{Entries: rows}, dir); err != nil {
		t.Fatal(err)
	}
	var cur settings.Settings
	cur.CommunityBans.SubscribeMode = settings.SubscribeFetchApply
	c := &Client{SettingsGetter: func() settings.Settings { return cur }, MapDir: dir}
	st := c.guardStateFor(cur)
	for _, e := range rows {
		st.Applied[MuteKey(e)] = in
	}
	st.Enforced = enforcedOf(rows, time.Now().Unix())

	onDisk := func() []string {
		var out []string
		for _, f := range []string{MapFileIP, MapFileJA4, MapFileIPJA4} {
			keys := map[string]struct{}{}
			if err := loadMapKeys(filepath.Join(dir, f), keys); err != nil {
				t.Fatal(err)
			}
			for k := range keys {
				out = append(out, f+" "+k)
			}
		}
		sort.Strings(out)
		return out
	}
	want := func(left []FeedEntry) []string {
		var out []string
		for _, e := range left {
			f, k := mapFileKey(e)
			out = append(out, f+" "+k)
		}
		sort.Strings(out)
		return out
	}
	if got := onDisk(); len(got) != len(rows) || strings.Join(got, "\n") != strings.Join(want(rows), "\n") {
		t.Fatalf("the files before: %q", got)
	}

	// What names no row, or one that is not there, changes nothing.
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, f := range []string{MapFileIP, MapFileJA4, MapFileIPJA4} {
		if err := os.Chtimes(filepath.Join(dir, f), past, past); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"", "ip_only:", "ip_only:nobody", "asn:64500", "ip_ja4:203.0.113.9", "ip_only:203.0.113.77"} {
		if err := c.Exclude(key); err != nil {
			t.Errorf("Exclude(%q): %v", key, err)
		}
	}
	if at := MapsChangedAt(dir); !at.Equal(past) {
		t.Errorf("excluding what is not there wrote a file (%v)", at)
	}

	for i, e := range rows {
		if err := c.Exclude(MuteKey(e)); err != nil {
			t.Fatalf("Exclude(%q): %v", MuteKey(e), err)
		}
		left := rows[i+1:]
		if got := onDisk(); strings.Join(got, "\n") != strings.Join(want(left), "\n") {
			t.Errorf("after %q the files hold %q", MuteKey(e), got)
		}
		if _, ok := st.Applied[MuteKey(e)]; ok || len(st.Applied) != len(left) || len(st.Enforced) != len(left) {
			t.Errorf("after %q the guard remembers %d applied and %d with an expiry, want %d", MuteKey(e), len(st.Applied), len(st.Enforced), len(left))
		}
		if _, hit := c.Matcher().Hit(e.IP, e.JA4); hit {
			t.Errorf("the daemon still matches %q", MuteKey(e))
		}
		for _, l := range left {
			if _, hit := c.Matcher().Hit(l.IP, l.JA4); !hit {
				t.Errorf("after %q the daemon no longer matches %q", MuteKey(e), MuteKey(l))
			}
		}
	}
	if MapsChangedAt(dir).Equal(past) {
		t.Error("the files' time says that nothing changed")
	}
}
