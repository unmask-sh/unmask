package ipgeo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The first run fetches the databases that are not there yet, and calls back
// each time one came: the country and ASN filters rest in nginx's
// configuration until it is rendered again.  The daemon only opened the file,
// so their rules waited for the next save.
func TestFetchMissingCallsBackWhenADatabaseCame(t *testing.T) {
	country, asn := fetchJob{InstallKindCountry, "country.mmdb"}, fetchJob{InstallKindASN, "asn.mmdb"}
	passes := []time.Duration{0, time.Millisecond, time.Millisecond}
	for _, c := range []struct {
		what  string
		fails map[InstallKind]int // passes that cannot fetch it
		want  string
	}{
		{"both come at once", nil, "country asn landed"},
		{"one waits for the network", map[InstallKind]int{InstallKindASN: 1}, "country landed asn landed"},
		{"neither comes before the last pass", map[InstallKind]int{InstallKindCountry: 2, InstallKindASN: 2}, "country asn landed"},
		{"one comes hours later", map[InstallKind]int{InstallKindCountry: 7}, "asn landed country landed"},
	} {
		var did []string
		tries := map[InstallKind]int{}
		fetchMissing(context.Background(), []fetchJob{country, asn}, fetchPlan{passes, time.Millisecond, func(InstallKind) bool { return true }}, func(j fetchJob) error {
			if tries[j.kind]++; tries[j.kind] <= c.fails[j.kind] {
				return errors.New("no route to host")
			}
			did = append(did, string(j.kind))
			return nil
		}, func() { did = append(did, "landed") })
		if got := strings.Join(did, " "); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
		for kind, n := range tries {
			if want := c.fails[kind] + 1; n != want {
				t.Errorf("%s: %s was asked for %d times, want %d", c.what, kind, n, want)
			}
		}
	}

	// The daemon's stop ends the wait for the next pass.
	ctx, cancel := context.WithCancel(context.Background())
	var did []string
	fetchMissing(ctx, []fetchJob{country}, fetchPlan{passes: []time.Duration{0, time.Hour}}, func(j fetchJob) error {
		did = append(did, string(j.kind))
		cancel()
		return errors.New("no route to host")
	}, func() { did = append(did, "landed") })
	if !slices.Equal(did, []string{"country"}) {
		t.Errorf("stopped while it waited: %v", did)
	}
}

// Past its first passes the fetch goes on for a filter that needs the
// database, once an hour, and for nothing else: a server that has no way out
// is not to ask the network for a file nothing reads.
func TestFetchMissingGoesOnForAFilterInUse(t *testing.T) {
	here := filepath.Join(t.TempDir(), "asn.mmdb")
	country, asn := fetchJob{InstallKindCountry, "country.mmdb"}, fetchJob{InstallKindASN, here}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inUse, looks := false, 0
	needed := func(kind InstallKind) bool {
		if kind == InstallKindCountry {
			// The filter is set up while the fetch waits.
			looks++
			inUse = looks > 3
			return inUse
		}
		return false
	}
	tries := map[InstallKind]int{}
	landed := 0
	fetchMissing(ctx, []fetchJob{country, asn}, fetchPlan{[]time.Duration{0}, time.Millisecond, needed}, func(j fetchJob) error {
		tries[j.kind]++
		if j.kind == InstallKindCountry && tries[j.kind] == 4 {
			// The operator brings the other database by hand, and it is waited
			// for no longer.
			if err := os.WriteFile(here, []byte("a database"), 0o600); err != nil {
				t.Error(err)
			}
			return nil
		}
		return errors.New("no route to host")
	}, func() { landed++ })
	if tries[InstallKindCountry] != 4 || tries[InstallKindASN] != 1 || looks != 6 || landed != 1 {
		t.Errorf("asked for %v after %d looks, landed %d time(s); want the country four times -- once on the first pass and three times once it is in use -- and the other once", tries, looks, landed)
	}
}
