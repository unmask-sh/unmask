package cloudherd

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	winChrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	macChrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)

var day0 = time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)

func v4(i int) netip.Addr { return netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}) }

// see sends n visitors, one every step from start, the first outside of them
// from another site.  Addresses are numbered from from.
func see(w *Watch, ua string, from, n, outside int, start time.Time, step time.Duration) (found []Herd, in bool, end time.Time) {
	for i := range n {
		var f *Herd
		end = start.Add(time.Duration(i) * step)
		f, in = w.See(Visit{Provider: "alibaba", UA: ua, ASN: 45102, Addr: v4(from + i), Outside: i < outside}, end)
		if f != nil {
			found = append(found, *f)
		}
	}
	return found, in, end
}

// A crawler that comes from an address after another is found with the
// sixtieth, and with that one already asked for more.
func TestAHerdIsFoundWithItsSixtiethAddress(t *testing.T) {
	if MinAddresses != 60 {
		t.Fatalf("MinAddresses is %d", MinAddresses)
	}
	w := New()
	found, in, at := see(w, winChrome, 0, MinAddresses-1, 0, day0, time.Minute)
	if len(found) != 0 || in {
		t.Fatalf("%d addresses: found %v, in %v; want none yet", MinAddresses-1, found, in)
	}
	// One that has been here already is not one more.
	if f, in := w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(3)}, at); f != nil || in {
		t.Fatal("an address counted twice made a herd")
	}
	f, in := w.See(Visit{Provider: "alibaba", ASN: 45102, UA: winChrome, Addr: v4(1000)}, at.Add(time.Minute))
	if f == nil || !in {
		t.Fatal("the sixtieth address: not a herd")
	}
	if want := (Herd{Provider: "alibaba", ASNs: []uint{45102}, UA: winChrome, Since: at.Add(time.Minute), LastMet: at.Add(time.Minute), Addresses: 60}); !reflect.DeepEqual(*f, want) {
		t.Fatalf("found %+v, want %+v", *f, want)
	}
	// Found once; from then on it is held.
	if f, in := w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(1001)}, at.Add(2*time.Minute)); f != nil || !in {
		t.Fatalf("the next address: found %v, in %v; want held, not found again", f, in)
	}
	now := at.Add(3 * time.Minute)
	if !w.Holds("alibaba", winChrome, now) {
		t.Fatal("Holds: no")
	}
	// The one browser at the one provider, and nobody beside it.
	if w.Holds("alibaba", macChrome, now) || w.Holds("amazon", winChrome, now) {
		t.Fatal("another browser, or another provider, is held too")
	}
	if got := w.Herds(now); len(got) != 1 || got[0].Addresses != 61 || !got[0].LastMet.Equal(at.Add(2*time.Minute)) {
		t.Fatalf("Herds = %+v", got)
	}
}

// People at the same provider arrive from a search or by a link, some of them
// at least: their browser is no herd, however many they are.
func TestPeopleAreNoHerd(t *testing.T) {
	for _, tc := range []struct {
		n, outside int
		herd       bool
	}{
		{59, 0, false}, // too few to tell
		{60, 0, true},
		{79, 1, false}, // the margin: three more of them would be a twentieth
		{80, 1, true},
		{100, 2, true},
		{100, 3, false},
		{200, 7, true},
		{200, 8, false},
		{1000, 0, true},
		{5000, 247, true}, // among many, a twentieth
		{5000, 251, false},
		{70, 60, false}, // people
		{400, 40, false},
	} {
		w := New()
		// The ones from outside first: afterwards the share only falls.
		found, in, _ := see(w, winChrome, 0, tc.n, tc.outside, day0, time.Second)
		if in != tc.herd || (len(found) == 1) != tc.herd {
			t.Errorf("%d addresses, %d from outside: in %v, found %d; want %v", tc.n, tc.outside, in, len(found), tc.herd)
		}
	}
}

// Of these people fifteen in a hundred come from outside, and none too evenly:
// among the last sixty or so there are often three or fewer.  That is chance,
// and no herd -- in a year of their visits not once.
func TestPeopleAreNotTakenForOneByChance(t *testing.T) {
	rnd := rand.New(rand.NewSource(3))
	w := New()
	at, thin := day0, 0
	var last [60]bool
	for i := range 365 * 60 {
		at = at.Add(time.Duration(rnd.ExpFloat64() * float64(24*time.Hour) / 60))
		outside := rnd.Float64() < 0.15
		if _, in := w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(i), Outside: outside}, at); in {
			t.Fatalf("taken for a herd after %s", at.Sub(day0))
		}
		last[i%60] = outside
		n := 0
		for _, o := range last {
			if o {
				n++
			}
		}
		if i >= 60 && n <= 3 {
			thin++
		}
	}
	if thin < 100 {
		t.Fatalf("only %d times were there three or fewer: the test shows nothing", thin)
	}
}

// A visitor who arrived from a search and reads on is one from outside for as
// long as it comes back within a day.
func TestAVisitorFromOutsideStaysOne(t *testing.T) {
	w := New()
	at := day0
	for i := range 60 {
		w.See(Visit{Provider: "google", UA: winChrome, Addr: v4(i), Outside: true}, at)
		if _, in := w.See(Visit{Provider: "google", UA: winChrome, Addr: v4(i)}, at.Add(time.Second)); in {
			t.Fatal("people who read on are a herd")
		}
		at = at.Add(time.Minute)
	}
}

// Any number of addresses over a week is no herd: only the day counts.
func TestOnlyADayCounts(t *testing.T) {
	w := New()
	if found, in, _ := see(w, winChrome, 0, 300, 0, day0, 40*time.Minute); in || len(found) != 0 {
		t.Fatal("36 addresses a day are a herd")
	}
	if len(w.visitors) > 37 || w.order.Len() != len(w.visitors) || len(w.groups) != 1 {
		t.Fatalf("kept %d visitors (%d in order), %d groups; want a day's", len(w.visitors), w.order.Len(), len(w.groups))
	}
	// And whoever is gone for a day leaves nothing behind.
	w.See(Visit{Provider: "alibaba", UA: macChrome, Addr: v4(1)}, day0.Add(30*24*time.Hour))
	if len(w.visitors) != 1 || len(w.groups) != 1 {
		t.Fatalf("a month later: %d visitors, %d groups; want the one", len(w.visitors), len(w.groups))
	}
}

// The day is the last one of each visitor.  Who was not seen for longer does
// not count, neither as an address nor as one from outside; who came back does,
// from then on.
func TestTheDayMovesOn(t *testing.T) {
	w := New()
	see(w, winChrome, 0, 20, 20, day0, time.Second)
	if _, in, _ := see(w, winChrome, 100, 60, 0, day0.Add(23*time.Hour), time.Second); in {
		t.Fatal("a quarter of them from outside, and a herd")
	}
	if _, in, _ := see(w, winChrome, 200, 1, 0, day0.Add(25*time.Hour), 0); !in {
		t.Fatal("the ones from outside have been gone for a day, and are counted still")
	}

	w = New()
	see(w, winChrome, 0, 30, 0, day0, time.Second)
	see(w, winChrome, 0, 30, 0, day0.Add(12*time.Hour), time.Second)
	if _, in, _ := see(w, winChrome, 100, 30, 0, day0.Add(30*time.Hour), time.Second); !in {
		t.Fatal("thirty came back within the day, and are not counted")
	}

	w = New()
	see(w, winChrome, 0, 1, 0, day0, 0)
	see(w, winChrome, 100, 58, 0, day0.Add(time.Hour), time.Second)
	see(w, winChrome, 0, 1, 0, day0.Add(23*time.Hour), 0)
	if _, in, _ := see(w, winChrome, 200, 1, 0, day0.Add(26*time.Hour), 0); in || len(w.visitors) != 2 {
		t.Fatalf("one came back, and %d are counted with it; want 2 in all", len(w.visitors))
	}
}

// It stays a herd for a week after it was last one, and no longer.
func TestAHerdIsHeldForAWeek(t *testing.T) {
	w := New()
	_, _, at := see(w, winChrome, 0, 60, 0, day0, time.Second)
	// Few at a time do not renew it.
	for d := range 7 {
		if _, in := w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(500 + d)}, at.Add(time.Duration(d)*24*time.Hour)); !in {
			t.Fatalf("day %d: let go", d)
		}
	}
	if !w.Holds("alibaba", winChrome, at.Add(Hold)) {
		t.Fatal("not held for all of its time")
	}
	late := at.Add(Hold + time.Second)
	if w.Holds("alibaba", winChrome, late) || len(w.Herds(late)) != 0 {
		t.Fatal("held after its time")
	}
	// It comes back: found again.
	if found, in, _ := see(w, winChrome, 0, MinAddresses, 0, late, time.Second); len(found) != 1 || !in {
		t.Fatal("not found again")
	}
}

// People turn out to use the browser there as well: let go at once, when they
// are more than a fifth, and held at anything between.
func TestAHerdIsLetGoWhenPeopleCome(t *testing.T) {
	w := New()
	_, _, at := see(w, winChrome, 0, 100, 0, day0, time.Second)
	for i := range 40 {
		at = at.Add(time.Second)
		_, in := w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(1000 + i), Outside: true}, at)
		n := i + 1
		if want := n*100 <= (100+n)*FreedPercent; in != want {
			t.Fatalf("%d of %d from outside: in %v, want %v", n, 100+n, in, want)
		}
	}
	if h := w.Herds(at); len(h) != 0 {
		t.Fatalf("still listed: %+v", h)
	}
}

// On a quiet day, with fewer addresses than it takes to be a herd, a share is
// no word on people: one crawler with a made-up Referer would be the whole of
// it.  It takes more than a fifth of MinAddresses.
func TestAQuietDayLetsNobodyGo(t *testing.T) {
	const enough = MinAddresses * FreedPercent / 100
	w := New()
	_, _, at := see(w, winChrome, 0, 60, 0, day0, time.Second)
	at = at.Add(48 * time.Hour)
	for i := range enough + 1 {
		_, in := w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(1000 + i), Outside: true}, at.Add(time.Duration(i)*time.Minute))
		if want := i < enough; in != want {
			t.Fatalf("%d from outside, and nobody else: in %v, want %v", i+1, in, want)
		}
	}
}

// A machine has a whole IPv6 /64 to itself: that is one address.  The next one
// is another machine's, in the same /48 or not.  An IPv4 address is itself, in
// either spelling.
func TestWhatCountsAsOneAddress(t *testing.T) {
	w := New()
	for i := range 400 {
		a := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%x", i+1))
		if _, in := w.See(Visit{Provider: "hetzner", UA: winChrome, Addr: a}, day0); in {
			t.Fatal("one machine's addresses are a herd")
		}
	}
	for i := range MinAddresses - 1 {
		w.See(Visit{Provider: "ovh", UA: winChrome, Addr: v4(i)}, day0)
		if _, in := w.See(Visit{Provider: "ovh", UA: winChrome, Addr: netip.AddrFrom16(v4(i).As16())}, day0); in {
			t.Fatal("an address in its two spellings is two")
		}
	}
	in := false
	for i := range MinAddresses {
		_, in = w.See(Visit{Provider: "linode", UA: winChrome, Addr: netip.MustParseAddr(fmt.Sprintf("2001:db8:1:%x::1", i+1))}, day0)
	}
	if !in {
		t.Fatal("sixty networks are no herd")
	}
}

// The AS numbers a herd has come from: the ones of the visitors it was found
// by and the ones that follow, each once and in order, up to a bound.
func TestTheNetworksOfAHerd(t *testing.T) {
	w := New()
	for i := range MinAddresses {
		w.See(Visit{Provider: "alibaba", ASN: []uint{45102, 37963, 0}[i%3], UA: winChrome, Addr: v4(i)}, day0)
	}
	// Another herd's stay out of it.
	see(w, macChrome, 0, MinAddresses, 0, day0, time.Second)
	of := func() []uint {
		for _, h := range w.Herds(day0) {
			if h.UA == winChrome {
				return h.ASNs
			}
		}
		return nil
	}
	first := of()
	if !slices.Equal(first, []uint{37963, 45102}) {
		t.Fatalf("found by %v, want the two", first)
	}
	w.See(Visit{Provider: "alibaba", ASN: 24429, UA: winChrome, Addr: v4(900)}, day0)
	w.See(Visit{Provider: "alibaba", ASN: 24429, UA: winChrome, Addr: v4(901)}, day0)
	if got := of(); !slices.Equal(got, []uint{24429, 37963, 45102}) {
		t.Fatalf("one more since: %v", got)
	}
	// The lists handed out before stay as they were, whether a number goes in
	// front of theirs or behind.
	second := of()
	w.See(Visit{Provider: "alibaba", ASN: 9, UA: winChrome, Addr: v4(902)}, day0)
	third := of()
	w.See(Visit{Provider: "alibaba", ASN: 134963, UA: winChrome, Addr: v4(903)}, day0)
	if !slices.Equal(first, []uint{37963, 45102}) || !slices.Equal(second, []uint{24429, 37963, 45102}) ||
		!slices.Equal(third, []uint{9, 24429, 37963, 45102}) {
		t.Fatalf("a list handed out before changed: %v, %v, %v", first, second, third)
	}
	for i := range 40 {
		w.See(Visit{Provider: "alibaba", ASN: uint(50000 + i), UA: winChrome, Addr: v4(2000 + i)}, day0)
	}
	if got := of(); len(got) != maxASNs || !slices.IsSorted(got) {
		t.Fatalf("%d of them, want %d, in order: %v", len(got), maxASNs, got)
	}
}

// What cannot be told apart is not counted, and a nil Watch does nothing.
func TestWhatIsNotCounted(t *testing.T) {
	w := New()
	for _, v := range []Visit{
		{UA: winChrome, Addr: v4(1)},
		{Provider: "ovh", Addr: v4(1)},
		{Provider: "ovh", UA: winChrome},
		{Provider: "ovh", UA: strings.Repeat("x", MaxUA+1), Addr: v4(1)},
		{Provider: "ovh", UA: "Mozilla/5.0 \xff Chrome/1", Addr: v4(1)},
	} {
		if f, in := w.See(v, day0); f != nil || in || len(w.visitors) != 0 {
			t.Errorf("%+v was counted", v)
		}
	}
	var none *Watch
	if f, in := none.See(Visit{Provider: "ovh", UA: winChrome, Addr: v4(1)}, day0); f != nil || in {
		t.Error("a nil Watch found something")
	}
	if none.Holds("ovh", winChrome, day0) || none.Herds(day0) != nil || none.Load("", nil, day0) != nil || none.Save("", day0, true) != nil {
		t.Error("a nil Watch is not empty")
	}
}

// The tables are bounded: whoever was not seen for the longest goes, and a
// flood of other browsers does not take the herd that was found with it.
func TestTheTablesAreBounded(t *testing.T) {
	w := New()
	w.max = 200
	_, _, at := see(w, winChrome, 0, 60, 0, day0, time.Second)
	for i := range 1000 {
		w.See(Visit{Provider: "ovh", UA: fmt.Sprintf("%s v%d", macChrome, i), Addr: v4(1)}, at)
	}
	if len(w.visitors) != 200 || w.order.Len() != 200 || len(w.groups) != 200 {
		t.Fatalf("%d visitors, %d in order, %d groups; want 200 of each", len(w.visitors), w.order.Len(), len(w.groups))
	}
	if !w.Holds("alibaba", winChrome, at) {
		t.Fatal("the herd went with its visitors")
	}
	w = New()
	for h := range maxHerds + 5 {
		see(w, fmt.Sprintf("%s v%d", winChrome, h), 0, MinAddresses, 0, day0.Add(time.Duration(h)*time.Minute), time.Second)
	}
	now := day0.Add(time.Duration(maxHerds+5) * time.Minute)
	if n := len(w.Herds(now)); n != maxHerds {
		t.Fatalf("%d herds, want %d", n, maxHerds)
	}
	if w.Holds("alibaba", winChrome+" v4", now) || !w.Holds("alibaba", winChrome+" v5", now) {
		t.Fatal("not the ones met first went")
	}
}

// The herds outlive a restart; the day's visitors do not.
func TestTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "cloud-herds.json")
	w := New()
	_, _, at := see(w, winChrome, 0, 82, 1, day0, time.Second)
	if err := w.Save(path, at, false); err != nil {
		t.Fatal(err)
	}
	known := func(id string) bool { return id == "alibaba" }
	again := New()
	if err := again.Load(path, known, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := again.Herds(at.Add(time.Hour)); len(got) != 1 || !reflect.DeepEqual(got[0], w.Herds(at)[0]) {
		t.Fatalf("read back %+v, want %+v", got, w.Herds(at))
	}
	if _, in := again.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(9000)}, at.Add(time.Hour)); !in {
		t.Fatal("not held after the restart")
	}
	if len(again.visitors) != 1 {
		t.Fatalf("%d visitors after the restart, want the one", len(again.visitors))
	}

	// Nobody of a herd whose time went by while the daemon was off.
	late := New()
	if err := late.Load(path, known, at.Add(Hold+time.Minute)); err != nil || len(late.herds) != 0 {
		t.Fatalf("a week later: %v, %d herds", err, len(late.herds))
	}
	// No file yet: nothing to say.
	if err := New().Load(filepath.Join(t.TempDir(), "none.json"), known, at); err != nil {
		t.Fatal(err)
	}
}

// The file with as many herds as are kept, of the longest User-Agents, is one
// that is read again.
func TestTheLongestFileIsReadAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cloud-herds.json")
	w := New()
	for h := range maxHerds {
		// A quotation mark takes two bytes in JSON, and a line separator six for three.
		ua := fmt.Sprintf("%04d%s%s", h, strings.Repeat(`"<`, (MaxUA-4-3)/2), "\u2028")
		for i := range MinAddresses {
			w.See(Visit{Provider: "alibaba", ASN: uint(4294967000 + i), UA: ua, Addr: v4(i)}, day0)
		}
	}
	if n := len(w.Herds(day0)); n != maxHerds {
		t.Fatalf("%d herds, want %d", n, maxHerds)
	}
	if err := w.Save(path, day0, true); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > stateMax/2 {
		t.Errorf("%d bytes, more than half of what is read", fi.Size())
	}
	again := New()
	if err := again.Load(path, func(string) bool { return true }, day0); err != nil {
		t.Fatal(err)
	}
	if got := again.Herds(day0); len(got) != maxHerds || len(got[0].ASNs) != maxASNs {
		t.Fatalf("read back %d herds, %d networks in the first", len(got), len(got[0].ASNs))
	}
}

// What is written, and when: at once when a herd comes or goes, by the hour
// while it is only met again, and at the end whatever is behind.
func TestWhenTheFileIsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cloud-herds.json")
	written := func() (herds []Herd) {
		t.Helper()
		b, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		var s state
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		return s.Herds
	}
	w := New()
	_, _, at := see(w, winChrome, 0, MinAddresses-1, 0, day0, time.Second)
	if err := w.Save(path, at, true); err != nil || written() != nil {
		t.Fatalf("nothing found yet, and a file: %v", err)
	}
	w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(100)}, at)
	if err := w.Save(path, at, false); err != nil || len(written()) != 1 {
		t.Fatalf("found: %v, %v", err, written())
	}
	met := at.Add(10 * time.Minute)
	w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(101)}, met)
	if err := w.Save(path, met, false); err != nil || written()[0].Addresses != 60 {
		t.Fatalf("met ten minutes later: written already (%v)", err)
	}
	if err := w.Save(path, met, true); err != nil || written()[0].Addresses != 61 {
		t.Fatalf("the last word is not in the file (%v)", err)
	}
	w.See(Visit{Provider: "alibaba", UA: winChrome, Addr: v4(102)}, met.Add(time.Minute))
	if err := w.Save(path, met.Add(61*time.Minute), false); err != nil || written()[0].Addresses != 62 {
		t.Fatalf("an hour later: not written (%v)", err)
	}
	// Its time is over: gone from the file by itself.
	if err := w.Save(path, met.Add(Hold+time.Hour), false); err != nil || len(written()) != 0 {
		t.Fatalf("a week later: %v, %v", err, written())
	}
}

// A write that failed is made up for.
func TestAFailedWriteIsTriedAgain(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w := New()
	_, _, at := see(w, winChrome, 0, MinAddresses, 0, day0, time.Second)
	if err := w.Save(filepath.Join(blocked, "cloud-herds.json"), at, false); err == nil {
		t.Fatal("written under a file")
	}
	path := filepath.Join(dir, "cloud-herds.json")
	if err := w.Save(path, at.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("the herd found before the failure was never written")
	}
}

// What a file may say that is not so.
func TestAFileThatIsNotRight(t *testing.T) {
	now := day0
	known := func(id string) bool { return id == "ovh" }
	load := func(body string) (*Watch, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "h.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		w := New()
		return w, w.Load(path, known, now)
	}
	for name, body := range map[string]string{
		"no JSON":        "herds: none",
		"no version":     `{"herds":[]}`,
		"a later one":    `{"version":2,"herds":[]}`,
		"without an end": `{"version":1,"herds":[` + strings.Repeat(" ", stateMax) + `]}`,
	} {
		if w, err := load(body); err == nil || len(w.herds) != 0 {
			t.Errorf("%s: no error, or herds from it", name)
		}
	}
	row := func(provider, ua string, since, met time.Time) Herd {
		return Herd{Provider: provider, ASNs: []uint{16276, 0, 16276, 1}, UA: ua, Since: since, LastMet: met, Addresses: 60}
	}
	b, err := json.Marshal(state{Version: 1, Herds: []Herd{
		row("ovh", winChrome, now.Add(48*time.Hour), now.Add(72*time.Hour)), // a clock that was ahead
		row("no-such-cloud", winChrome, now, now),
		row("ovh", "", now, now),
		row("ovh", strings.Repeat("x", MaxUA+1), now, now),
		row("ovh", macChrome, now.Add(-9*24*time.Hour), now.Add(-8*24*time.Hour)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	w, err := load(string(b))
	if err != nil {
		t.Fatal(err)
	}
	got := w.Herds(now)
	if len(got) != 1 || got[0].UA != winChrome || got[0].LastMet.After(now) || got[0].Since.After(now) {
		t.Fatalf("read %+v; want the first row, with its times by now's", got)
	}
	if !slices.Equal(got[0].ASNs, []uint{1, 16276}) {
		t.Fatalf("AS numbers %v; want each once, in order, and no 0", got[0].ASNs)
	}
	if w.Holds("ovh", winChrome, now.Add(Hold+time.Hour)) {
		t.Fatal("held past its time by the clock that was ahead")
	}
}
