package nginxlog

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// retainedHeap is the heap still allocated after a full collection.
func retainedHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// longUA is a User-Agent as nginx logs some kilobytes of bytes above 0x7e:
// four characters a byte.
var longUA = "Mozilla/5.0 " + strings.Repeat(`\xE3\x81\x82`, 1400)

// feedRetained starts a reader, hands it lines from n clients with the
// User-Agent ua -- each line a string of its own, as the receive loop makes
// one of every datagram -- and returns what stays allocated with the reader
// still alive.
func feedRetained(t *testing.T, n int, ua string, line func(i int, ua string) string) uint64 {
	t.Helper()
	r := Start("", handoverDB(t))
	defer r.Close()
	before := retainedHeap()
	for i := 0; i < n; i++ {
		r.onLine(line(i, ua))
	}
	after := retainedHeap()
	runtime.KeepAlive(r)
	if after < before {
		return 0
	}
	return after - before
}

// A line's fields are substrings of it, and Go keeps a string's whole
// backing array alive for as long as any substring is: an address or a path
// of a few bytes kept in one of the reader's tables kept the line -- as long
// as the client's User-Agent made it -- alive with it.  The tables' bounds
// count entries, and an entry cost what the client chose.  So what the
// tables keep of a line owns its bytes: the same lines with a User-Agent of
// some kilobytes keep about what they keep with a short one.
func TestReaderKeepsNoLineAlive(t *testing.T) {
	const clients = 1000
	short := "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/150.0"
	ip := func(i int) string { return fmt.Sprintf("10.9.%d.%d", i/256, i%256) }
	for _, c := range []struct {
		name string
		line func(i int, ua string) string
	}{
		// The let-through list: an address of a bucket (a hundred a
		// bucket, so ten sites), with its fingerprint, User-Agent and path.
		{"the let-through list", func(i int, ua string) string {
			return fmt.Sprintf("%d.000 site=s%d.example kind= fc=0 hp=0 ip=%s ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri= bp=1 scheme=https cr=- pv=0 sb=0 sfs= sfd= rh= bv= bvid= mo= mc= why=nogate lp=/open/%d st=404 bx=0 og= ua=%s",
				time.Now().Unix(), i%10, ip(i), i, ua)
		}},
		// The pass buckets (a day's per-address count of passes) and the
		// cookie-reuse table of the minute: a pass holder's line.
		{"the pass buckets", func(i int, ua string) string {
			return fmt.Sprintf("%d.000 site=shop.example kind=pow fc=0 hp=0 ip=%s ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri= bp=0 scheme=https cr=- pv=0 sb=0 sfs= sfd= rh= bv= bvid=%016x mo= mc= why=cookie lp= st=200 bx=0 og= ua=%s",
				time.Now().Unix(), ip(i), i+1, ua)
		}},
		// The pages AI crawlers read today, held until the day is over.
		{"the pages an AI read", func(i int, ua string) string {
			return fmt.Sprintf("%d.000 site=s%d.example kind= fc=0 hp=0 ip=%s ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri= bp=0 scheme=https cr=- pv=0 sb=1 sfs= sfd= rh= bv= bvid= mo= mc= why=name lp=/page/%d st=200 bx=0 og= rq=doc ai= ua=CCBot/2.0 %s",
				time.Now().Unix(), i%10, ip(i), i, ua)
		}},
		// The people an AI service sent, until they are written.
		{"the people an AI sent", func(i int, ua string) string {
			return fmt.Sprintf("%d.000 site=s%d.example kind= fc=0 hp=0 ip=%s ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri= bp=1 scheme=https cr=- pv=0 sb=0 sfs= sfd=document rh=chatgpt.com bv= bvid= mo= mc= why=path lp=/page/%d st=200 bx=1 og= rq=doc ai=chatgpt ua=%s",
				time.Now().Unix(), i%30, ip(i), i, ua)
		}},
	} {
		withShort := feedRetained(t, clients, short, c.line)
		withLong := feedRetained(t, clients, longUA, c.line)
		t.Logf("%s: %d clients keep %d KB with a %d-byte User-Agent, %d KB with a %d-byte one",
			c.name, clients, withShort/1024, len(short), withLong/1024, len(longUA))
		// Kept whole, the long lines keep clients x their length (over
		// five megabytes); kept as they should be, about what the short
		// ones keep.
		if withLong > 3*withShort+1<<20 {
			t.Errorf("%s: the lines with a long User-Agent keep %d KB, against %d KB with a short one: the tables keep the lines alive",
				c.name, withLong/1024, withShort/1024)
		}
	}
}

// TestOwnFieldsCoversEveryStringField: every string field of a parsed line
// is off the line after ownFields, whichever fields the struct has by then.
// The two tests above measure what the reader's tables keep today; a field
// added to parsed later and kept by a table of its own would keep the line
// again, and nothing above would say so.  This one reads the struct: a new
// string field fails here until ownFields copies it, or until it joins the
// fields named below as left on the line, with the reason.
func TestOwnFieldsCoversEveryStringField(t *testing.T) {
	// ua and uaClass are the long part of the line: what keeps them cuts
	// them first and copies the cut (keepOwn), so ownFields leaves them.
	onLine := map[string]bool{"ua": true, "uaClass": true}

	line := strings.Repeat("x", 4096)
	var p parsed
	v := reflect.ValueOf(&p).Elem()
	field := func(i int) *string { return (*string)(unsafe.Pointer(v.Field(i).UnsafeAddr())) }
	n := 0
	for i := 0; i < v.NumField(); i++ {
		switch v.Field(i).Kind() {
		case reflect.String:
			*field(i) = line[i*8 : i*8+8]
			n++
		case reflect.Bool, reflect.Int, reflect.Float64:
		default:
			// A slice, a map or a struct could hold strings of the line too,
			// and this test does not look inside one.
			t.Fatalf("parsed.%s is a %s: say here whether it can hold a part of the line", v.Type().Field(i).Name, v.Field(i).Kind())
		}
	}
	if n < 15 {
		t.Fatalf("only %d string fields found in parsed: the test is not reading the struct", n)
	}
	p.ownFields()

	lo := uintptr(unsafe.Pointer(unsafe.StringData(line)))
	hi := lo + uintptr(len(line))
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).Kind() != reflect.String {
			continue
		}
		name := v.Type().Field(i).Name
		at := uintptr(unsafe.Pointer(unsafe.StringData(*field(i))))
		inLine := at >= lo && at < hi
		switch {
		case onLine[name] && !inLine:
			t.Errorf("parsed.%s is copied by ownFields now: take it off this test's list of fields left on the line", name)
		case !onLine[name] && inLine:
			t.Errorf("parsed.%s still points into the line after ownFields: a table that keeps it keeps the whole line", name)
		}
	}
}
