package nginxlog

import (
	"fmt"
	"strings"
	"testing"
)

// statusLine is an access-log line as the configuration writes it with the
// status field: why=, lp= and st= ahead of the User-Agent.
func statusLine(ip, why, lp, st, sfd, pv, ob, ua string) string {
	observe := ""
	if ob != "" {
		observe = " ob=" + ob
	}
	return fmt.Sprintf("<134>1761700000.000 site=shop.example.com kind= fc=0 hp=0 ip=%s ja4=t13d1516h2_8daaf6152771_02713d6af862 hpuri= bp=0 scheme=https cr=%s pv=%s sb=0 sfs= sfd=%s rh= bv= bvid= mo= mc= why=%s lp=%s st=%s ua=%s",
		ip, observe, pv, sfd, why, lp, st, ua)
}

// The line carries the status after lp= and ahead of the User-Agent; a line
// from a configuration rendered before the field parses as it did, with no
// status, and a User-Agent that spells the field does not become it.
func TestParseStatusField(t *testing.T) {
	r := &Reader{}
	p, ok := r.parse(statusLine("203.0.113.9", "cookie", "/wp-login.php", "404", "document", "0", "", "Mozilla/5.0 st=200 lp=/x"))
	if !ok {
		t.Fatal("the line with st= did not parse")
	}
	if p.st != 404 || p.lp != "/wp-login.php" || p.why != "cookie" || p.sfd != "document" || p.ua != "Mozilla/5.0 st=200 lp=/x" {
		t.Errorf("st=%d lp=%q why=%q sfd=%q ua=%q", p.st, p.lp, p.why, p.sfd, p.ua)
	}
	// Rendered before the field: the fields around it are where they were.
	old := "<134>1761700000.123 site=s1.example kind= fc=0 hp=0 ip=203.0.113.9 ja4=t13d_a hpuri= bp=0 scheme=https cr= pv=0 sb=0 sfs= sfd= rh= bv= bvid= mo= mc= why=name lp=/feed ua=Bot st=404"
	p, ok = r.parse(old)
	if !ok || p.st != 0 || p.why != "name" || p.lp != "/feed" || p.ua != "Bot st=404" {
		t.Errorf("a line without the field: ok=%v st=%d why=%q lp=%q ua=%q", ok, p.st, p.why, p.lp, p.ua)
	}
	// bx= after st=: read, and a User-Agent that spells it does not become it.
	p, ok = r.parse(strings.Replace(statusLine("203.0.113.9", "nogate", "/x", "404", "", "0", "", "curl/8 bx=1"), " st=404 ", " st=404 bx=1 ", 1))
	if !ok || !p.bx || p.st != 404 || p.ua != "curl/8 bx=1" {
		t.Errorf("a line with bx=1: ok=%v bx=%v st=%d ua=%q", ok, p.bx, p.st, p.ua)
	}
	if p, ok := r.parse(statusLine("203.0.113.9", "nogate", "/x", "404", "", "0", "", "curl/8 bx=1")); !ok || p.bx {
		t.Errorf("a line without bx=: ok=%v bx=%v", ok, p.bx)
	}
	// Not three digits is not a status: the line is none the configuration
	// writes, and is not taken for one.
	for _, st := range []string{"40", "4040", "4x4", "-"} {
		if p, ok := r.parse(statusLine("203.0.113.9", "cookie", "/x", st, "", "0", "", "curl/8")); ok && p.st != 0 {
			t.Errorf("st=%s parsed as the status %d", st, p.st)
		}
	}
}

// The observer is handed every parsed line: the client, what it was
// answered, the path, what let it through -- a link preview the
// configuration checked by its network told from a name alone -- whether the
// site only watches, and what says whether a page had a browser send the
// request (Sec-Fetch-Site, Sec-Fetch-Dest, the host its Referer names, an
// Origin header, and
// whether it came over plain HTTP, where a browser says none of that), and
// what the configuration makes of the client whatever let it through.
func TestRequestObserverIsHandedTheLine(t *testing.T) {
	r := &Reader{}
	var got []Request
	r.SetRequestObserver(func(q Request) { got = append(got, q) })
	r.onLine(statusLine("203.0.113.9", "cookie", "/.env", "404", "", "0", "", "scanner/1.0"))
	r.onLine(statusLine("203.0.113.10", "name", "/feed", "200", "document", "1", "", "PreviewBot/1.0"))
	r.onLine(statusLine("203.0.113.11", "name", "/feed", "200", "", "0", "1", "NameBot/1.0"))
	r.onLine(statusLine("203.0.113.12", "", "", "403", "", "0", "", "curl/8"))
	r.onLine("not a line of the log")
	framed := statusLine("203.0.113.13", "nogate", "/x", "404", "iframe", "0", "", "Mozilla/5.0")
	r.onLine(strings.Replace(framed, " sfs= sfd=iframe rh= ", " sfs=cross-site sfd=iframe rh=elsewhere.example ", 1))
	plain := statusLine("203.0.113.14", "nogate", "/y", "404", "", "0", "", "Mozilla/5.0")
	r.onLine(strings.Replace(plain, " scheme=https ", " scheme=http ", 1))
	// A location with no gate: why=nogate and bp=1 whatever the request
	// was; sb=, bx= and pv= say what the configuration makes of it.
	named := statusLine("203.0.113.15", "nogate", "/z", "404", "", "1", "", "SomeBot/1.0")
	named = strings.Replace(named, " bp=0 ", " bp=1 ", 1)
	named = strings.Replace(named, " sb=0 ", " sb=1 ", 1)
	r.onLine(strings.Replace(named, " st=404 ", " st=404 bx=1 ", 1))
	ws := statusLine("203.0.113.16", "nogate", "/ws", "404", "", "0", "", "Mozilla/5.0")
	r.onLine(strings.Replace(ws, " st=404 ", " st=404 bx=0 og=1 ", 1))
	if len(got) != 8 {
		t.Fatalf("the observer was handed %d lines, want 8 (the one that does not parse is nobody's)", len(got))
	}
	want := []Request{
		{IP: "203.0.113.9", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Site: "shop.example.com", Status: 404, Path: "/.env", Why: LetCookie, UA: "scanner/1.0"},
		{IP: "203.0.113.10", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Site: "shop.example.com", Status: 200, Path: "/feed", Why: LetPreview, FetchDest: "document", Preview: true, UA: "PreviewBot/1.0"},
		{IP: "203.0.113.11", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Site: "shop.example.com", Status: 200, Path: "/feed", Why: LetName, Monitor: true, UA: "NameBot/1.0"},
		{IP: "203.0.113.12", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Site: "shop.example.com", Status: 403, UA: "curl/8"},
		{IP: "203.0.113.13", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Site: "shop.example.com", Status: 404, Path: "/x", Why: LetNoGate,
			FetchSite: "cross-site", FetchDest: "iframe", RefHost: "elsewhere.example", UA: "Mozilla/5.0"},
		{IP: "203.0.113.14", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Site: "shop.example.com", Status: 404, Path: "/y", Why: LetNoGate,
			Plaintext: true, UA: "Mozilla/5.0"},
		{IP: "203.0.113.15", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Site: "shop.example.com", Status: 404, Path: "/z", Why: LetNoGate,
			Named: true, Bypassed: true, Preview: true, UA: "SomeBot/1.0"},
		{IP: "203.0.113.16", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Site: "shop.example.com", Status: 404, Path: "/ws", Why: LetNoGate,
			Origin: true, UA: "Mozilla/5.0"},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d:\n got %+v\nwant %+v", i+1, got[i], want[i])
		}
	}
	// Taken off, it is told nothing more.
	r.SetRequestObserver(nil)
	r.onLine(statusLine("203.0.113.9", "cookie", "/.env", "404", "", "0", "", "scanner/1.0"))
	if len(got) != 8 {
		t.Errorf("a removed observer was handed a line")
	}
}
