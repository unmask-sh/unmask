package nginxlog

import "testing"

// A honeypot trip bans its client only when it says nothing of where it
// came from: no page (a subresource, a navigation from one, a Referer), and
// no browser saying its user started it (Sec-Fetch-Site: none -- a typed
// address carries it, and so does a link opened from a mail or chat app, a
// bookmark, a QR code, and whatever those redirect to), and never over plain
// HTTP, where a browser says nothing of either.
func TestTripBannable(t *testing.T) {
	cases := []struct {
		sfs, sfd, rh string
		plaintext    bool
		want         bool
		why          string
	}{
		{"", "", "", false, true, "a scanner sends none of the headers"},
		{"", "document", "", false, true, "a client that says document and no more"},
		{"", "empty", "", false, true, "a program that says empty and no more"},
		{"bogus", "", "", false, true, "a value no browser sends counts as no header (forward-auth reads it raw; nginx's map lets only the four through)"},
		{"none", "document", "", false, false, "an address its user opened: typed, a bookmark, a link from a mail or chat app, a redirect after any of those"},
		{"none", "empty", "", false, false, "a fetch the browser says its user started"},
		{"cross-site", "image", "", false, false, "an <img> on a third party's page"},
		{"cross-site", "document", "", false, false, "a link clicked on another site"},
		{"same-origin", "document", "", false, false, "a link in a post on this site"},
		{"same-site", "iframe", "", false, false, "a frame on a sibling host"},
		{"none", "image", "", false, false, "a subresource whatever its site"},
		{"", "", "attacker.example", false, false, "a Referer, with no Sec-Fetch at all"},
		{"", "script", "", false, false, "a <script src> from an old browser"},
		{"", "", "", true, false, "over plain HTTP a browser sends no Sec-Fetch-*: a link opened there says no more than a scanner"},
		{"", "document", "", true, false, "the same, whatever else it says"},
	}
	for _, c := range cases {
		if got := TripBannable(c.sfs, c.sfd, c.rh, c.plaintext); got != c.want {
			t.Errorf("TripBannable(%q, %q, %q, %v) = %v, want %v (%s)", c.sfs, c.sfd, c.rh, c.plaintext, got, c.want, c.why)
		}
	}
}

// The three fields parse from a line that carries them, and a line from a
// configuration that predates them still parses with them empty.
func TestParseTripFields(t *testing.T) {
	r := &Reader{}
	p, ok := r.parse("1700000000.123 site=example.com kind= fc=0 hp=1 ip=203.0.113.9 ja4=t13d1516h2_8daaf6152771_b0da82dd1658 hpuri=/?q=%27 bp=0 scheme=https cr=- pv=0 sb=0 sfs=cross-site sfd=image rh=attacker.example ua=Mozilla/5.0 (X11) Gecko")
	if !ok {
		t.Fatal("line with the trip fields did not parse")
	}
	if p.sfs != "cross-site" || p.sfd != "image" || p.rh != "attacker.example" || p.ua != "Mozilla/5.0 (X11) Gecko" {
		t.Errorf("fields: sfs=%q sfd=%q rh=%q ua=%q", p.sfs, p.sfd, p.rh, p.ua)
	}
	if r.honeypotBanAllowed(p) {
		t.Error("a cross-site image trip was allowed to ban")
	}
	// A trap URL behind a link someone was sent, opened from a mail or chat
	// app: the browser says its user started the navigation, and nothing
	// more -- no Referer -- as nginx logs it.
	sent, ok := r.parse("1700000000.123 site=example.com kind= fc=0 hp=1 ip=203.0.113.9 ja4=t13d1516h2_8daaf6152771_b0da82dd1658 hpuri=/wp-login.php bp=0 scheme=https cr=- pv=0 sb=0 sfs=none sfd=document rh= ua=Mozilla/5.0 (X11) Gecko")
	if !ok {
		t.Fatal("line of a trip its user opened did not parse")
	}
	if sent.sfs != "none" || sent.sfd != "document" || sent.rh != "" {
		t.Errorf("a trip its user opened: sfs=%q sfd=%q rh=%q", sent.sfs, sent.sfd, sent.rh)
	}
	if r.honeypotBanAllowed(sent) {
		t.Error("a trip its user opened (a link from a mail or chat app) was allowed to ban")
	}
	old, ok := r.parse("1700000000.123 site=example.com kind= fc=0 hp=1 ip=203.0.113.9 ja4=- hpuri=/?q=%27 bp=0 scheme=https cr=- pv=0 sb=0 ua=curl/8.0")
	if !ok {
		t.Fatal("line without the trip fields did not parse")
	}
	if old.sfs != "" || old.sfd != "" || old.rh != "" || old.ua != "curl/8.0" {
		t.Errorf("old line: sfs=%q sfd=%q rh=%q ua=%q", old.sfs, old.sfd, old.rh, old.ua)
	}
	if !r.honeypotBanAllowed(old) {
		t.Error("a bare scanner trip was not allowed to ban")
	}
}

// A rescued crawler name is exempt from the honeypot ban, unless the name is
// one the configuration verifies against a vendor range and this request was
// not passed on that range.
func TestHoneypotBanSearchBotRange(t *testing.T) {
	r := &Reader{}
	r.SetSearchBotCheck(func(ua string) bool { return ua == "Googlebot" || ua == "SomeFeedReader" })
	r.SetRangeVerifiedCheck(func(ua string) bool { return ua == "Googlebot" })
	line := func(ua string, bp string) parsed {
		p, ok := r.parse("1700000000.123 site=example.com kind= fc=0 hp=1 ip=203.0.113.9 ja4=- hpuri=/?q=%27 bp=" + bp + " scheme=https cr=- pv=0 sb=0 ua=" + ua)
		if !ok {
			t.Fatalf("line for %q did not parse", ua)
		}
		return p
	}
	if r.honeypotBanAllowed(line("Googlebot", "1")) {
		t.Error("a range-passed Googlebot was allowed to ban")
	}
	if !r.honeypotBanAllowed(line("Googlebot", "0")) {
		t.Error("a Googlebot name from outside the range kept its exemption")
	}
	if r.honeypotBanAllowed(line("SomeFeedReader", "0")) {
		t.Error("a name without a vendor range lost its exemption")
	}
}

// A name the configuration holds to its vendor's addresses is a crawler's
// name only on a request from them.  Worn from anywhere else it buys no
// immunity from the trap.
func TestHoneypotBanAddressHeldName(t *testing.T) {
	r := &Reader{}
	r.SetSearchBotCheck(func(ua string) bool { return ua == "DatadogSynthetics" || ua == "SomeFeedReader" })
	// The vendor's one address here is 192.0.2.10.
	r.SetNameOffAddressCheck(func(ua, ip string) bool { return ua == "DatadogSynthetics" && ip != "192.0.2.10" })
	line := func(ua, ip, bp string) parsed {
		p, ok := r.parse("1700000000.123 site=example.com kind= fc=1 hp=1 ip=" + ip + " ja4=- hpuri=/.env bp=" + bp + " scheme=https cr=- pv=0 sb=0 ua=" + ua)
		if !ok {
			t.Fatalf("line for %q from %s did not parse", ua, ip)
		}
		return p
	}
	if r.honeypotBanAllowed(line("DatadogSynthetics", "192.0.2.10", "0")) {
		t.Error("the name from the vendor's address was allowed to ban")
	}
	if !r.honeypotBanAllowed(line("DatadogSynthetics", "203.0.113.9", "0")) {
		t.Error("the name from outside the vendor's addresses kept a crawler's exemption")
	}
	// An address the operator bypasses -- their own test location -- is
	// theirs to vouch for.
	if r.honeypotBanAllowed(line("DatadogSynthetics", "203.0.113.9", "1")) {
		t.Error("the name from a bypassed address was allowed to ban")
	}
	// A name no gate holds is exempt wherever it comes from, as it was.
	if r.honeypotBanAllowed(line("SomeFeedReader", "203.0.113.9", "0")) {
		t.Error("a name without a gate lost its exemption")
	}
	// With no check registered the name is any crawler's.
	r.SetNameOffAddressCheck(nil)
	if r.honeypotBanAllowed(line("DatadogSynthetics", "203.0.113.9", "0")) {
		t.Error("no check registered: the name lost its exemption")
	}
}
