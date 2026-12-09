package crawlerverify

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fakeResolver returns canned PTR / forward answers and counts calls (to prove
// caching skips DNS).
type fakeResolver struct {
	ptr     map[string][]string // ip -> hostnames
	fwd     map[string][]string // host -> ips
	ptrErr  map[string]error
	fwdErr  map[string]error
	addrHit int
	hostHit int
}

func (f *fakeResolver) LookupAddr(_ context.Context, ip string) ([]string, error) {
	f.addrHit++
	if e := f.ptrErr[ip]; e != nil {
		return nil, e
	}
	return f.ptr[ip], nil
}
func (f *fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	f.hostHit++
	if e := f.fwdErr[host]; e != nil {
		return nil, e
	}
	return f.fwd[host], nil
}

func newV(f *fakeResolver) *Verifier {
	v := New(f)
	// deterministic clock
	t := time.Unix(1_700_000_000, 0)
	v.now = func() time.Time { return t }
	return v
}

func TestVerify_GenuineGooglebot(t *testing.T) {
	f := &fakeResolver{
		ptr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}},
		fwd: map[string][]string{"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
	}
	r := newV(f).Verify(context.Background(), "66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	if r.Status != Verified || r.Crawler != "Googlebot" {
		t.Fatalf("got %+v, want Verified/Googlebot", r)
	}
}

func TestVerify_ForgedWrongPTRDomain(t *testing.T) {
	f := &fakeResolver{
		ptr: map[string][]string{"1.2.3.4": {"host.cheap-vps.example."}},
	}
	r := newV(f).Verify(context.Background(), "1.2.3.4", "Googlebot/2.1")
	if r.Status != Forged {
		t.Fatalf("got %+v, want Forged (PTR not a google domain)", r)
	}
	if f.hostHit != 0 {
		t.Errorf("forward lookup should be skipped when PTR domain doesn't match")
	}
}

func TestVerify_ForgedForwardMismatch(t *testing.T) {
	// PTR *looks* like google, but forward-confirm returns a different IP.
	f := &fakeResolver{
		ptr: map[string][]string{"1.2.3.4": {"x.googlebot.com"}},
		fwd: map[string][]string{"x.googlebot.com": {"9.9.9.9"}},
	}
	r := newV(f).Verify(context.Background(), "1.2.3.4", "Googlebot")
	if r.Status != Forged {
		t.Fatalf("got %+v, want Forged (forward-confirm failed)", r)
	}
}

func TestVerify_NotApplicable(t *testing.T) {
	f := &fakeResolver{}
	r := newV(f).Verify(context.Background(), "1.2.3.4", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0")
	if r.Status != NotApplicable {
		t.Fatalf("got %+v, want NotApplicable", r)
	}
	if f.addrHit != 0 {
		t.Errorf("no DNS should happen for a non-crawler UA")
	}
}

func TestVerify_UnresolvedOnPTRError(t *testing.T) {
	f := &fakeResolver{ptrErr: map[string]error{"1.2.3.4": errors.New("timeout")}}
	r := newV(f).Verify(context.Background(), "1.2.3.4", "bingbot/2.0")
	if r.Status != Unresolved || r.Crawler != "Bingbot" {
		t.Fatalf("got %+v, want Unresolved/Bingbot", r)
	}
}

func TestVerify_Bingbot(t *testing.T) {
	f := &fakeResolver{
		ptr: map[string][]string{"40.77.167.1": {"msnbot-40-77-167-1.search.msn.com"}},
		fwd: map[string][]string{"msnbot-40-77-167-1.search.msn.com": {"40.77.167.1"}},
	}
	r := newV(f).Verify(context.Background(), "40.77.167.1", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)")
	if r.Status != Verified || r.Crawler != "Bingbot" {
		t.Fatalf("got %+v, want Verified/Bingbot", r)
	}
}

func TestVerify_CacheHitSkipsDNS(t *testing.T) {
	f := &fakeResolver{
		ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com"}},
		fwd: map[string][]string{"crawl.googlebot.com": {"66.249.66.1"}},
	}
	v := newV(f)
	_ = v.Verify(context.Background(), "66.249.66.1", "Googlebot")
	callsAddr, callsHost := f.addrHit, f.hostHit
	r := v.Verify(context.Background(), "66.249.66.1", "Googlebot")
	if r.Status != Verified {
		t.Fatalf("got %+v", r)
	}
	if f.addrHit != callsAddr || f.hostHit != callsHost {
		t.Errorf("second Verify should be served from cache (addr %d->%d, host %d->%d)", callsAddr, f.addrHit, callsHost, f.hostHit)
	}
}

func TestVerify_CacheExpires(t *testing.T) {
	f := &fakeResolver{ptrErr: map[string]error{"1.2.3.4": errors.New("timeout")}}
	v := New(f)
	base := time.Unix(1_700_000_000, 0)
	cur := base
	v.now = func() time.Time { return cur }
	_ = v.Verify(context.Background(), "1.2.3.4", "Googlebot") // Unresolved, ttlSoft=1m
	first := f.addrHit
	cur = base.Add(2 * time.Minute) // past ttlSoft
	_ = v.Verify(context.Background(), "1.2.3.4", "Googlebot")
	if f.addrHit == first {
		t.Errorf("expired soft cache should re-query DNS")
	}
}

func TestCached_NotApplicableNoDNS(t *testing.T) {
	f := &fakeResolver{}
	r, ok := newV(f).Cached("1.2.3.4", "Mozilla/5.0 Chrome/120")
	if !ok || r.Status != NotApplicable {
		t.Fatalf("got %+v ok=%v, want NotApplicable/true", r, ok)
	}
	if f.addrHit != 0 {
		t.Error("Cached must never do DNS")
	}
}

func TestCached_MissThenAsyncFill(t *testing.T) {
	f := &fakeResolver{
		ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com"}},
		fwd: map[string][]string{"crawl.googlebot.com": {"66.249.66.1"}},
	}
	v := newV(f)
	// A crawler UA with an empty cache is a miss (caller falls through).
	if _, ok := v.Cached("66.249.66.1", "Googlebot"); ok {
		t.Fatal("expected cache miss before any verification")
	}
	v.VerifyAsyncNotify("66.249.66.1", "Googlebot", nil)
	// The background worker populates the cache shortly.
	var got Result
	ok := false
	for i := 0; i < 400 && !ok; i++ {
		got, ok = v.Cached("66.249.66.1", "Googlebot")
		if !ok {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !ok || got.Status != Verified {
		t.Fatalf("async fill = %+v ok=%v, want Verified", got, ok)
	}
}

func TestVerifyAsyncNotify_NoDNSForNonCrawler(t *testing.T) {
	f := &fakeResolver{}
	v := newV(f)
	v.VerifyAsyncNotify("1.2.3.4", "Mozilla/5.0 Chrome/120", nil)
	time.Sleep(20 * time.Millisecond)
	if f.addrHit != 0 {
		t.Error("VerifyAsyncNotify must not schedule DNS for a non-crawler UA")
	}
}

func TestVerifyAsyncNotify_FiresWithResult(t *testing.T) {
	f := &fakeResolver{ptr: map[string][]string{"1.2.3.4": {"host.cheap-vps.example"}}} // non-google PTR -> Forged
	v := newV(f)
	done := make(chan Result, 1)
	v.VerifyAsyncNotify("1.2.3.4", "Googlebot", func(r Result) { done <- r })
	select {
	case r := <-done:
		if r.Status != Forged || r.Crawler != "Googlebot" {
			t.Fatalf("onDone = %+v, want Forged/Googlebot", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("onDone never fired")
	}
}

func TestVerifyAsyncNotify_SkipsNonCrawler(t *testing.T) {
	v := newV(&fakeResolver{})
	fired := make(chan struct{}, 1)
	v.VerifyAsyncNotify("1.2.3.4", "Mozilla/5.0 Chrome/120", func(r Result) { fired <- struct{}{} })
	select {
	case <-fired:
		t.Error("onDone must not fire for a non-crawler UA")
	case <-time.After(120 * time.Millisecond):
	}
}

func TestDomainMatch(t *testing.T) {
	if !domainMatch("crawl-1.googlebot.com.", []string{"googlebot.com"}) {
		t.Error("subdomain with trailing dot should match")
	}
	if !domainMatch("google.com", []string{"google.com"}) {
		t.Error("bare domain should match")
	}
	if domainMatch("notgooglebot.com", []string{"googlebot.com"}) {
		t.Error("must not match a domain that merely ends in the string without a dot boundary")
	}
	if domainMatch("evilgooglebot.com.attacker.net", []string{"googlebot.com"}) {
		t.Error("must not match when the domain is a mid-label, not a suffix")
	}
}

// A UA that carries the word "yandex" is not thereby a Yandex robot: the
// Yandex app's web view and Yandex Browser are people.  The claim is the
// robots' own mark, "+http://yandex.com/bots"; matched on the bare word, a
// phone on a home connection failed the PTR check as a forged YandexBot.
func TestYandexClaimIsTheRobotsMarkNotTheWord(t *testing.T) {
	people := []string{
		"Mozilla/5.0 (Linux; Android 10; SM-A515F Build/QP1A.190711.020; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/83.0.4103.106 Mobile Safari/537.36 YandexSearch/8.75 YandexSearchBrowser/8.75",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 YaBrowser/24.1.0.0 Yowser/2.5 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 YaBrowser/23.9.0 Mobile/15E148 Safari/604.1 Yandex",
	}
	for _, ua := range people {
		if got := ClaimedCrawler(ua); got != "" {
			t.Errorf("ClaimedCrawler(%.60q...) = %q, want none", ua, got)
		}
	}
	f := &fakeResolver{ptr: map[string][]string{"198.51.100.44": {"ppp-44.dsl.isp.example."}}}
	if r := newV(f).Verify(context.Background(), "198.51.100.44", people[0]); r.Status != NotApplicable {
		t.Errorf("a person's browser on a home connection: status %s, want n/a", r.Status)
	}
	robots := []string{
		"Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
		"Mozilla/5.0 (compatible; YandexImages/3.0; +http://yandex.com/bots)",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 8_1 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12B411 Safari/600.1.4 (compatible; YandexMobileBot/3.0; +http://yandex.com/bots)",
	}
	for _, ua := range robots {
		if got := ClaimedCrawler(ua); got != "YandexBot" {
			t.Errorf("ClaimedCrawler(%.60q...) = %q, want YandexBot", ua, got)
		}
	}
}

// The forward lookup compares addresses, not spellings.  A listener that
// takes both families writes an IPv4 client as ::ffff:a.b.c.d, and the
// resolver answers in the plain IPv4 spelling: the string comparison made
// that genuine crawler Forged, and the caller bans a Forged crawler.  The
// PTR answers are given under both spellings, so what is tested is the
// comparison, not which spelling the reverse lookup is asked with.
func TestVerify_MappedIPv4ClientIsVerified(t *testing.T) {
	const host = "crawl-192-0-2-1.googlebot.com"
	f := &fakeResolver{
		ptr: map[string][]string{"::ffff:192.0.2.1": {host + "."}, "192.0.2.1": {host + "."}},
		fwd: map[string][]string{host: {"192.0.2.1"}},
	}
	r := newV(f).Verify(context.Background(), "::ffff:192.0.2.1", "Googlebot/2.1")
	if r.Status != Verified || r.Crawler != "Googlebot" {
		t.Fatalf("got %+v, want Verified/Googlebot for the mapped spelling of the forward answer", r)
	}
}

// No web server is known to write an IPv6 client in another spelling than
// the canonical one; the comparison does not depend on it all the same.
func TestVerify_IPv6ClientInAnotherSpellingIsVerified(t *testing.T) {
	const host = "crawl.googlebot.com"
	f := &fakeResolver{
		ptr: map[string][]string{"2001:DB8:0:0:0:0:0:1": {host + "."}, "2001:db8::1": {host + "."}},
		fwd: map[string][]string{host: {"2001:db8::1"}},
	}
	r := newV(f).Verify(context.Background(), "2001:DB8:0:0:0:0:0:1", "Googlebot/2.1")
	if r.Status != Verified {
		t.Fatalf("got %+v, want Verified", r)
	}
}

// Comparing addresses is no looser than comparing strings: a forward answer
// that is another address is still a forgery, in either spelling.
func TestVerify_MappedClientWithAnotherForwardAddressIsForged(t *testing.T) {
	f := &fakeResolver{
		ptr: map[string][]string{"::ffff:192.0.2.1": {"x.googlebot.com."}, "192.0.2.1": {"x.googlebot.com."}},
		fwd: map[string][]string{"x.googlebot.com": {"192.0.2.2", "::ffff:192.0.2.3", "2001:db8::1"}},
	}
	r := newV(f).Verify(context.Background(), "::ffff:192.0.2.1", "Googlebot/2.1")
	if r.Status != Forged {
		t.Fatalf("got %+v, want Forged", r)
	}
}

// The two spellings of one client are one cache entry: the resolver is asked
// once, and Cached answers for either spelling.
func TestVerify_MappedAndPlainShareOneCacheEntry(t *testing.T) {
	const host = "crawl-192-0-2-1.googlebot.com"
	f := &fakeResolver{
		ptr: map[string][]string{"::ffff:192.0.2.1": {host + "."}, "192.0.2.1": {host + "."}},
		fwd: map[string][]string{host: {"192.0.2.1"}},
	}
	v := newV(f)
	v.Verify(context.Background(), "::ffff:192.0.2.1", "Googlebot/2.1")
	v.Verify(context.Background(), "192.0.2.1", "Googlebot/2.1")
	if f.addrHit != 1 {
		t.Errorf("the resolver was asked %d times for one client in two spellings, want once", f.addrHit)
	}
	if _, ok := v.Cached("192.0.2.1", "Googlebot/2.1"); !ok {
		t.Error("Cached has no entry for the plain spelling")
	}
	if _, ok := v.Cached("::ffff:192.0.2.1", "Googlebot/2.1"); !ok {
		t.Error("Cached has no entry for the mapped spelling")
	}
}
