package webbotauth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// operatorSite is an operator whose directory changes while a test goes on, and
// the verifier that asks it.  Its clock stands still between two calls of pass.
type operatorSite struct {
	t   *testing.T
	v   *Verifier
	url string

	mu     sync.Mutex
	at     time.Time
	asked  int           // the times the directory was asked
	status int           // what it answers with
	body   string        // ... and the list
	hold   chan struct{} // where set, an answer waits until it is closed
	nonce  int
}

func newOperatorSite(t *testing.T, keys ...*fixtureKey) *operatorSite {
	t.Helper()
	o := &operatorSite{t: t, at: time.Unix(1735689600, 0), status: http.StatusOK, body: directoryOf(keys...)}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		o.asked++
		status, body, hold := o.status, o.body, o.hold
		o.mu.Unlock()
		if hold != nil {
			<-hold
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	o.url = srv.URL + "/"
	o.v = New()
	o.v.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	o.v.Now = func() time.Time {
		o.mu.Lock()
		defer o.mu.Unlock()
		return o.at
	}
	return o
}

// directoryOf is the directory that lists these keys.
func directoryOf(keys ...*fixtureKey) string {
	list := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		list = append(list, map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": k.thumb, "x": k.xRaw})
	}
	b, _ := json.Marshal(map[string]any{"keys": list})
	return string(b)
}

// answers sets what the directory answers from now on.
func (o *operatorSite) answers(status int, body string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.status, o.body = status, body
}

func (o *operatorSite) pass(d time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.at = o.at.Add(d)
}

func (o *operatorSite) timesAsked() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.asked
}

// request is one the operator's agent signs now, with this key.
func (o *operatorSite) request(k *fixtureKey) *http.Request {
	o.t.Helper()
	o.mu.Lock()
	o.nonce++
	at, nonce := o.at.Unix(), fmt.Sprintf("n%d", o.nonce)
	o.mu.Unlock()
	own := *k
	own.agentURL = o.url
	return signedRequest(o.t, &own, at-1, at+60, nonce)
}

// want sends one request signed with k: reason is what it is refused for, and
// "" where it passes; asked is how often the directory has been asked by then.
func (o *operatorSite) want(what string, k *fixtureKey, reason string, asked int) {
	o.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // where it waits for good
	defer cancel()
	res := o.v.Verify(ctx, o.request(k))
	if res.OK != (reason == "") || !strings.Contains(res.Reason, reason) {
		o.t.Errorf("%s: OK=%v, reason %q; want %q", what, res.OK, res.Reason, reason)
	}
	if n := o.timesAsked(); n != asked {
		o.t.Errorf("%s: the directory was asked %d times, want %d", what, n, asked)
	}
}

// With the directory out of reach, an operator's agents were all challenged
// from the moment the copy of it was an hour old.
func TestDirectoryOutOfReachLeavesTheKeysGood(t *testing.T) {
	key := newFixtureKey(t)
	o := newOperatorSite(t, key)
	o.want("the first request", key, "", 1)

	for _, down := range []struct {
		status int
		body   string
	}{
		{http.StatusServiceUnavailable, ""},
		{http.StatusOK, "<html>a page of the operator's</html>"},
	} {
		o.answers(down.status, down.body)
		o.pass(DefaultCacheTTL)
		n := o.timesAsked()
		o.want("the copy is due and the directory down", key, "", n+1)
		o.pass(directoryRetry - time.Second)
		o.want("the same minute", key, "", n+1)
		o.pass(time.Second)
		o.want("the next minute", key, "", n+2)

		o.answers(http.StatusOK, directoryOf(key))
		o.pass(directoryRetry)
		o.want("the directory is back", key, "", n+3)
		o.pass(DefaultCacheTTL - time.Second)
		o.want("the copy is a new one", key, "", n+3)
		o.pass(time.Second)
		o.want("and due after its own hour", key, "", n+4)
	}

	// Not for good: the operator may have withdrawn the key in the meantime.
	o.answers(http.StatusServiceUnavailable, "")
	o.pass(DefaultCacheTTL + directoryGrace - time.Second)
	n := o.timesAsked()
	o.want("down for a day", key, "", n+1)
	o.pass(time.Second)
	o.want("and longer", key, "directory fetch: directory status 503", n+1)
}

// A directory that gives nothing was asked again by every request that carried
// a signature, each held for as long as the answer took.
func TestDirectoryThatGivesNothingIsLeftAloneForAMinute(t *testing.T) {
	key := newFixtureKey(t)
	o := newOperatorSite(t, key)
	o.answers(http.StatusNotFound, "")
	for range 5 {
		o.want("nothing there yet", key, "directory fetch: directory status 404", 1)
	}
	o.answers(http.StatusOK, directoryOf(key))
	o.pass(directoryRetry - time.Second)
	o.want("the same minute", key, "directory fetch: directory status 404", 1)
	o.pass(time.Second)
	o.want("the next minute", key, "", 2)
}

// A key the operator has just published was unknown for the rest of the hour.
func TestNewKeyOfTheOperatorIsFetched(t *testing.T) {
	old, fresh, madeUp := newFixtureKey(t), newFixtureKey(t), newFixtureKey(t)
	o := newOperatorSite(t, old)
	o.want("the first request", old, "", 1)

	o.pass(10 * time.Minute)
	o.answers(http.StatusOK, directoryOf(old, fresh))
	o.want("signed with the new key", fresh, "", 2)
	o.want("signed with the one before", old, "", 2)

	// Whoever writes a keyid of their own has the directory asked once a minute.
	for range 5 {
		o.want("a made-up key", madeUp, "keyid not found", 2)
	}
	o.pass(directoryRetry)
	for range 5 {
		o.want("a made-up key, a minute on", madeUp, "keyid not found", 3)
	}
	o.want("the operator's agent meanwhile", fresh, "", 3)

	// ... and changes nothing for the operator's agents where that fails.
	o.answers(http.StatusServiceUnavailable, "")
	o.pass(directoryRetry)
	o.want("a made-up key, and the directory down", madeUp, "directory fetch", 4)
	o.want("the operator's agent meanwhile", fresh, "", 4)
}

// A key that is gone from the directory is refused once the copy is due, an
// empty list included: that is how an operator withdraws one.
func TestWithdrawnKeyIsRefused(t *testing.T) {
	for _, list := range []string{directoryOf(newFixtureKey(t)), directoryOf()} {
		key := newFixtureKey(t)
		o := newOperatorSite(t, key)
		o.want("the first request", key, "", 1)
		o.answers(http.StatusOK, list)
		o.pass(DefaultCacheTTL - time.Second)
		o.want("within the hour", key, "", 1)
		o.pass(time.Second)
		o.want("the copy is due", key, "keyid not found", 2)
		o.answers(http.StatusServiceUnavailable, "")
		o.pass(directoryRetry)
		o.want("the directory is down now", key, "directory fetch", 3)
	}
}

// Requests that come while the directory is asked wait for that answer.  Those
// that have a key to go by do not.
func TestDirectoryIsAskedOnceAtATime(t *testing.T) {
	key := newFixtureKey(t)
	o := newOperatorSite(t, key)
	verifyAll := func(n int) <-chan Result {
		out := make(chan Result, n)
		for range n {
			r := o.request(key)
			go func() { out <- o.v.Verify(context.Background(), r) }()
		}
		return out
	}
	// hold keeps the directory from answering until release.
	hold := func() (release func()) {
		c := make(chan struct{})
		o.mu.Lock()
		o.hold = c
		o.mu.Unlock()
		release = sync.OnceFunc(func() { close(c) })
		t.Cleanup(release) // or the server's own end would wait for it
		return release
	}
	waitAsked := func(n int) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); o.timesAsked() < n; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the directory was not asked for the %d. time", n)
			}
		}
	}

	release := hold()
	first := verifyAll(20)
	waitAsked(1)
	select {
	case res := <-first:
		t.Errorf("a request did not wait for the answer: %+v", res)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	for range 20 {
		if res := <-first; !res.OK {
			t.Errorf("one of 20 at once: %s", res.Reason)
		}
	}
	if n := o.timesAsked(); n != 1 {
		t.Errorf("20 requests at once asked the directory %d times", n)
	}

	o.pass(DefaultCacheTTL)
	release = hold()
	asks := verifyAll(1)
	waitAsked(2)
	for range 5 {
		if res := <-verifyAll(1); !res.OK {
			t.Errorf("while the directory is asked: %s", res.Reason)
		}
	}
	select {
	case <-asks: // its fetch has been given up
		t.Fatal("requests with a key to go by waited for the directory")
	default:
	}
	release()
	if res := <-asks; !res.OK {
		t.Errorf("the request that asked: %s", res.Reason)
	}
	if n := o.timesAsked(); n != 2 {
		t.Errorf("the directory was asked %d times, want 2", n)
	}
}

// The server survives a panic.  One while the directory is asked must not leave
// everyone after it waiting for the answer.
func TestDirectoryFetchThatPanicsLeavesNobodyWaiting(t *testing.T) {
	key := newFixtureKey(t)
	o := newOperatorSite(t, key)
	client := o.v.HTTPClient
	o.v.HTTPClient = &http.Client{Transport: panics{}}
	func() {
		defer func() { _ = recover() }()
		o.v.Verify(context.Background(), o.request(key))
	}()
	o.v.HTTPClient = client
	o.want("the same minute", key, "directory fetch", 0)
	o.pass(directoryRetry)
	o.want("the next minute", key, "", 1)
}

type panics struct{}

func (panics) RoundTrip(*http.Request) (*http.Response, error) { panic("in the fetch") }

// The answer is for whoever comes in the next minute as well.  A client that
// hangs up while its request asks leaves no failure for them.
func TestDirectoryAnswerDoesNotEndWithTheRequest(t *testing.T) {
	key := newFixtureKey(t)
	o := newOperatorSite(t, key)
	ctx, hangUp := context.WithCancel(context.Background())
	hangUp()
	if res := o.v.Verify(ctx, o.request(key)); !res.OK {
		t.Errorf("the request that asked: %s", res.Reason)
	}
	o.want("the next one", key, "", 1)
}

// TestLive_OperatorDirectories asks every operator the page offers for its
// directory, as the daemon does, and wants a key in it that a signature can be
// checked with.  Looked at with curl, which takes any type of answer, one had
// seemed good that refused the daemon.  Network-guarded (UNMASK_LIVE=1) so it
// never runs in CI / offline.
func TestLive_OperatorDirectories(t *testing.T) {
	if os.Getenv("UNMASK_LIVE") == "" {
		t.Skip("set UNMASK_LIVE=1 to run the network directory fetch")
	}
	for _, p := range settings.WebBotAuthOperatorPresets {
		keys, err := New().fetchDirectory(t.Context(), &url.URL{Scheme: "https", Host: p.Host, Path: WellKnownPath})
		if err != nil {
			t.Errorf("%s: %v", p.Host, err)
			continue
		}
		usable := 0
		for _, k := range keys {
			id := jwkThumbprintEd25519(k.X)
			if k.Kty == "RSA" {
				id = jwkThumbprintRSA(k.N, k.E)
			}
			if _, ok := findKeyByID(keys, id, time.Now()); ok {
				usable++
			}
		}
		if usable == 0 {
			t.Errorf("%s: none of its %d keys can be used", p.Host, len(keys))
		}
		t.Logf("%s: %d of %d keys can be used", p.Host, usable, len(keys))
	}
}
