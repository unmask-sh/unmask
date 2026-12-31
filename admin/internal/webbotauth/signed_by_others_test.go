package webbotauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Requests signed by somebody else.  The other tests of this package sign with
// a signer written beside the verifier, and what the two had wrong together
// went through: neither knew the bare Signature-Agent that ChatGPT sends, so
// none of its requests verified, and every test was green.

// signedByOthers is one signed request, with the headers exactly as published.
type signedByOthers struct {
	name      string
	operator  string // the host Signature-Agent names
	directory string // the keys that host publishes
	clock     int64  // a moment at which the signature is fresh
	host      string // the site the request went to
	target    string // what was asked of it
	agent     string // Signature-Agent
	input     string // Signature-Input
	signature string // Signature
}

// draftKeys: the public halves of the test keys of RFC 9421 (appendices B.1.2
// and B.1.4), which the drafts' examples are signed with.
const draftKeys = `{"keys":[
	{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"},
	{"kty":"RSA","e":"AQAB","n":"r4tmm3r20Wd_PbqvP1s2-QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct-Lh1GH45x28Rw3Ry53mm-oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7OyrFAHqgDsznjPFmTOtCEcN2Z1FpWgchwuYLPL-Wokqltd11nqqzi-bJ9cvSKADYdUAAN5WUtzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw9lq4aOT9v6d-nb4bnNkQVklLQ3fVAvJm-xdDOp9LCNCN48V2pnDOkFV6-U9nV5oyc6XI2w"}
]}`

var requestsSignedByOthers = []signedByOthers{
	{
		// A request of ChatGPT's agent, as published in
		// https://chairnerd.seatgeek.com/chasing-signature (August 2025), and
		// the key OpenAI listed then.
		name:     "ChatGPT",
		operator: "chatgpt.com",
		directory: `{"keys":[{"kid":"otMqcjr17mGyruktGvJU8oojQTSMHlVm7uO-lrcqbdg","crv":"Ed25519","kty":"OKP",
			"x":"7F_3jDlxaquwh291MiACkcS3Opq88NksyHiakzS-Y1g","use":"sig"}]}`,
		clock:     1754904031,
		host:      "api.seatgeek.com",
		target:    "/2/events?geoip=false",
		agent:     `"https://chatgpt.com"`,
		input:     `sig1=("@authority" "@method" "@path" "signature-agent");created=1754904031;keyid="otMqcjr17mGyruktGvJU8oojQTSMHlVm7uO-lrcqbdg";expires=1754907631;nonce="e4DAqAsy0-wYYNXqJhtW4fWySSbigxcU6nuqaBQnzky8vMtci4g6WYHSdnSWMS4oiOCxx5s9wBq5Q9ipbqdJZg";tag="web-bot-auth";alg="ed25519"`,
		signature: `sig1=:HMum+uuZ2Xy3H/v+W1V5+YFhT9rOEefm5/MJOPaon2Spib8KQRdSwHpz+rS8jj9A4viGptVWLGFUvFGxgdlwDw==:`,
	},
	{
		name:      "draft-ietf-webbotauth-httpsig-protocol-01, E.1.1: RSA, dictionary",
		operator:  "signature-agent.test",
		directory: draftKeys,
		clock:     1735689600,
		host:      "example.com",
		target:    "/",
		agent:     `sig2="https://signature-agent.test"`,
		input:     `sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA";alg="rsa-pss-sha512";expires=4889289600;nonce="wcfPQPh7SzkvrIVvhD00vNk9PkxJNY2NVbYl2PVBB4zmUoluSwE7W6bPtF60QA3k8g06FU7PPCD+J58YofY1zg==";tag="web-bot-auth"`,
		signature: `sig2=:iOCCPgZeV5D5KlfZLXIFQOZR2njqFiCMZIrb5HRRLrFZR5Wtpsn7HwbKfWYHqW3dYU7HV/RohjNg7fuyQ1Mdy2J4mya9JnQCZtCcIcOK/LM9Yc6g6ZTw0onurllrzEzuNQIFFkBTgPJZlA3rHioFrmDmn+nnN7HaC+it/PA2iGfENHYq9D3Ud7ZeDICmF1s5bsMgc+y+MxTPFQHxOEyhbCDjZbT5yeSkGP1Czczg7Cpf0Fz/wuF3mJJ7TL1mzQk3PPizXFr/EnjdUWri1/W8M/f93d389BFF+qbkISzAvOHEk5TqOoyrzzotTn3xmYN6SCGTHG42fK4rA4Ei0qCnnA==:`,
	},
	{
		name:      "draft-ietf-webbotauth-httpsig-protocol-01, E.1.2: RSA, bare string",
		operator:  "signature-agent.test",
		directory: draftKeys,
		clock:     1735689600,
		host:      "example.com",
		target:    "/",
		agent:     `"https://signature-agent.test"`,
		input:     `sig2=("@authority" "signature-agent");created=1735689600;keyid="oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA";alg="rsa-pss-sha512";expires=1735693200;nonce="XSHtZVCThSIAksXsH9WBs6AtxtXC0eQGiIcUGSoJstFs8lAWakjhrfwzLhyjtme5iXMZvmFWqDEs6cT3Jf+BbQ==";tag="web-bot-auth"`,
		signature: `sig2=:I1QWNzGXdP1a4dSvOHLCVOOanEYHDk+ZsVxM9MLX/p4ko69ghKwR5EOtAD96g7g4GWP7lmpM/jFAf9q8EFRDTPLjUXySwMv4YPgabv2LQihTJG2y8a2m6IGltyruwQNiqSJVUuRaG9+b17CGmAMFZh30X6GXLdQJrCARpeTqPwp2DC+a8haDE/VE5EruqzjA5/2mKwvrkzkSqeW5tOVtFwWRRHIOidquf/8Je6kM9mhgkg4arudLA5SL4wyyYE1jURIgcOl8agrfdJ5Def23DIRtiOLRa8jT9cpTLFAuFHN+mrZA/LH9h0gSIg1cPb+0cMASee5uku1KjWcFer7jWA==:`,
	},
	{
		name:      "draft-ietf-webbotauth-httpsig-protocol-01, E.2.1: Ed25519, dictionary",
		operator:  "signature-agent.test",
		directory: draftKeys,
		clock:     1735689600,
		host:      "example.com",
		target:    "/",
		agent:     `sig2="https://signature-agent.test"`,
		input:     `sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"`,
		signature: `sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:`,
	},
	{
		name:      "draft-ietf-webbotauth-httpsig-protocol-01, E.2.2: Ed25519, bare string",
		operator:  "signature-agent.test",
		directory: draftKeys,
		clock:     1735689600,
		host:      "example.com",
		target:    "/",
		agent:     `"https://signature-agent.test"`,
		input:     `sig2=("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"`,
		signature: `sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:`,
	},
	{
		// The Signature-Agent member and the signature have names of their own.
		name:      "draft-ietf-webbotauth-httpsig-protocol-00, E.1.1: RSA, member agent2",
		operator:  "signature-agent.test",
		directory: draftKeys,
		clock:     1735689600,
		host:      "example.com",
		target:    "/",
		agent:     `agent2="https://signature-agent.test"`,
		input:     `sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA";alg="rsa-pss-sha512";expires=4889289600;nonce="wcfPQPh7SzkvrIVvhD00vNk9PkxJNY2NVbYl2PVBB4zmUoluSwE7W6bPtF60QA3k8g06FU7PPCD+J58YofY1zg==";tag="web-bot-auth"`,
		signature: `sig2=:gHzpLNeHaHIO19NaJH9YMW5dcVSi2s0wOMBr6p18vcofS106sfC4KBIS0/szPlBBd1vIcyQ88B6CTEWIhRAiVrb9zfX0mx1aG12CSGWcYkSirHeyTxhbuJvXd27ed6skWoy4PjXItq38936ivUQjfdIwXh1aX6HxkAC3vRnEdSNfntkLWeEuIQ5BLIOBGE39fSwg27Qjq6OVWYas/9/aFUr3HA34MXWYdp+//cvlEKDp3kRoLOw9ro0AOr6srHrTeEtxon2afcws1aZVSlPdd2fZSEIGmw9HAHLDCEkFTERu1gH2k/zIEqgy7CAYXI9E5slog0cLg/Vc6+f8gih33g==:`,
	},
	{
		name:      "draft-ietf-webbotauth-httpsig-protocol-00, E.2.1: Ed25519, member agent2",
		operator:  "signature-agent.test",
		directory: draftKeys,
		clock:     1735689600,
		host:      "example.com",
		target:    "/",
		agent:     `agent2="https://signature-agent.test"`,
		input:     `sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"`,
		signature: `sig2=:RdNFx5Bj6au3YgAMQL/RzmUlZE8QZLIaXGRpw985hWnwPfMxT228NMk6ehRS1PSl4e8PhbNZACSanGdhEwYCCg==:`,
	},
}

// directoryAt answers for one operator's key directory and for nothing else.
type directoryAt struct{ operator, body string }

func (d directoryAt) RoundTrip(r *http.Request) (*http.Response, error) {
	if got, want := r.URL.String(), "https://"+d.operator+WellKnownPath; got != want {
		return nil, fmt.Errorf("fetched %s, want %s", got, want)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/http-message-signatures-directory+json"}},
		Body:       io.NopCloser(strings.NewReader(d.body)),
		Request:    r,
	}, nil
}

// requestAt: the request a site gets, with the target as it was sent.
func requestAt(t *testing.T, host, target string) *http.Request {
	t.Helper()
	u, err := url.ParseRequestURI(target)
	if err != nil {
		t.Fatal(err)
	}
	u.Scheme, u.Host = "https", host
	return &http.Request{Method: http.MethodGet, Host: host, URL: u, Header: http.Header{}}
}

// verifyAt checks s as it would be checked by the site host, asked for target.
// The verifier is a new one each time: a nonce passes once.
func (s signedByOthers) verifyAt(t *testing.T, host, target string) Result {
	t.Helper()
	return s.verifier().Verify(context.Background(), s.request(t, host, target))
}

func (s signedByOthers) request(t *testing.T, host, target string) *http.Request {
	t.Helper()
	req := requestAt(t, host, target)
	req.Header.Set("Signature-Agent", s.agent)
	req.Header.Set("Signature-Input", s.input)
	req.Header.Set("Signature", s.signature)
	return req
}

func (s signedByOthers) verifier() *Verifier {
	v := New()
	v.HTTPClient = &http.Client{Transport: directoryAt{s.operator, s.directory}}
	v.AllowOperator = func(h string) bool { return h == s.operator }
	v.Now = func() time.Time { return time.Unix(s.clock, 0) }
	return v
}

// signedHere is a request signed with the test key: covered lists what the
// signature covers besides Signature-Agent, lines what stands for it in the
// signature base, and params are the parameters besides keyid, alg and tag.
func signedHere(fx *fixtureKey, covered, lines, params string) signedByOthers {
	const agent = `"https://operator.test"`
	input := "(" + covered + ` "signature-agent")` + params + fmt.Sprintf(`;keyid="%s";alg="ed25519";tag="web-bot-auth"`, fx.thumb)
	base := lines + "\n" + `"signature-agent": ` + agent + "\n" + `"@signature-params": ` + input
	return signedByOthers{
		operator:  "operator.test",
		directory: fx.directory,
		clock:     1735689600,
		agent:     agent,
		input:     "sig1=" + input,
		signature: "sig1=:" + base64.StdEncoding.EncodeToString(ed25519.Sign(fx.priv, []byte(base))) + ":",
	}
}

func TestVerify_RequestsSignedByOthers(t *testing.T) {
	for _, s := range requestsSignedByOthers {
		t.Run(s.name, func(t *testing.T) {
			if res := s.verifyAt(t, s.host, s.target); !res.OK || res.Operator != s.operator {
				t.Errorf("OK=%v operator=%q reason=%q, want %s verified", res.OK, res.Operator, res.Reason, s.operator)
			}
			if res := s.verifyAt(t, "other.example", s.target); res.OK || res.Reason != "signature mismatch" {
				t.Errorf("on another site: OK=%v reason=%q, want a signature mismatch", res.OK, res.Reason)
			}
			if !strings.Contains(s.input, `"@path"`) {
				return
			}
			if res := s.verifyAt(t, s.host, "/another/page"); res.OK || res.Reason != "signature mismatch" {
				t.Errorf("for another page: OK=%v reason=%q, want a signature mismatch", res.OK, res.Reason)
			}
		})
	}
}

// A signature names its site by "@authority" or by the whole address,
// "@target-uri": the address as it was sent, like "@path".
func TestVerify_TheAddressInPlaceOfTheHost(t *testing.T) {
	fx := newFixtureKey(t)
	verify := func(host, target, signed string) Result {
		return signedHere(fx, `"@target-uri" "@method"`, `"@target-uri": `+signed+"\n"+`"@method": GET`,
			";created=1735689600;expires=1735689900").verifyAt(t, host, target)
	}
	for _, tc := range []struct{ target, signed string }{
		{"/", "https://victim.example/"},
		{"/2/events?q=%20a&b", "https://victim.example/2/events?q=%20a&b"},
		{"/a%2Fb?", "https://victim.example/a%2Fb?"},
		{"/a|b^c?d=|", "https://victim.example/a|b^c?d=|"}, // characters a browser does not encode
	} {
		if res := verify("victim.example", tc.target, tc.signed); !res.OK {
			t.Errorf("target %q signed as %q: %s", tc.target, tc.signed, res.Reason)
		}
	}
	// Made for another site, or for another page of this one.
	for _, tc := range []struct{ host, target string }{{"other.example", "/"}, {"victim.example", "/2/events"}} {
		if res := verify(tc.host, tc.target, "https://victim.example/"); res.OK || res.Reason != "signature mismatch" {
			t.Errorf("%s%s with the signature of victim.example/: OK=%v reason=%q", tc.host, tc.target, res.OK, res.Reason)
		}
	}
}

// "@path" is the path before it is decoded (RFC 9421, section 2.2.6).  Compared
// decoded, no signature that covers it verified for an address with an encoded
// character in it, as every address in Japanese has.
func TestVerify_PathIsTheOneSent(t *testing.T) {
	fx := newFixtureKey(t)
	verify := func(target, signedPath string) Result {
		return signedHere(fx, `"@authority" "@method" "@path"`,
			`"@authority": victim.example`+"\n"+`"@method": GET`+"\n"+`"@path": `+signedPath,
			";created=1735689600;expires=1735689900").verifyAt(t, "victim.example", target)
	}
	for _, tc := range []struct{ target, signed string }{
		{"/", "/"},
		{"/2/events?q=%20a", "/2/events"},
		{"/%E8%A8%98%E4%BA%8B/1", "/%E8%A8%98%E4%BA%8B/1"},
		{"/%e8%a8%98%e4%ba%8b/1", "/%e8%a8%98%e4%ba%8b/1"}, // the same page, encoded in lower case
		{"/a%2Fb", "/a%2Fb"},
		{"/a|b^c", "/a|b^c"}, // characters a browser does not encode
		{"/\xe8\xa8\x98", "/\xe8\xa8\x98"},
	} {
		if res := verify(tc.target, tc.signed); !res.OK {
			t.Errorf("target %q signed as %q: %s", tc.target, tc.signed, res.Reason)
		}
	}
	for _, tc := range []struct{ target, signed string }{
		{"/%E8%A8%98", "/\xe8\xa8\x98"},
		{"/%E8%A8%98", "/%e8%a8%98"},
		{"/a%2Fb", "/a/b"},
	} {
		if res := verify(tc.target, tc.signed); res.OK || res.Reason != "signature mismatch" {
			t.Errorf("target %q signed as %q: OK=%v reason=%q, want a signature mismatch", tc.target, tc.signed, res.OK, res.Reason)
		}
	}
	// A request target of nothing is signed as "/".
	if got, err := componentValue(&http.Request{URL: &url.URL{Scheme: "https", Host: "victim.example"}}, `"@path"`, "", ""); err != nil || got != "/" {
		t.Errorf(`"@path" of an empty path = %q, %v, want "/"`, got, err)
	}
}

// A signature passes for a day after it was made at the most, whatever expiry
// the agent wrote in it, and its nonce is remembered to the last second of that.
func TestVerify_HowLongASignaturePasses(t *testing.T) {
	const made, day = 1735689600, 24 * 60 * 60
	const host, base = "victim.example", `"@authority": victim.example`
	fx := newFixtureKey(t)
	for _, tc := range []struct {
		name, params string
		last         int64
	}{
		{"for an hour", ";created=1735689600;expires=1735693200", made + 3600},
		{"for a year", ";created=1735689600;expires=1767225600", made + day},
		{"for a year, with a nonce", `;created=1735689600;expires=1767225600;nonce="n"`, made + day},
		{"no expiry, a nonce", `;created=1735689600;nonce="n"`, made + day},
		{"no expiry, no nonce", ";created=1735689600", made + 300},
	} {
		s := signedHere(fx, `"@authority"`, base, tc.params)
		if s.clock = tc.last; !s.verifyAt(t, host, "/").OK {
			t.Errorf("%s: refused %d s after it was made", tc.name, tc.last-made)
		}
		s.clock = tc.last + 1
		if res := s.verifyAt(t, host, "/"); res.OK || res.Reason != "signature expired" {
			t.Errorf("%s: %d s after it was made: OK=%v reason=%q", tc.name, tc.last+1-made, res.OK, res.Reason)
		}
	}
	undated := signedHere(fx, `"@authority"`, base, `;expires=1735693200;nonce="n"`)
	if res := undated.verifyAt(t, host, "/"); res.OK || res.Reason != "created is missing" {
		t.Errorf("without a date: OK=%v reason=%q", res.OK, res.Reason)
	}

	for _, params := range []string{`;created=1735689600;expires=1735693200;nonce="n"`, `;created=1735689600;nonce="n"`} {
		s := signedHere(fx, `"@authority"`, base, params)
		v := s.verifier()
		if res := v.Verify(context.Background(), s.request(t, host, "/")); !res.OK {
			t.Fatalf("%s: %s", params, res.Reason)
		}
		last := int64(made + 3600)
		if !strings.Contains(params, "expires") {
			last = made + day
		}
		v.Now = func() time.Time { return time.Unix(last, 0) }
		if res := v.Verify(context.Background(), s.request(t, host, "/")); res.OK || res.Reason != "nonce replay" {
			t.Errorf("%s sent again in its last second: OK=%v reason=%q", params, res.OK, res.Reason)
		}
	}
}
