// Web Bot Auth verification (= RFC 9421 HTTP Message Signatures applied to
// bot traffic).  Lets a request prove its bot identity cryptographically
// instead of via easily-spoofed User-Agent and rDNS lookups.
//
// Wire shape (= per draft-ietf-webbotauth-httpsig-protocol-01):
//
//	Signature:        sig1=:<base64 signature>:
//	Signature-Input:  sig1=("@authority" "signature-agent";key="sig1")
//	                   ;created=<unix>;expires=<unix>
//	                   ;keyid="<base64url-jwk-thumbprint>"
//	                   ;alg="ed25519";nonce="<base64url-random>"
//	                   ;tag="web-bot-auth"
//	Signature-Agent:  sig1="https://operator.example/"
//
// The first drafts had one bare string in Signature-Agent, covered without a
// key, and that is what ChatGPT still sends:
//
//	Signature-Input:  sig1=("@authority" "@method" "@path" "signature-agent")...
//	Signature-Agent:  "https://chatgpt.com"
//
// Verification:
//
//  1. Parse Signature{-Input,-Agent}.  Reject when tag != "web-bot-auth"
//     or now ∉ [created, expires].
//  2. Pick the key whose JWK thumbprint matches the signature's keyid from
//     <agent>/.well-known/http-message-signatures-directory (operatorKey
//     says when that is fetched).
//  3. Recompute the signature base from the covered components and verify
//     with ed25519 or rsa-pss-sha512 (the two algorithms named in the spec).
//
// We intentionally keep this self-contained (no third-party deps) so the
// admin binary stays pure-Go static.  Other Web Bot Auth implementations
// (Cloudflare Caddy plugin, Castle.io blog walkthrough) were used as
// cross-references for the wire shape; no code was copied from them.
package webbotauth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/logsafe"
)

// DefaultCacheTTL: how long an operator's directory is used before it is
// fetched again.  It bounds how long a key goes on working that the operator
// has withdrawn; a new one does not wait for it (operatorKey).
const DefaultCacheTTL = time.Hour

// directoryGrace: how much longer the keys are used while the directory cannot
// be fetched.
const directoryGrace = 24 * time.Hour

// directoryRetry: how long a directory is left alone after an answer that did
// not help, a failure or a list without the key.
const directoryRetry = time.Minute

// NonceGCInterval: how often the seen-nonces map is swept for expired
// entries.  GC is inline on the Verify hot path, throttled so most calls
// pay only a single map lookup + insert.
const NonceGCInterval = time.Minute

// SignatureLife: how long after it was made a signature can pass, whatever its
// `expires` says.  The architecture draft recommends no more than 24 hours, and
// a nonce is remembered as long as its signature can pass.
const SignatureLife = 24 * time.Hour

// clockSkew: how far an agent's clock may be ahead, and how long a signature
// passes that has neither an `expires` nor a nonce.
const clockSkew = 5 * time.Minute

// DefaultHTTPTimeout: per-directory-fetch timeout.
const DefaultHTTPTimeout = 5 * time.Second

// MaxDirectoryBytes: response-size ceiling for a directory.  Keys are tiny;
// this cap is here to refuse pathological responses, not to bound legit data.
const MaxDirectoryBytes = 256 * 1024

// WellKnownPath: per draft-meunier-http-message-signatures-directory-05.
const WellKnownPath = "/.well-known/http-message-signatures-directory"

// directoryType is what a directory is served as, and asked for.  An operator
// may refuse a request for anything else (www.klaviyo.com answers it 406).
const directoryType = "application/http-message-signatures-directory+json"

// Result: outcome of one Verify call.  OK==false carries a human-readable
// Reason so the event log can show why a candidate signature was rejected
// (= useful when an operator misconfigures their directory).
type Result struct {
	OK        bool
	Operator  string // = agent URL host (when verified)
	KeyID     string // = JWK thumbprint that matched
	Algorithm string // = "ed25519" (only one shipped)
	Reason    string // = empty on success
}

// Verifier: stateful checker.  Construct via New(); Verify is goroutine-safe.
type Verifier struct {
	HTTPClient *http.Client
	// CacheTTL is how long a fetched directory is used, asked on every read
	// (the setting may change); nil means DefaultCacheTTL.
	CacheTTL func() time.Duration
	Now      func() time.Time

	// AllowOperator, when non-nil, gates the directory fetch: a
	// Signature-Agent whose host is not allowlisted never triggers an
	// outbound request.  The fetch runs before signature verification, so
	// without this gate an unauthenticated caller can point the fetch at
	// arbitrary URLs (SSRF).  nil disables the gate (used by tests only;
	// production wires it to the operator allowlist).
	AllowOperator func(host string) bool

	// AllowPrivateDial drops the non-public-address dial refusal from the
	// default client, for operators whose key directory lives on a private
	// network (= settings web_bot_auth.allow_private_networks).  Every other
	// hardening stays: https-only agent URLs, no redirects, TLS verification
	// against the system roots, timeouts.  Ignored when HTTPClient is set.
	AllowPrivateDial bool

	mu    sync.Mutex
	cache map[string]*cachedDir // key = the operator's host, lower case (operatorKey)

	// nonceMu guards both seenNonces and lastNonceGC.  Single mutex is fine
	// — Verify's hot path is dominated by HTTP fetch + ed25519 verify, not
	// by this hashtable.  In a multi-admin (= shared MariaDB) deployment
	// each host has its own map and a determined attacker could replay
	// against a sibling host within a window; cross-host nonce sharing is
	// v0.3+ work.
	nonceMu     sync.Mutex
	seenNonces  map[string]int64 // key=nonce, value=the last second its signature passes
	lastNonceGC time.Time
}

// cachedDir is what is known of one operator's directory.  Verifier.mu guards it.
type cachedDir struct {
	keys      []directoryKey // the latest it has given
	fetchedAt time.Time      // when it gave them
	askedAt   time.Time      // when it was last asked, whatever came of it
	err       error          // why it gave none then
	asking    chan struct{}  // closed when the answer is in; nil while nobody asks
}

// directoryKey: subset of JWK we care about.  Covers RFC 8037 OKP/Ed25519
// (kty / crv / x) and RFC 7517 RSA (kty / n / e).  The two algorithm
// families share the same directory shape; the verifier dispatches on kty.
type directoryKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"` // Ed25519
	Kid string `json:"kid"`
	X   string `json:"x,omitempty"` // Ed25519 public-key bytes (base64url)
	N   string `json:"n,omitempty"` // RSA modulus (base64url big-endian)
	E   string `json:"e,omitempty"` // RSA public exponent (base64url big-endian)
	Use string `json:"use"`
	Nbf int64  `json:"nbf,omitempty"`
	Exp int64  `json:"exp,omitempty"`
}

// matchedKey carries whichever algorithm-family parsed cleanly out of a
// directory entry.  Used by findKeyByID + Verify to dispatch.
type matchedKey struct {
	ed25519Pub ed25519.PublicKey
	rsaPub     *rsa.PublicKey
}

// canHandle reports whether this key supports the given alg.
func (m matchedKey) canHandle(alg string) bool {
	switch alg {
	case "ed25519":
		return m.ed25519Pub != nil
	case "rsa-pss-sha512":
		return m.rsaPub != nil
	}
	return false
}

// verify dispatches into the correct algorithm.
func (m matchedKey) verify(alg string, base, sig []byte) bool {
	switch alg {
	case "ed25519":
		if m.ed25519Pub == nil {
			return false
		}
		return ed25519.Verify(m.ed25519Pub, base, sig)
	case "rsa-pss-sha512":
		if m.rsaPub == nil {
			return false
		}
		// RFC 9421 §3.3.4: rsa-pss-sha512 uses MGF1-SHA512 and salt length
		// equal to the digest length (= 64).  crypto/rsa's
		// PSSSaltLengthEqualsHash matches that.
		sum := sha512.Sum512(base)
		opts := &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA512,
		}
		return rsa.VerifyPSS(m.rsaPub, crypto.SHA512, sum[:], sig, opts) == nil
	}
	return false
}

// directoryDoc: the published JSON shape.  The current draft is loose about
// whether "keys" is a single object or an array; we accept both.
type directoryDoc struct {
	Keys json.RawMessage `json:"keys"`
}

// New returns a Verifier with default knobs.
func New() *Verifier { return &Verifier{cache: map[string]*cachedDir{}} }

func (v *Verifier) httpClient() *http.Client {
	if v.HTTPClient != nil {
		return v.HTTPClient
	}
	// The directory URL is attacker-influenced (Signature-Agent header), so
	// the default client is hardened against SSRF: it refuses redirects and
	// refuses to dial any non-public address (loopback / private / link-local
	// incl. the 169.254.169.254 cloud-metadata endpoint / CGNAT).  The dial
	// guard runs on the resolved IP, so DNS-rebinding is covered too.
	// AllowPrivateDial (= web_bot_auth.allow_private_networks) drops only the
	// address refusal; redirects, TLS verification, and timeouts stay.
	dial := safeDialContext
	if v.AllowPrivateDial {
		dial = (&net.Dialer{Timeout: DefaultHTTPTimeout}).DialContext
	}
	return &http.Client{
		Timeout: DefaultHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("directory fetch must not redirect")
		},
		Transport: &http.Transport{
			DialContext:           dial,
			TLSHandshakeTimeout:   DefaultHTTPTimeout,
			ResponseHeaderTimeout: DefaultHTTPTimeout,
			DisableKeepAlives:     true,
		},
	}
}

// cgnatNet is the RFC 6598 shared-address (carrier-grade NAT) range, which
// net.IP.IsPrivate does not cover but which is still non-public.
var cgnatNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

// isBlockedDialIP reports whether an IP must not be dialed for a directory
// fetch (= anything that is not a public address).
func isBlockedDialIP(ip net.IP) bool {
	return ip == nil ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatNet.Contains(ip)
}

// safeDialContext refuses to connect to non-public addresses.  The check sits
// in Dialer.Control, so it runs on the actual resolved IP right before connect
// (= after DNS resolution), which defeats DNS-rebinding.
func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: DefaultHTTPTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if isBlockedDialIP(net.ParseIP(host)) {
				return fmt.Errorf("refusing to dial non-public address %s", address)
			}
			return nil
		},
	}
	return d.DialContext(ctx, network, addr)
}

func (v *Verifier) cacheTTL() time.Duration {
	if v.CacheTTL != nil {
		return v.CacheTTL()
	}
	return DefaultCacheTTL
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify checks the request's signature headers.  No headers → Result{}
// (zero value; OK=false).  Any error path yields OK=false with a Reason
// the caller can log without leaking key material.
func (v *Verifier) Verify(ctx context.Context, req *http.Request) Result {
	// A field sent on several lines is one, with a comma between them.
	field := func(name string) string { return strings.Join(req.Header.Values(name), ", ") }
	sigHdr := field("Signature")
	inputHdr := field("Signature-Input")
	agentHdr := field("Signature-Agent")
	if sigHdr == "" || inputHdr == "" {
		return Result{}
	}

	label, inputParams, components, err := agentSignature(inputHdr)
	if err != nil {
		return Result{Reason: "signature-input parse: " + err.Error()}
	}

	// The host must be covered, by itself or in the address: it is what binds
	// the signature to the site it was made for.  Without it a signed request
	// captured on one site is a valid signed request on every other site for as
	// long as it is fresh -- the bot's identity, replayed.  The architecture
	// draft asks for one of the two; a signature with neither is not a bot
	// authenticating to us.
	if !coversComponent(components, `"@authority"`) && !coversComponent(components, `"@target-uri"`) {
		return Result{Reason: "neither @authority nor @target-uri is covered (the signature does not bind the host)"}
	}

	sigBytes, err := parseSignatureForLabel(sigHdr, label)
	if err != nil {
		return Result{Reason: "signature parse: " + err.Error()}
	}

	// tag must be "web-bot-auth" — this is what makes the signature a bot
	// authentication signal and not, say, an API gateway HMAC.
	if inputParams.Tag != "web-bot-auth" {
		return Result{Reason: "tag is not web-bot-auth"}
	}

	now := v.now()
	if inputParams.Created > now.Add(clockSkew).Unix() {
		return Result{Reason: "created is in the future"}
	}
	until, ok := inputParams.until()
	if !ok {
		return Result{Reason: "created is missing"}
	}
	if until < now.Unix() {
		return Result{Reason: "signature expired"}
	}

	if inputParams.KeyID == "" {
		return Result{Reason: "keyid missing"}
	}
	alg := inputParams.Alg
	if alg != "" && alg != "ed25519" && alg != "rsa-pss-sha512" {
		return Result{Reason: "unsupported alg: " + alg}
	}

	agentURL := signedAgentURL(agentHdr, label, components)
	if agentURL == "" {
		return Result{Reason: "signature-agent missing for label " + label}
	}
	host, err := agentURLHost(agentURL)
	if err != nil {
		return Result{Reason: "signature-agent url: " + err.Error()}
	}
	// SSRF gate: the fetch below runs before signature verification, so refuse
	// to fetch from a host the operator hasn't allowlisted.  Combined with the
	// fail-closed empty-list policy, an unconfigured allowlist fetches nothing.
	if v.AllowOperator != nil && !v.AllowOperator(host) {
		return Result{Reason: "operator not allowlisted: " + host}
	}

	matched, err := v.operatorKey(ctx, agentURL, inputParams.KeyID)
	if err != nil {
		return Result{Reason: err.Error()}
	}
	if alg == "" {
		// `alg` may be left out, and is the key's then.
		alg = "ed25519"
		if matched.canHandle("rsa-pss-sha512") {
			alg = "rsa-pss-sha512"
		}
	}
	if !matched.canHandle(alg) {
		// Misadvertised directory (= ed25519 key listed under rsa-pss alg
		// or vice-versa).  Reject before we waste a verify.
		return Result{Reason: "alg / key kty mismatch"}
	}

	// Build the signature base from the components the operator covered.
	base, err := buildSignatureBase(req, components, inputParams.RawParams, label, agentHdr)
	if err != nil {
		return Result{Reason: "signature base: " + err.Error()}
	}

	if !matched.verify(alg, []byte(base), sigBytes) {
		return Result{Reason: "signature mismatch"}
	}

	// Replay defence: a fresh, valid-looking signature with a nonce we've
	// already accepted within its expires window is a replay attempt.
	// Empty nonces skip the check — the spec marks nonce RECOMMENDED, so
	// operators that omit it lose this layer but still get signature
	// verification.
	if inputParams.Nonce != "" && !v.recordNonce(inputParams.Nonce, until) {
		return Result{Reason: "nonce replay"}
	}

	return Result{
		OK:        true,
		Operator:  host,
		KeyID:     inputParams.KeyID,
		Algorithm: alg,
	}
}

// recordNonce returns true when this nonce is being seen for the first time,
// false when it's a replay.  It is remembered through until, the last second its
// signature passes.  The map is GC'd inline at most once per NonceGCInterval to
// keep amortised cost low.
func (v *Verifier) recordNonce(nonce string, until int64) bool {
	v.nonceMu.Lock()
	defer v.nonceMu.Unlock()

	if v.seenNonces == nil {
		v.seenNonces = map[string]int64{}
	}

	now := v.now()
	if now.Sub(v.lastNonceGC) >= NonceGCInterval {
		v.lastNonceGC = now
		nowU := now.Unix()
		for n, exp := range v.seenNonces {
			if exp < nowU {
				delete(v.seenNonces, n)
			}
		}
	}

	if _, dup := v.seenNonces[nonce]; dup {
		return false
	}
	v.seenNonces[nonce] = until
	return true
}

// ----- parsing -----

// inputMetadata: the per-label parameters carried in Signature-Input.
type inputMetadata struct {
	Created   int64
	Expires   int64
	KeyID     string
	Alg       string
	Nonce     string
	Tag       string
	RawParams string // = the original ";k=v;..." tail, used in the signature base
}

// coversComponent reports whether the covered-component list names c (the
// quoted identifier, e.g. `"@authority"`), ignoring any `;key=` parameter.
func coversComponent(components []string, c string) bool {
	for _, comp := range components {
		if comp == c || strings.HasPrefix(comp, c+";") {
			return true
		}
	}
	return false
}

// until is the last second a signature can pass: that of its `expires`, at most
// SignatureLife after `created`.  The draft requires both.  Without an `expires`
// a nonce, which passes once, stands for it; with neither the signature is good
// for clockSkew.  Without a `created` there is no telling how old it is.
func (m inputMetadata) until() (int64, bool) {
	if m.Created <= 0 {
		return 0, false
	}
	life := SignatureLife
	if m.Expires <= 0 && m.Nonce == "" {
		life = clockSkew
	}
	last := m.Created + int64(life/time.Second)
	if m.Expires > 0 && m.Expires < last {
		last = m.Expires
	}
	return last, true
}

// agentSignature reads the agent's own signature out of Signature-Input: the
// member with the tag "web-bot-auth", of several where a gateway on the way has
// signed the request as well.  With no such tag it is the first, which is
// refused for its own.
func agentSignature(h string) (label string, meta inputMetadata, components []string, err error) {
	members := splitTopLevel(h, ',')
	for _, m := range members {
		if label, meta, components, err = parseSignatureInput(m); err == nil && meta.Tag == "web-bot-auth" {
			return label, meta, components, nil
		}
	}
	return parseSignatureInput(members[0])
}

// parseSignatureInput pulls out the first label and its covered-components
// + parameters.  Input shape:
//
//	sig1=("@authority" "signature-agent";key="agent1");created=1;keyid="abc";tag="web-bot-auth"
//
// Returns the label, the parsed metadata, and the raw component tokens
// (each preserved as its quoted form so buildSignatureBase can render them
// identically to what the signer signed over).
func parseSignatureInput(h string) (label string, meta inputMetadata, components []string, err error) {
	// Find the first '=' to split label.
	eq := strings.Index(h, "=")
	if eq < 0 {
		return "", inputMetadata{}, nil, errors.New("no '='")
	}
	label = strings.TrimSpace(h[:eq])
	rest := strings.TrimSpace(h[eq+1:])
	if !strings.HasPrefix(rest, "(") {
		return "", inputMetadata{}, nil, errors.New("missing '('")
	}
	close := strings.Index(rest, ")")
	if close < 0 {
		return "", inputMetadata{}, nil, errors.New("missing ')'")
	}
	inside := rest[1:close]
	params := strings.TrimSpace(rest[close+1:])

	components, err = splitComponentList(inside)
	if err != nil {
		return "", inputMetadata{}, nil, err
	}

	meta, err = parseInputParams(params)
	if err != nil {
		return "", inputMetadata{}, nil, err
	}
	return label, meta, components, nil
}

// splitComponentList preserves each entry (e.g. `"@authority"` or
// `"signature-agent";key="agent1"`) verbatim so we can reproduce the
// signer's serialisation.
func splitComponentList(s string) ([]string, error) {
	var out []string
	i := 0
	for i < len(s) {
		// Skip whitespace.
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] != '"' {
			return nil, errors.New("component does not start with '\"'")
		}
		// Read quoted string.
		start := i
		i++
		for i < len(s) && s[i] != '"' {
			i++
		}
		if i >= len(s) {
			return nil, errors.New("unterminated component string")
		}
		i++ // closing quote
		// Optional ";k=v" parameters until next space.
		for i < len(s) && s[i] == ';' {
			// Param: name=value, value may be quoted.
			i++
			for i < len(s) && s[i] != '=' {
				i++
			}
			if i >= len(s) {
				return nil, errors.New("malformed component param")
			}
			i++ // '='
			if i < len(s) && s[i] == '"' {
				i++
				for i < len(s) && s[i] != '"' {
					i++
				}
				if i < len(s) {
					i++
				}
			} else {
				for i < len(s) && s[i] != ' ' && s[i] != ';' {
					i++
				}
			}
		}
		out = append(out, s[start:i])
	}
	return out, nil
}

// parseInputParams reads ";k=v;k2=\"v2\";..." into the metadata struct.
func parseInputParams(s string) (inputMetadata, error) {
	meta := inputMetadata{RawParams: s}
	for {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, ";") {
			break
		}
		s = strings.TrimSpace(s[1:])
		eq := strings.Index(s, "=")
		if eq < 0 {
			return meta, errors.New("param without '='")
		}
		name := strings.TrimSpace(s[:eq])
		s = s[eq+1:]
		var val string
		if strings.HasPrefix(s, `"`) {
			s = s[1:]
			end := strings.Index(s, `"`)
			if end < 0 {
				return meta, errors.New("unterminated quoted param")
			}
			val = s[:end]
			s = s[end+1:]
		} else {
			// Unquoted (numeric or token).
			end := len(s)
			for i, c := range s {
				if c == ';' || c == ' ' {
					end = i
					break
				}
			}
			val = s[:end]
			s = s[end:]
		}
		switch name {
		case "created":
			n, _ := strconv.ParseInt(val, 10, 64)
			meta.Created = n
		case "expires":
			n, _ := strconv.ParseInt(val, 10, 64)
			meta.Expires = n
		case "keyid":
			meta.KeyID = val
		case "alg":
			meta.Alg = val
		case "nonce":
			meta.Nonce = val
		case "tag":
			meta.Tag = val
		}
	}
	return meta, nil
}

// parseSignatureForLabel extracts the byte signature for `label` out of a
// `Signature: label1=:b64:, label2=:b64:` style header.
func parseSignatureForLabel(h, label string) ([]byte, error) {
	// Simple state machine — we don't need general structured-field parsing
	// for what is always `<label>=:<b64>:` per label.
	for _, part := range splitTopLevel(h, ',') {
		part = strings.TrimSpace(part)
		eq := strings.Index(part, "=")
		if eq < 0 {
			continue
		}
		if strings.TrimSpace(part[:eq]) != label {
			continue
		}
		val := strings.TrimSpace(part[eq+1:])
		// len(val) >= 2 guard: a single ":" satisfies BOTH HasPrefix and
		// HasSuffix, so val[1:len-1] becomes val[1:0] -> slice-bounds panic.  An
		// unauthenticated `Signature: sig1=:` triggers this before any signature
		// / allowlist check; with the shipped fail-open snippet the panic'd
		// subrequest 502s and bypasses the challenge.  RFC 9421 wants a malformed
		// structured field treated as a verification failure, not a crash.
		if len(val) < 2 || !strings.HasPrefix(val, ":") || !strings.HasSuffix(val, ":") {
			return nil, errors.New("byte sequence not delimited by ':'")
		}
		val = val[1 : len(val)-1]
		out, err := base64.StdEncoding.DecodeString(val)
		if err != nil {
			return nil, err
		}
		return out, nil
	}
	return nil, errors.New("label not found")
}

// splitTopLevel splits s on `sep` while respecting `"..."` quoting.  Lets
// `parseSignatureForLabel` split on `,` without breaking inside a base64
// value that happens to be the same character (= shouldn't occur for `:`
// but better safe).
func splitTopLevel(s string, sep byte) []string {
	var out []string
	depth := 0
	inQ := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' && (i == 0 || s[i-1] != '\\'):
			inQ = !inQ
		case c == '(' && !inQ:
			depth++
		case c == ')' && !inQ:
			depth--
		case c == sep && !inQ && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

// signedAgentURL returns the URL of the agent that the signature under label
// speaks for, "" when the header names none for it.
//
// In a dictionary that is the member the signature covers.  Its key is the
// label as a rule, not always: the draft of September 2026 still named the two
// apart in its examples, and an intermediary may give a signature another
// label.  A signature that covers several members (its own, and those of a
// signature it vouches for) speaks for the one under its label.
//
// A bare string is the older form, which a verifier may read as the one member
// of the signature that covers it (draft-ietf-webbotauth-httpsig-protocol-01,
// section 5.2.1).  A dictionary never begins with a quote.
func signedAgentURL(h, label string, components []string) string {
	if strings.HasPrefix(h, `"`) {
		for _, c := range components {
			if c == `"signature-agent"` {
				return quotedURL(h)
			}
		}
		return ""
	}
	member := ""
	for _, c := range components {
		name, key, err := splitComponentNameAndKey(c)
		if err != nil || name != `"signature-agent"` {
			continue
		}
		if member == "" || key == label {
			member = key
		}
	}
	if member == "" {
		member = label
	}
	return extractAgentURLForLabel(h, member)
}

// quotedURL returns what stands between the quotes of s, "" unless s is one
// quoted string and nothing else.  A URL needs no escape, so a quote or a
// backslash inside means a second string, a parameter, or no URL.
func quotedURL(s string) string {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return ""
	}
	s = s[1 : len(s)-1]
	if strings.ContainsAny(s, `"\`) {
		return ""
	}
	return s
}

// extractAgentURLForLabel pulls the URL whose dictionary key matches `label`
// out of a Signature-Agent header.  Example header:
//
//	Signature-Agent: agent1="https://operator.example/", agent2="https://other.example/"
//
// Returns "" when the header is missing or the label isn't represented.
func extractAgentURLForLabel(h, label string) string {
	if h == "" {
		return ""
	}
	for _, part := range splitTopLevel(h, ',') {
		part = strings.TrimSpace(part)
		eq := strings.Index(part, "=")
		if eq < 0 {
			continue
		}
		if strings.TrimSpace(part[:eq]) != label {
			continue
		}
		return quotedURL(strings.TrimSpace(part[eq+1:]))
	}
	return ""
}

func agentURLHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" {
		return "", errors.New("agent URL must be https")
	}
	if u.Host == "" {
		return "", errors.New("agent URL has no host")
	}
	return u.Host, nil
}

// ----- signature base reconstruction -----

// buildSignatureBase recomputes the bytes that the signer signed over,
// per RFC 9421 §2.5.  We only handle the components the spec mandates for
// Web Bot Auth: @authority, @target-uri, signature-agent, and the trailing
// @signature-params.
func buildSignatureBase(req *http.Request, components []string, params, label, agentHdr string) (string, error) {
	var sb strings.Builder
	for _, c := range components {
		name, paramKey, err := splitComponentNameAndKey(c)
		if err != nil {
			return "", err
		}
		val, err := componentValue(req, name, paramKey, agentHdr)
		if err != nil {
			return "", err
		}
		sb.WriteString(c)
		sb.WriteString(": ")
		sb.WriteString(val)
		sb.WriteString("\n")
	}
	// Trailing @signature-params line — required by RFC 9421.
	sb.WriteString(`"@signature-params": (`)
	for i, c := range components {
		if i > 0 {
			sb.WriteString(" ")
		}
		sb.WriteString(c)
	}
	sb.WriteString(")")
	sb.WriteString(params)
	return sb.String(), nil
}

// splitComponentNameAndKey turns `"signature-agent";key="agent1"` into
// (`"signature-agent"`, `agent1`).  Plain components (no `;key=`) return
// the second value empty.
func splitComponentNameAndKey(c string) (name, key string, err error) {
	idx := strings.Index(c, `";`)
	if idx < 0 {
		return c, "", nil
	}
	name = c[:idx+1] // include closing quote
	rest := c[idx+1:]
	if !strings.HasPrefix(rest, `;key="`) {
		// Other params (req, sf, ...) are not used by Web Bot Auth today.
		return name, "", nil
	}
	rest = rest[len(`;key="`):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		return name, "", errors.New("unterminated component key")
	}
	return name, rest[:end], nil
}

// componentValue returns the string that should appear after the colon on
// a component line in the signature base.  See RFC 9421 §2.2 / §2.4.
func componentValue(req *http.Request, name, key, agentHdr string) (string, error) {
	switch name {
	case `"@authority"`:
		return authority(req), nil
	case `"@target-uri"`:
		// The address as it was sent.  URL.String() encodes some characters anew.
		uri := req.URL.Scheme + "://" + authority(req) + sentPath(req.URL)
		if req.URL.RawQuery != "" || req.URL.ForceQuery {
			uri += "?" + req.URL.RawQuery
		}
		return uri, nil
	case `"@method"`:
		return strings.ToUpper(req.Method), nil
	case `"@path"`:
		return sentPath(req.URL), nil
	case `"@scheme"`:
		if req.URL.Scheme != "" {
			return req.URL.Scheme, nil
		}
		if req.TLS != nil {
			return "https", nil
		}
		return "http", nil
	case `"signature-agent"`:
		// Dictionary member selection: agent_hdr is `label="url", label2="url2"`.
		// We need to render either the whole header (no key) or the value
		// of the given key in serialized form (= a quoted URL).
		if key == "" {
			return agentHdr, nil
		}
		val := extractAgentURLForLabel(agentHdr, key)
		if val == "" {
			return "", fmt.Errorf("signature-agent key %q missing", key)
		}
		return `"` + val + `"`, nil
	}
	// Plain header: lowercase + value (RFC 9421 §2.1).
	hname := strings.Trim(name, `"`)
	if v := strings.Join(req.Header.Values(hname), ", "); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("component %q not present", name)
}

// authority is the host the request was for, in lower case (RFC 9421 §2.2.3).
func authority(req *http.Request) string {
	h := req.Host
	if h == "" {
		h = req.URL.Host
	}
	return strings.ToLower(h)
}

// sentPath is the path as the client sent it, before any decoding: what
// "@path" covers (RFC 9421 §2.2.6), "/" where there is none.  The URL parser
// leaves it in RawPath when encoding Path again would come out differently.
func sentPath(u *url.URL) string {
	if u.RawPath != "" {
		return u.RawPath
	}
	if p := u.EscapedPath(); p != "" {
		return p
	}
	return "/"
}

// ----- directory fetch + key lookup -----

// operatorKey returns the key a signature names, from the directory of the
// operator that is said to have made it.
//
// The copy of the directory here is used for CacheTTL.  Past that it is
// fetched again, and so it is for a key that is not in it: an operator signs
// with a new key as soon as that is out (ChatGPT's change every few days), and
// its agents would be challenged for the rest of the hour.  While the
// directory gives nothing, the copy stays good for directoryGrace more.
//
// It is fetched once at a time, and after an answer that did not help not
// before directoryRetry is over: the keyid is what the client writes, and each
// request that waits for a directory that is down is one nginx holds open.
func (v *Verifier) operatorKey(ctx context.Context, agentURL, keyid string) (matchedKey, error) {
	u, err := url.Parse(agentURL)
	if err != nil {
		return matchedKey{}, err
	}
	// One directory per operator host, at the well-known path: the cache is
	// keyed by the host.  Keyed by the whole agent URL, whose path, query
	// and case the client chooses, a changed query fetched the directory
	// again on every request and grew the cache without end.
	u = &url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: WellKnownPath}
	ttl := v.cacheTTL()
	for asked := false; ; {
		now := v.now()
		v.mu.Lock()
		d := v.directory(u.Host)
		key, found := findKeyByID(d.keys, keyid, now)
		age := now.Sub(d.fetchedAt)
		if found && age < ttl {
			v.mu.Unlock()
			return key, nil
		}
		failure, asking := d.err, d.asking
		due := now.Sub(d.askedAt) >= directoryRetry || failure == nil && age >= ttl
		if due && !asked && asking == nil {
			d.asking = make(chan struct{})
			v.mu.Unlock()
			v.ask(ctx, u, d)
			asked = true
			continue
		}
		v.mu.Unlock()

		switch {
		case found && age < ttl+directoryGrace:
			return key, nil
		case asking != nil:
			select {
			case <-asking:
			case <-ctx.Done():
				return matchedKey{}, ctx.Err()
			}
		case failure != nil:
			return matchedKey{}, fmt.Errorf("directory fetch: %w", failure)
		default:
			return matchedKey{}, errors.New("keyid not found in operator directory")
		}
	}
}

// directory returns what is known of the directory at host.  v.mu is held.
func (v *Verifier) directory(host string) *cachedDir {
	d := v.cache[host]
	if d == nil {
		// The hosts are the operator's allowlist, so this is a few entries; the
		// cap only keeps a misconfiguration from growing it for good.
		if len(v.cache) >= maxCachedDirectories {
			v.cache = map[string]*cachedDir{}
		}
		d = &cachedDir{}
		v.cache[host] = d
	}
	return d
}

// ask fetches the directory at u and notes in d what came of it.
func (v *Verifier) ask(ctx context.Context, u *url.URL, d *cachedDir) {
	// Others wait for this answer and go by it.  It does not end with the
	// request it is for: a client that hangs up would leave a failure behind.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultHTTPTimeout)
	defer cancel()

	var keys []directoryKey
	err := errors.New("the fetch broke off")
	defer func() { // a panic, which the server survives, leaves nobody waiting either
		now := v.now()
		v.mu.Lock()
		defer v.mu.Unlock()
		if err == nil {
			d.keys, d.fetchedAt = keys, now
		} else if len(d.keys) > 0 {
			log.Printf("unmask: web-bot-auth: the key directory of %s cannot be fetched, going on with the keys of %s: %v",
				logsafe.String(u.Host), d.fetchedAt.UTC().Format(time.RFC3339), err)
		}
		d.askedAt, d.err = now, err
		close(d.asking)
		d.asking = nil
	}()
	keys, err = v.fetchDirectory(ctx, u)
}

// fetchDirectory gets an operator's keys from its
// .well-known/http-message-signatures-directory.
func (v *Verifier) fetchDirectory(ctx context.Context, u *url.URL) ([]directoryKey, error) {
	// The host is allowlist-gated (fail-closed empty list) + https-only, and the
	// httpClient's dialer refuses private / loopback / link-local / cloud-metadata
	// addresses -- so the SSRF taint gosec flags here is defended, not open.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil) //nolint:gosec
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", directoryType)

	resp, err := v.httpClient().Do(req) //nolint:gosec
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("directory status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxDirectoryBytes))
	if err != nil {
		return nil, err
	}
	return parseDirectoryKeys(body)
}

// maxCachedDirectories: the most operator directories kept at once.
const maxCachedDirectories = 256

// parseDirectoryKeys accepts both shapes the current draft hints at:
//
//	{ "keys": { ...single key... } }
//	{ "keys": [ {...}, {...} ] }
func parseDirectoryKeys(body []byte) ([]directoryKey, error) {
	var doc directoryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("directory has no keys")
	}
	switch doc.Keys[0] {
	case '[':
		var ks []directoryKey
		if err := json.Unmarshal(doc.Keys, &ks); err != nil {
			return nil, err
		}
		return ks, nil
	case '{':
		var k directoryKey
		if err := json.Unmarshal(doc.Keys, &k); err != nil {
			return nil, err
		}
		return []directoryKey{k}, nil
	}
	return nil, errors.New("directory keys: unexpected JSON shape")
}

// findKeyByID matches the directory key whose JWK thumbprint equals keyid.
// Returns a matchedKey carrying whichever algorithm-family parsed cleanly
// (ed25519 or RSA).  Keys with an nbf/exp window are skipped when now is
// outside it; entries with an unknown kty are silently skipped.
func findKeyByID(keys []directoryKey, keyid string, now time.Time) (matchedKey, bool) {
	nowU := now.Unix()
	for _, k := range keys {
		if k.Nbf > 0 && nowU < k.Nbf {
			continue
		}
		if k.Exp > 0 && nowU > k.Exp {
			continue
		}
		switch k.Kty {
		case "OKP":
			if k.Crv != "Ed25519" {
				continue
			}
			raw, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				continue
			}
			if jwkThumbprintEd25519(k.X) != keyid {
				continue
			}
			return matchedKey{ed25519Pub: ed25519.PublicKey(raw)}, true
		case "RSA":
			pub, err := parseRSAJWK(k.N, k.E)
			if err != nil {
				continue
			}
			if jwkThumbprintRSA(k.N, k.E) != keyid {
				continue
			}
			return matchedKey{rsaPub: pub}, true
		}
	}
	return matchedKey{}, false
}

// parseRSAJWK turns the base64url n / e JWK members into a usable
// rsa.PublicKey.  RSA JWKs are spec'd in RFC 7518 §6.3.
func parseRSAJWK(nStr, eStr string) (*rsa.PublicKey, error) {
	if nStr == "" || eStr == "" {
		return nil, errors.New("missing n or e")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, err
	}
	// e is a positive big-endian integer.  Left-pad to 4 bytes so we can
	// read it via binary.BigEndian.Uint32 — exponents are commonly 65537
	// (3 bytes) or 3 (1 byte), well within int range.
	if len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, errors.New("e out of range")
	}
	var ePadded [4]byte
	copy(ePadded[4-len(eBytes):], eBytes)
	e := int(binary.BigEndian.Uint32(ePadded[:]))
	if e <= 0 {
		return nil, errors.New("e must be positive")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
}

// jwkThumbprintEd25519 computes RFC 8037 Appendix A.3 / RFC 7638 §3 over
// {crv, kty, x} for an OKP/Ed25519 key.  Keys passed in as base64url x.
func jwkThumbprintEd25519(x string) string {
	// JSON object with members in lexicographic order, no whitespace.
	type canonical struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
	}
	b, _ := json.Marshal(canonical{Crv: "Ed25519", Kty: "OKP", X: x})
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// jwkThumbprintRSA computes RFC 7638 §3.2 over {e, kty, n} for an RSA key.
// Both n and e are the base64url-encoded JWK members as they appear in the
// directory document.
func jwkThumbprintRSA(n, e string) string {
	type canonical struct {
		E   string `json:"e"`
		Kty string `json:"kty"`
		N   string `json:"n"`
	}
	b, _ := json.Marshal(canonical{E: e, Kty: "RSA", N: n})
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
