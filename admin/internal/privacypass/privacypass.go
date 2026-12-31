// Package privacypass verifies Privacy Pass tokens (the RFC 9577 HTTP
// authentication scheme + RFC 9578 issuance protocols) so an attested real
// client -- most commonly an Apple device presenting a Private Access Token --
// can be passed through the bot challenge with no PoW / CAPTCHA.
//
// unmask is the *origin* (token verifier), never the issuer or attester.  Only
// the publicly verifiable token type 0x0002 ("Blind RSA (2048-bit)",
// RFC 9578 Section 8.2) is supported: its authenticator is a finalized
// RSASSA-PSS signature the origin checks with the issuer's public key, no issuer
// secret involved.  The privately verifiable type 0x0001 (VOPRF) needs the
// issuer's key and is intentionally out of scope.
//
// This file is the whole origin side: token parsing + RSASSA-PSS verification
// + challenge binding, issuer-key discovery (a key-directory fetch/cache with
// an embedded snapshot as fallback, like the webbotauth verifier), the
// WWW-Authenticate challenge emission, and spent-nonce replay rejection -- the
// double-spend check the Privacy Pass architecture (RFC 9576) leaves to the
// origin, since a token's nonce is its only identity and one the origin has
// already accepted is a replay.  The handler wiring (the credential check)
// lives in the handlers package.
package privacypass

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/outbound"
)

const (
	// TokenTypeBlindRSA is the publicly verifiable Blind RSA (2048-bit) type.
	TokenTypeBlindRSA = 0x0002

	nonceLen        = 32
	digestLen       = 32
	keyIDLen        = 32
	blindRSAAuthLen = 256                                                   // Nk for RSA-2048
	blindRSATokLen  = 2 + nonceLen + digestLen + keyIDLen + blindRSAAuthLen // = 354
)

// oidRSASSAPSS is id-RSASSA-PSS (RFC 8017).  A token-key SPKI MUST carry it
// (RFC 9578 Section 6.5).
var oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}

// IssuerKey is a trusted issuer public key (a Privacy Pass "token-key").
type IssuerKey struct {
	Name  string         // issuer name, surfaced in Result.Issuer
	KeyID [keyIDLen]byte // SHA-256 of the DER SPKI; matched against token_key_id
	Pub   *rsa.PublicKey
}

// Token is a parsed type-0x0002 Privacy Pass token (RFC 9578 Section 6.3).
type Token struct {
	Type            uint16
	Nonce           [nonceLen]byte
	ChallengeDigest [digestLen]byte
	KeyID           [keyIDLen]byte
	Authenticator   []byte // Nk = 256 bytes
}

// Result is the verification outcome.  Nonce is the token's nonce -- the
// identity the spent-nonce record is keyed on -- surfaced for logging and
// tests.
type Result struct {
	OK     bool
	Issuer string
	Reason string
	Nonce  [nonceLen]byte
}

// DefaultDirCacheTTL caps how long a fetched issuer-key directory is cached
// before the verifier re-fetches it (issuer keys rotate -- Cloudflare ~daily,
// Fastly ~weekly).
const DefaultDirCacheTTL = time.Hour

// NonceGCInterval: how often the spent-nonce record is swept for entries past
// their horizon.  The sweep runs inline on the verify path, throttled so most
// calls pay only a map lookup + insert (same shape as webbotauth).
const NonceGCInterval = time.Minute

// NonceHorizon: how long an accepted token's nonce stays on record.  A Privacy
// Pass token carries no expiry of its own -- it verifies for as long as its
// issuer key is trusted -- so unlike Web Bot Auth there is no per-token
// deadline to tie retention to, and the record is bounded by a fixed horizon
// instead.  24h matches webbotauth's NonceFallbackHorizon and is on the order
// of the fastest preset issuer's key rotation, so a token forgotten here is
// close to unverifiable anyway.
const NonceHorizon = 24 * time.Hour

// MaxSpentNonces caps the record so a flood of distinct valid tokens cannot
// grow memory without bound (an entry is a 32-byte nonce + a deadline, so the
// full record is on the order of 10 MB).  Only tokens that verified are
// recorded, and each of those cost the client an attested issuance, so the cap
// is a safety belt rather than a level ordinary traffic approaches.
const MaxSpentNonces = 100_000

// Verifier holds the trusted issuer keys and the spent-nonce record.  Safe for
// concurrent use.
type Verifier struct {
	mu       sync.RWMutex
	keys     []IssuerKey           // static keys (SetIssuerKeys path; unused when load != nil)
	load     func() []IssuerConfig // optional live config source
	dirCache map[string]cachedDir  // preset DirectoryURL -> fetched keys + expiry
	httpc    *http.Client
	ttl      time.Duration
	clock    func() time.Time // injectable for tests; nil = time.Now

	// nonceMu guards both seenNonces and lastNonceGC, separate from mu so a
	// directory fetch holding mu never stalls the replay check.  The record
	// is process-local, like webbotauth's: it starts empty on every restart
	// and is not shared between daemons, so in a multi-admin (= shared
	// MariaDB) deployment each host has its own map and a determined
	// attacker could replay a captured token once against each sibling host
	// (and once more after a restart) within the horizon; cross-host nonce
	// sharing is v0.3+ work, same as there.
	nonceMu     sync.Mutex
	seenNonces  map[[nonceLen]byte]int64 // key=token nonce, value=forget-after unix sec
	lastNonceGC time.Time
	nonceCap    int // injectable for tests; 0 = MaxSpentNonces
}

type cachedDir struct {
	keys    []IssuerKey
	expires time.Time
}

// New returns an empty Verifier.  Populate it with SetIssuerKeys or SetLoader.
func New() *Verifier { return &Verifier{} }

// SetIssuerKeys installs a fixed trusted key set and clears any loader.  Used by
// tests and callers that resolve keys themselves.
func (v *Verifier) SetIssuerKeys(keys []IssuerKey) {
	v.mu.Lock()
	v.keys = append([]IssuerKey(nil), keys...)
	v.load = nil
	v.mu.Unlock()
}

// IssuerConfig is a raw, settings-shaped trusted issuer entry.  The package
// stays settings-free; the daemon adapts its config into these.  A config is
// either a CUSTOM issuer (Name + SPKIB64, a single static key) or a PRESET
// issuer (Name + DirectoryURL + SnapshotKeys: the verifier fetches the issuer's
// current token-keys from the directory and caches them, falling back to the
// embedded snapshot when the fetch fails).
type IssuerConfig struct {
	Name         string
	SPKIB64      string   // custom: one base64 DER SubjectPublicKeyInfo (id-RSASSA-PSS)
	DirectoryURL string   // preset: RFC 9578 token-key directory to fetch
	SnapshotKeys []string // preset: base64 DER SPKI fallback when the fetch fails
}

// SetLoader installs a callback returning the current trusted issuer configs.
// Custom issuers are parsed per resolve (cheap, and PAT verifies are rare);
// preset issuers are fetched from their directory and cached with a TTL, so an
// admin edit takes effect without a restart and key rotation is followed.
func (v *Verifier) SetLoader(load func() []IssuerConfig) {
	v.mu.Lock()
	v.load = load
	v.mu.Unlock()
}

func (v *Verifier) now() time.Time {
	if v.clock != nil {
		return v.clock()
	}
	return time.Now()
}

func (v *Verifier) cacheTTL() time.Duration {
	if v.ttl > 0 {
		return v.ttl
	}
	return DefaultDirCacheTTL
}

func (v *Verifier) httpClient() *http.Client {
	if v.httpc != nil {
		return v.httpc
	}
	return outbound.Client(5 * time.Second)
}

// resolve returns the currently trusted keys: the static set when no loader is
// installed, otherwise the loader's custom issuers (parsed) + preset issuers
// (fetched-and-cached, snapshot on failure).
func (v *Verifier) resolve() []IssuerKey {
	v.mu.RLock()
	load, static := v.load, v.keys
	v.mu.RUnlock()
	if load == nil {
		return static
	}
	var out []IssuerKey
	for _, c := range load() {
		if c.DirectoryURL != "" {
			out = append(out, v.presetKeys(c)...)
			continue
		}
		if c.Name == "" || c.SPKIB64 == "" {
			continue
		}
		der, err := decodeB64Any(c.SPKIB64)
		if err != nil {
			continue
		}
		if key, err := IssuerKeyFromSPKI(c.Name, der); err == nil {
			out = append(out, key)
		}
	}
	return out
}

// presetKeys returns a preset issuer's keys from the directory cache, fetching
// (and caching) when the entry is missing or expired, and falling back to the
// last good keys or the embedded snapshot when the fetch fails.
func (v *Verifier) presetKeys(c IssuerConfig) []IssuerKey {
	now := v.now()
	v.mu.RLock()
	cd, ok := v.dirCache[c.DirectoryURL]
	v.mu.RUnlock()
	if ok && now.Before(cd.expires) {
		return cd.keys
	}

	keys, err := v.fetchDirectory(c.Name, c.DirectoryURL)
	if err == nil && len(keys) > 0 {
		v.storeDir(c.DirectoryURL, keys, now.Add(v.cacheTTL()))
		return keys
	}
	// Fetch failed.  Prefer the last good keys (even if expired) so a transient
	// outage doesn't drop a working issuer; else use the embedded snapshot.  A
	// short re-try window avoids hammering the directory on every verify.
	log.Printf("unmask: privacy-pass: issuer %q: directory fetch failed, using fallback: %v", c.Name, err)
	if ok && len(cd.keys) > 0 {
		v.storeDir(c.DirectoryURL, cd.keys, now.Add(v.cacheTTL()/4))
		return cd.keys
	}
	snap := parseSnapshot(c.Name, c.SnapshotKeys)
	v.storeDir(c.DirectoryURL, snap, now.Add(v.cacheTTL()/4))
	return snap
}

func (v *Verifier) storeDir(url string, keys []IssuerKey, expires time.Time) {
	v.mu.Lock()
	if v.dirCache == nil {
		v.dirCache = map[string]cachedDir{}
	}
	v.dirCache[url] = cachedDir{keys: keys, expires: expires}
	v.mu.Unlock()
}

// fetchDirectory GETs an issuer's token-key directory (RFC 9578) and parses its
// publicly verifiable (type 0x0002) token-keys into IssuerKeys under issuerName.
// The DirectoryURL comes from a built-in preset (never operator-supplied), so no
// SSRF guard is needed.
func (v *Verifier) fetchDirectory(issuerName, url string) ([]IssuerKey, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("directory status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	var doc struct {
		TokenKeys []struct {
			TokenType int    `json:"token-type"`
			TokenKey  string `json:"token-key"`
		} `json:"token-keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var keys []IssuerKey
	for _, tk := range doc.TokenKeys {
		if tk.TokenType != TokenTypeBlindRSA {
			continue
		}
		der, derr := decodeB64Any(tk.TokenKey)
		if derr != nil {
			continue
		}
		if k, kerr := IssuerKeyFromSPKI(issuerName, der); kerr == nil {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("directory had no usable token-keys")
	}
	return keys, nil
}

// parseSnapshot turns a preset's embedded base64 keys into IssuerKeys.
func parseSnapshot(issuerName string, snapshot []string) []IssuerKey {
	out := make([]IssuerKey, 0, len(snapshot))
	for _, s := range snapshot {
		der, err := decodeB64Any(s)
		if err != nil {
			continue
		}
		if k, kerr := IssuerKeyFromSPKI(issuerName, der); kerr == nil {
			out = append(out, k)
		}
	}
	return out
}

func decodeB64Any(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}

// CheckTokenKey: whether a token can be verified with an issuer's token-key as
// the settings hold it, in base64.
func CheckTokenKey(b64 string) error {
	der, err := decodeB64Any(b64)
	if err != nil {
		return err
	}
	key, err := IssuerKeyFromSPKI("", der)
	if err == nil && key.Pub.Size() != blindRSAAuthLen {
		err = fmt.Errorf("RSA key of %d bits, not %d", key.Pub.N.BitLen(), 8*blindRSAAuthLen)
	}
	return err
}

// IssuerKeyFromSPKI parses a DER SubjectPublicKeyInfo carrying an id-RSASSA-PSS
// RSA key (the token-key format, RFC 9578 Section 6.5) into an IssuerKey.  KeyID
// is SHA-256 over the exact DER bytes, matching how the issuer derives
// token_key_id, so callers must pass the bytes verbatim as published.
func IssuerKeyFromSPKI(name string, der []byte) (IssuerKey, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return IssuerKey{}, err
	}
	if len(rest) != 0 {
		return IssuerKey{}, errors.New("trailing bytes after SubjectPublicKeyInfo")
	}
	if !spki.Algorithm.Algorithm.Equal(oidRSASSAPSS) {
		return IssuerKey{}, errors.New("SPKI algorithm is not id-RSASSA-PSS")
	}
	var rsaPub struct {
		N *big.Int
		E int
	}
	if _, err := asn1.Unmarshal(spki.PublicKey.Bytes, &rsaPub); err != nil {
		return IssuerKey{}, err
	}
	if rsaPub.N == nil || rsaPub.N.Sign() <= 0 || rsaPub.E <= 0 {
		return IssuerKey{}, errors.New("invalid RSA public key")
	}
	return IssuerKey{
		Name:  name,
		KeyID: sha256.Sum256(der),
		Pub:   &rsa.PublicKey{N: rsaPub.N, E: rsaPub.E},
	}, nil
}

// ParseToken decodes a 354-byte type-0x0002 token (RFC 9578 Section 6.3).
func ParseToken(b []byte) (Token, error) {
	if len(b) != blindRSATokLen {
		return Token{}, errors.New("bad token length")
	}
	var t Token
	t.Type = binary.BigEndian.Uint16(b[0:2])
	off := 2
	copy(t.Nonce[:], b[off:off+nonceLen])
	off += nonceLen
	copy(t.ChallengeDigest[:], b[off:off+digestLen])
	off += digestLen
	copy(t.KeyID[:], b[off:off+keyIDLen])
	off += keyIDLen
	t.Authenticator = append([]byte(nil), b[off:off+blindRSAAuthLen]...)
	return t, nil
}

// authenticatorInput rebuilds the 98-byte token_authenticator_input that the
// issuer signed: token_type || nonce || challenge_digest || token_key_id
// (RFC 9578 Section 6.4).
func (t Token) authenticatorInput() []byte {
	out := make([]byte, 0, 2+nonceLen+digestLen+keyIDLen)
	out = binary.BigEndian.AppendUint16(out, t.Type)
	out = append(out, t.Nonce[:]...)
	out = append(out, t.ChallengeDigest[:]...)
	out = append(out, t.KeyID[:]...)
	return out
}

// ParseAuthorization extracts and decodes the token from an
//
//	Authorization: PrivateToken token="<base64url>"
//
// header value (RFC 9577 Section 2.2).  Accepts the value quoted or bare, with
// or without base64 padding.
func ParseAuthorization(header string) (Token, error) {
	header = strings.TrimSpace(header)
	const scheme = "PrivateToken"
	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return Token{}, errors.New("not a PrivateToken Authorization")
	}
	params := strings.TrimSpace(header[len(scheme):])
	var val string
	for _, p := range strings.Split(params, ",") {
		p = strings.TrimSpace(p)
		if k, v, ok := strings.Cut(p, "="); ok && strings.EqualFold(strings.TrimSpace(k), "token") {
			val = strings.Trim(strings.TrimSpace(v), `"`)
			break
		}
	}
	if val == "" {
		return Token{}, errors.New("no token parameter")
	}
	raw, err := decodeB64URL(val)
	if err != nil {
		return Token{}, err
	}
	return ParseToken(raw)
}

func decodeB64URL(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// Verify checks the Authorization header's token against the trusted issuer
// keys and the expected challenge digest (SHA-256 of the TokenChallenge the
// origin issued).  A pass requires: type 0x0002, a known issuer key whose KeyID
// equals token_key_id, challenge_digest == expectedDigest, and a valid
// RSASSA-PSS authenticator.
func (v *Verifier) Verify(authzHeader string, expectedDigest [digestLen]byte) Result {
	t, err := ParseAuthorization(authzHeader)
	if err != nil {
		return Result{Reason: "parse: " + err.Error()}
	}
	res := Result{Nonce: t.Nonce}
	if t.Type != TokenTypeBlindRSA {
		res.Reason = "unsupported token type"
		return res
	}
	key, ok := v.keyByID(t.KeyID)
	if !ok {
		res.Reason = "unknown token_key_id"
		return res
	}
	return v.verifyTokenWithKey(t, key, expectedDigest)
}

// VerifyForOrigin verifies a token against the trusted issuers, binding it to
// originHost: the expected challenge digest is recomputed from the matched
// issuer's name + this origin, so a token minted for another origin (or another
// issuer) cannot pass here.  originHost is the public host name, no port.
func (v *Verifier) VerifyForOrigin(authzHeader, originHost string) Result {
	t, err := ParseAuthorization(authzHeader)
	if err != nil {
		return Result{Reason: "parse: " + err.Error()}
	}
	res := Result{Nonce: t.Nonce}
	if t.Type != TokenTypeBlindRSA {
		res.Reason = "unsupported token type"
		return res
	}
	key, ok := v.keyByID(t.KeyID)
	if !ok {
		res.Reason = "unknown token_key_id"
		return res
	}
	expected, err := TokenChallenge{
		TokenType:  TokenTypeBlindRSA,
		IssuerName: key.Name,
		OriginInfo: originHost,
	}.Digest()
	if err != nil {
		res.Reason = "challenge: " + err.Error()
		return res
	}
	return v.verifyTokenWithKey(t, key, expected)
}

func (v *Verifier) verifyTokenWithKey(t Token, key IssuerKey, expectedDigest [digestLen]byte) Result {
	res := Result{Nonce: t.Nonce}
	// Bind the token to the challenge this origin issued: a token minted for a
	// different challenge (e.g. another origin) must not pass here.
	if t.ChallengeDigest != expectedDigest {
		res.Reason = "challenge digest mismatch"
		return res
	}
	// RFC 9578 Section 6.4: RSASSA-PSS with SHA-384, MGF1-SHA-384, salt length
	// 48.  SHA-384's digest length is 48, so PSSSaltLengthEqualsHash matches.
	sum := sha512.Sum384(t.authenticatorInput())
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA384}
	if err := rsa.VerifyPSS(key.Pub, crypto.SHA384, sum[:], t.Authenticator, opts); err != nil {
		res.Reason = "bad authenticator"
		return res
	}
	// The signature proves the token was issued, not that it is being
	// presented for the first time: a token lifted off a real client replays
	// from any address until its issuer key rotates, and nothing above binds
	// it to the connection it arrived on.  The nonce is spent only now, after
	// the signature held, so a forged or mis-bound presentation cannot burn a
	// nonce the genuine token has yet to use.
	if ok, reason := v.recordNonce(t.Nonce); !ok {
		res.Reason = reason
		return res
	}
	res.OK = true
	res.Issuer = key.Name
	res.Reason = "ok"
	return res
}

// recordNonce marks nonce as spent and reports whether this is its first use
// within NonceHorizon; a false return carries the Result reason.  The record
// is swept inline at most once per NonceGCInterval so the common call pays one
// lookup + insert.
//
// A full record refuses the token ("nonce record full") rather than evicting
// its oldest entries.  Eviction would let a flood of fresh tokens push earlier
// ones out of the record and make them replayable again, i.e. whoever can fill
// the map would reopen the hole it exists to close.  Refusing only withdraws
// the PAT shortcut: the credential check then answers without a
// privacy_pass reason and the module's own judgement stands, so the visitor
// is challenged, not blocked, and room comes
// back as entries pass the horizon.  Those leave at the next sweep, so the cap
// can over-refuse for up to NonceGCInterval; that beats an O(n) sweep on every
// call once a flood has filled the map.
func (v *Verifier) recordNonce(nonce [nonceLen]byte) (ok bool, reason string) {
	v.nonceMu.Lock()
	defer v.nonceMu.Unlock()

	if v.seenNonces == nil {
		v.seenNonces = map[[nonceLen]byte]int64{}
	}

	now := v.now()
	if now.Sub(v.lastNonceGC) >= NonceGCInterval {
		v.lastNonceGC = now
		nowU := now.Unix()
		for n, exp := range v.seenNonces {
			if exp <= nowU {
				delete(v.seenNonces, n)
			}
		}
	}

	if _, dup := v.seenNonces[nonce]; dup {
		return false, "nonce replay"
	}
	limit := v.nonceCap
	if limit <= 0 {
		limit = MaxSpentNonces
	}
	if len(v.seenNonces) >= limit {
		return false, "nonce record full"
	}
	v.seenNonces[nonce] = now.Add(NonceHorizon).Unix()
	return true, ""
}

func (v *Verifier) keyByID(id [keyIDLen]byte) (IssuerKey, bool) {
	for _, k := range v.resolve() {
		if k.KeyID == id {
			return k, true
		}
	}
	return IssuerKey{}, false
}

// TokenChallenge is the origin's WWW-Authenticate challenge (RFC 9577
// Section 2.1).  Its SHA-256 digest is the value a valid token's
// challenge_digest field must equal.
type TokenChallenge struct {
	TokenType         uint16
	IssuerName        string
	RedemptionContext []byte // 0 or 32 bytes
	OriginInfo        string
}

// Marshal serializes the TokenChallenge in TLS presentation form (RFC 9577
// Section 2.1): token_type || len16(issuer_name) || issuer_name ||
// len8(redemption_context) || redemption_context || len16(origin_info) ||
// origin_info.
func (c TokenChallenge) Marshal() ([]byte, error) {
	if len(c.RedemptionContext) != 0 && len(c.RedemptionContext) != 32 {
		return nil, errors.New("redemption_context must be 0 or 32 bytes")
	}
	if len(c.IssuerName) > 0xffff || len(c.OriginInfo) > 0xffff {
		return nil, errors.New("issuer_name / origin_info too long")
	}
	out := make([]byte, 0, 2+2+len(c.IssuerName)+1+len(c.RedemptionContext)+2+len(c.OriginInfo))
	out = binary.BigEndian.AppendUint16(out, c.TokenType)
	out = binary.BigEndian.AppendUint16(out, uint16(len(c.IssuerName)))
	out = append(out, c.IssuerName...)
	out = append(out, byte(len(c.RedemptionContext)))
	out = append(out, c.RedemptionContext...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(c.OriginInfo)))
	out = append(out, c.OriginInfo...)
	return out, nil
}

// Digest is SHA-256 of the marshaled challenge.
func (c TokenChallenge) Digest() ([digestLen]byte, error) {
	b, err := c.Marshal()
	if err != nil {
		return [digestLen]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// The header BuildChallengeHeader makes goes out on the challenge page's
// answer, and its length is the request's to choose: the challenge carries
// the Host it is bound to, once per issuer, in base64.  nginx reads the
// daemon's whole response header into 4096 bytes (proxy_buffer_size as
// shipped), and one that does not fit is a 502 of nginx's own -- which the
// rendered fail-open replayed past the challenge: with Privacy Pass on, a
// request under a Host of some 3 KB was served the page it asked for.
const (
	// originHostMax is the longest origin a challenge is made for: a DNS
	// name's 253 bytes.  A longer Host is no site a token could be scoped
	// to, and gets the page without the header.
	originHostMax = 253
	// challengeHeaderMax is the most the whole value comes to, which leaves
	// the rest of the page's header its room in the buffer.  The three
	// preset issuers and three custom ones with 2048-bit token-keys fit
	// under it at a host name of ordinary length, the presets and one
	// custom issuer at the longest a name can be; an issuer whose entry
	// would pass it is left out of the header (its tokens still verify --
	// only the offer is short).
	challengeHeaderMax = 2560
)

// BuildChallengeHeader builds the WWW-Authenticate response value advertising a
// PrivateToken challenge for each issuer, bound to originHost (RFC 9577 §2.2).
// Multiple issuers become comma-separated "PrivateToken" entries in one header.
// challenge / token-key are base64url WITH padding, quoted (padding '=' is not a
// token char).  Issuers whose SPKI can't be decoded are skipped; returns "" if
// none yield a usable challenge, so the caller can decide not to switch to 401.
// "" as well for an originHost past originHostMax, and the value is held to
// challengeHeaderMax.
func BuildChallengeHeader(issuers []IssuerConfig, originHost string) string {
	if len(originHost) > originHostMax {
		return ""
	}
	parts := make([]string, 0, len(issuers))
	total := 0
	for _, is := range issuers {
		if is.Name == "" {
			continue
		}
		chal, err := TokenChallenge{
			TokenType:  TokenTypeBlindRSA,
			IssuerName: is.Name,
			OriginInfo: originHost,
		}.Marshal()
		if err != nil {
			continue
		}
		entry := `PrivateToken challenge="` + base64.URLEncoding.EncodeToString(chal) + `"`
		switch {
		case is.SPKIB64 != "":
			// Custom issuer: advertise the configured token-key, but only if it
			// parses -- never hand a client a challenge for a key we'd reject.
			der, derr := decodeB64Any(is.SPKIB64)
			if derr != nil {
				continue
			}
			if _, kerr := IssuerKeyFromSPKI(is.Name, der); kerr != nil {
				continue
			}
			entry += `, token-key="` + base64.URLEncoding.EncodeToString(der) + `"`
		case is.DirectoryURL != "":
			// Preset issuer: omit token-key.  RFC 9577 lets the client fetch the
			// issuer key out-of-band (from the directory), which also avoids
			// advertising a key that has since rotated out.
		default:
			continue // neither a usable custom key nor a preset
		}
		if total+len(entry)+len(", ") > challengeHeaderMax {
			continue // a shorter one further on may still fit
		}
		total += len(entry) + len(", ")
		parts = append(parts, entry)
	}
	return strings.Join(parts, ", ")
}
