package handlers

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/privacypass"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
	"github.com/unmask-sh/unmask/admin/internal/webbotauth"
)

// The credential check's contract with the configuration of 0.1.64 and before,
// which an nginx runs until it is reloaded after the update (its detours:
// /_unmask/_signed_route, /_unmask/_pat_route): every call is answered 200 with
// X-Unmask-Action: pass, and the reason is signed_agent:<operator> or
// privacy_pass:<issuer> -- the two reasons that let a request skip the
// challenge -- only for a credential that verifies.

const checkHost = "shop.example.com"

// detourRequest: a call as that detour makes it, X-Banned included.
func detourRequest(uri string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/unmask/api/check", nil)
	r.Host = "unmask_daemon"
	r.Header.Set("X-Original-URI", uri)
	r.Header.Set("X-Original-IP", "203.0.113.50")
	r.Header.Set("X-Original-UA", "ExampleAgent/1.0")
	r.Header.Set("X-Original-Host", checkHost)
	r.Header.Set("X-Original-Method", http.MethodGet)
	r.Header.Set("X-Banned", "0")
	return r
}

// forwardAuthRequest: a call as the packaged forward-auth configuration
// makes it, which sends no X-Banned.
func forwardAuthRequest(uri string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/unmask/api/check", nil)
	r.Host = checkHost
	r.Header.Set("X-Original-URI", uri)
	r.Header.Set("X-Original-IP", "203.0.113.50")
	r.Header.Set("X-Original-UA", "curl/8.0")
	r.Header.Set("X-Original-Host", checkHost)
	r.Header.Set("X-Original-Method", http.MethodGet)
	return r
}

func runCredentialCheck(h *Handler, r *http.Request) (*http.Response, string) {
	w := httptest.NewRecorder()
	h.CredentialCheck(w, r)
	res := w.Result()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

// wantPass: 200, pass, the reason given, never cached, "pass" in the body.
func wantPass(t *testing.T, res *http.Response, body, reason string) {
	t.Helper()
	if res.StatusCode != http.StatusOK {
		t.Errorf("status %d, want 200", res.StatusCode)
	}
	if got := res.Header.Get("X-Unmask-Action"); got != "pass" {
		t.Errorf("X-Unmask-Action %q, want pass", got)
	}
	if got := res.Header.Get("X-Unmask-Reason"); got != reason {
		t.Errorf("X-Unmask-Reason %q, want %q", got, reason)
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q, want no-store", got)
	}
	if body != "pass\n" {
		t.Errorf("body %q, want %q", body, "pass\n")
	}
}

// signingAgent: a Web Bot Auth agent whose key directory a TLS test server
// publishes, with a verifier that trusts that server.
type signingAgent struct {
	priv     ed25519.PrivateKey
	kid      string
	agentURL string // https://127.0.0.1:<port>/
	operator string // 127.0.0.1:<port>: what the allowlist names
}

func newSigningAgent(t *testing.T) (*signingAgent, *webbotauth.Verifier) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	// The key's RFC 7638 thumbprint: members in lexicographic order, no
	// whitespace.  It is the keyid the directory is searched by.
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	kid := base64.RawURLEncoding.EncodeToString(sum[:])
	dir, err := json.Marshal(map[string]any{"keys": []map[string]any{{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": x}}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != webbotauth.WellKnownPath {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(dir)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	v := webbotauth.New()
	v.HTTPClient = srv.Client()
	return &signingAgent{priv: priv, kid: kid, agentURL: srv.URL + "/", operator: u.Host}, v
}

// sign signs r's @authority (host) and agent header with the nonce given,
// as an agent asking host for a page does.
func (a *signingAgent) sign(r *http.Request, host, nonce string) {
	const label = "sig1"
	covered := `("@authority" "signature-agent";key="` + label + `")`
	created := time.Now().Unix()
	params := fmt.Sprintf(`;created=%d;expires=%d;keyid="%s";alg="ed25519";nonce="%s";tag="web-bot-auth"`,
		created, created+300, a.kid, nonce)
	base := `"@authority": ` + host + "\n" +
		`"signature-agent";key="` + label + `": "` + a.agentURL + `"` + "\n" +
		`"@signature-params": ` + covered + params
	sig := ed25519.Sign(a.priv, []byte(base))
	r.Header.Set("Signature-Agent", label+`="`+a.agentURL+`"`)
	r.Header.Set("Signature-Input", label+"="+covered+params)
	r.Header.Set("Signature", label+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
}

// signBare signs r in the form ChatGPT uses: Signature-Agent is one bare
// string, and the method and the path as sent are covered beside the host.
func (a *signingAgent) signBare(r *http.Request, host, path, nonce string) {
	const covered = `("@authority" "@method" "@path" "signature-agent")`
	created := time.Now().Unix()
	params := fmt.Sprintf(`;created=%d;keyid="%s";expires=%d;nonce="%s";tag="web-bot-auth";alg="ed25519"`,
		created, a.kid, created+3600, nonce)
	agent := `"` + strings.TrimSuffix(a.agentURL, "/") + `"`
	base := `"@authority": ` + host + "\n" +
		`"@method": GET` + "\n" +
		`"@path": ` + path + "\n" +
		`"signature-agent": ` + agent + "\n" +
		`"@signature-params": ` + covered + params
	r.Header.Set("Signature-Agent", agent)
	r.Header.Set("Signature-Input", "sig1="+covered+params)
	r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(a.priv, []byte(base)))+":")
}

// signedAgentHandler: Web Bot Auth on, with the agent's host on the
// allowlist unless allow is false.
func signedAgentHandler(t *testing.T, allow bool) (*Handler, *signingAgent) {
	t.Helper()
	a, v := newSigningAgent(t)
	h := &Handler{WebBotAuth: v}
	var s settings.Settings
	s.Nginx.AdvancedEnabled = true
	s.Nginx.WebBotAuth.Enabled = true
	if allow {
		s.Nginx.WebBotAuth.AllowedOperators = []string{a.operator}
	}
	h.SetSettings(s)
	return h, a
}

func TestCredentialCheckPassesAVerifiedSignature(t *testing.T) {
	h, a := signedAgentHandler(t, true)
	r := detourRequest("/article/1")
	a.sign(r, checkHost, "nonce-verified")
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, "signed_agent:"+a.operator)
}

// The path reaches the check as the client sent it, and is compared so.
func TestCredentialCheckPassesTheFormChatGPTSigns(t *testing.T) {
	h, a := signedAgentHandler(t, true)
	const path = "/%E8%A8%98%E4%BA%8B/1"
	r := detourRequest(path + "?page=2")
	a.signBare(r, checkHost, path, "nonce-bare")
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, "signed_agent:"+a.operator)

	// Signed for another page.
	r = detourRequest("/%E8%A8%98%E4%BA%8B/2")
	a.signBare(r, checkHost, path, "nonce-bare-other-page")
	res, body = runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)
}

func TestCredentialCheckRefusesAGarbageSignature(t *testing.T) {
	h, a := signedAgentHandler(t, true)
	r := detourRequest("/article/1")
	a.sign(r, checkHost, "nonce-garbage")
	r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))+":")
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)

	// Signed for another site: the signature does not bind this one.
	r = detourRequest("/article/1")
	a.sign(r, "other.example.com", "nonce-other-host")
	res, body = runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)
}

func TestCredentialCheckRefusesAReplayedSignature(t *testing.T) {
	h, a := signedAgentHandler(t, true)
	first := detourRequest("/article/1")
	a.sign(first, checkHost, "nonce-replayed")
	res, body := runCredentialCheck(h, first)
	wantPass(t, res, body, "signed_agent:"+a.operator)

	// The same signature, nonce and all, a second time.
	again := detourRequest("/article/1")
	for _, k := range []string{"Signature", "Signature-Input", "Signature-Agent"} {
		again.Header.Set(k, first.Header.Get(k))
	}
	res, body = runCredentialCheck(h, again)
	wantPass(t, res, body, credentialUnverified)
}

func TestCredentialCheckRefusesAnOperatorOffTheAllowlist(t *testing.T) {
	h, a := signedAgentHandler(t, false)
	r := detourRequest("/article/1")
	a.sign(r, checkHost, "nonce-unlisted")
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)
}

// A client the module says is banned keeps the ban: its credential is
// neither honoured nor spent.
func TestCredentialCheckLeavesABannedClientsCredentialUnspent(t *testing.T) {
	h, a := signedAgentHandler(t, true)
	banned := detourRequest("/article/1")
	banned.Header.Set("X-Banned", "1")
	a.sign(banned, checkHost, "nonce-banned")
	res, body := runCredentialCheck(h, banned)
	wantPass(t, res, body, credentialBanned)

	cleared := detourRequest("/article/1")
	for _, k := range []string{"Signature", "Signature-Input", "Signature-Agent"} {
		cleared.Header.Set(k, banned.Header.Get(k))
	}
	res, body = runCredentialCheck(h, cleared)
	wantPass(t, res, body, "signed_agent:"+a.operator)
}

// tokenIssuer: a Privacy Pass issuer (and attester) minting type 0x0002
// tokens, with a verifier that trusts its key.
type tokenIssuer struct {
	name  string
	priv  *rsa.PrivateKey
	keyID [32]byte
}

func newTokenIssuer(t *testing.T) (*tokenIssuer, *privacypass.Verifier) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ti := &tokenIssuer{name: "issuer.example", priv: priv, keyID: sha256.Sum256(priv.N.Bytes())}
	v := privacypass.New()
	v.SetIssuerKeys([]privacypass.IssuerKey{{Name: ti.name, KeyID: ti.keyID, Pub: &priv.PublicKey}})
	return ti, v
}

// authorization mints a token for origin and returns it as the client sends
// it.
func (ti *tokenIssuer) authorization(t *testing.T, origin string) string {
	t.Helper()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	digest, err := privacypass.TokenChallenge{TokenType: privacypass.TokenTypeBlindRSA, IssuerName: ti.name, OriginInfo: origin}.Digest()
	if err != nil {
		t.Fatal(err)
	}
	tok := binary.BigEndian.AppendUint16(nil, privacypass.TokenTypeBlindRSA)
	tok = append(tok, nonce[:]...)
	tok = append(tok, digest[:]...)
	tok = append(tok, ti.keyID[:]...)
	sum := sha512.Sum384(tok)
	sig, err := rsa.SignPSS(rand.Reader, ti.priv, crypto.SHA384, sum[:],
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA384})
	if err != nil {
		t.Fatal(err)
	}
	tok = append(tok, sig...)
	return `PrivateToken token="` + base64.RawURLEncoding.EncodeToString(tok) + `"`
}

func tokenHandler(t *testing.T) (*Handler, *tokenIssuer) {
	t.Helper()
	ti, v := newTokenIssuer(t)
	h := &Handler{PrivacyPass: v}
	var s settings.Settings
	s.Nginx.AdvancedEnabled = true
	s.Nginx.PrivacyPass.Enabled = true
	h.SetSettings(s)
	return h, ti
}

func TestCredentialCheckPassesAValidToken(t *testing.T) {
	h, ti := tokenHandler(t)
	r := detourRequest("/article/1")
	r.Header.Set("Authorization", ti.authorization(t, checkHost))
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, "privacy_pass:"+ti.name)
}

func TestCredentialCheckRefusesAnInvalidToken(t *testing.T) {
	h, ti := tokenHandler(t)
	// Minted for another origin: its challenge digest is not this site's.
	r := detourRequest("/article/1")
	r.Header.Set("Authorization", ti.authorization(t, "other.example.com"))
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)

	// The authenticator altered.
	authz := ti.authorization(t, checkHost)
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(authz, `PrivateToken token="`), `"`))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	r = detourRequest("/article/1")
	r.Header.Set("Authorization", `PrivateToken token="`+base64.RawURLEncoding.EncodeToString(raw)+`"`)
	res, body = runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)

	// Not a token at all.
	r = detourRequest("/article/1")
	r.Header.Set("Authorization", `PrivateToken token="garbage"`)
	res, body = runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)
}

func TestCredentialCheckRefusesASpentToken(t *testing.T) {
	h, ti := tokenHandler(t)
	authz := ti.authorization(t, checkHost)
	r := detourRequest("/article/1")
	r.Header.Set("Authorization", authz)
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, "privacy_pass:"+ti.name)

	r = detourRequest("/article/1")
	r.Header.Set("Authorization", authz)
	res, body = runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)
}

// With the features off, nothing is verified, whatever the request carries.
func TestCredentialCheckVerifiesNothingWithTheFeaturesOff(t *testing.T) {
	a, wv := newSigningAgent(t)
	ti, pv := newTokenIssuer(t)
	h := &Handler{WebBotAuth: wv, PrivacyPass: pv}
	var s settings.Settings
	s.Nginx.WebBotAuth.Enabled = true // the advanced switch stays off
	s.Nginx.WebBotAuth.AllowedOperators = []string{a.operator}
	s.Nginx.PrivacyPass.Enabled = true
	h.SetSettings(s)
	r := detourRequest("/article/1")
	a.sign(r, checkHost, "nonce-off")
	r.Header.Set("Authorization", ti.authorization(t, checkHost))
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, credentialUnverified)
}

// A call without X-Banned is a forward-auth configuration left behind: it is
// answered with the pass its configuration lets through on, and every
// signed-in page says which site it was for and when.
func TestCredentialCheckAnswersAForwardAuthCallAndRaisesTheNotice(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	for path, fn := range pagesWithTheHeader(h) {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, "fanote") {
			t.Fatalf("%s: carries the forward-auth notice before any call", path)
		}
	}

	res, body := runCredentialCheck(h, forwardAuthRequest("/"))
	wantPass(t, res, body, forwardAuthRemoved)

	for path, fn := range pagesWithTheHeader(h) {
		body := renderAs(t, fn, path, user.RoleViewer, "en")
		at := strings.Index(body, `id="fanote"`)
		if at < 0 {
			t.Errorf("%s: the forward-auth notice is missing", path)
			continue
		}
		notice := body[at:]
		if end := strings.Index(notice, "</div>"); end >= 0 {
			notice = notice[:end]
		}
		for _, want := range []string{
			"Requests for shop.example.com still go through forward-auth mode, which was removed in 0.1.62",
			"lets every request through unchecked",
			`<time class="js-datetime" data-ts="`,
			"UPGRADING.md", `data-pin-title="Forward-auth mode was removed"`,
		} {
			if !strings.Contains(notice, want) {
				t.Errorf("%s: the notice lacks %q", path, want)
			}
		}
		if strings.Contains(notice, "forward_auth_notice.") {
			t.Errorf("%s: the notice shows a raw key", path)
		}
	}
	if ja := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "ja"); !strings.Contains(ja, "forward-auth mode は 0.1.62 で廃止したため") {
		t.Error("ja: the notice is not in Japanese")
	}

	// A day after the last call the bar is gone.
	h.forwardAuth.mu.Lock()
	h.forwardAuth.last = time.Now().Add(-forwardAuthNoticeFor - time.Minute)
	h.forwardAuth.mu.Unlock()
	if body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en"); strings.Contains(body, "fanote") {
		t.Error("the notice is still up a day after the last forward-auth call")
	}

	// The detour is not forward-auth.
	if res, body := runCredentialCheck(h, detourRequest("/")); res.StatusCode == http.StatusOK {
		wantPass(t, res, body, credentialUnverified)
	}
	if n := h.forwardAuthNotice(); n != nil {
		t.Errorf("a detour call raised the forward-auth notice: %+v", n)
	}
}

// The host on the bar is whatever the call names (X-Original-Host), and
// anyone who reaches the daemon's port can name one: it goes on the page as
// text.
func TestForwardAuthNoticeEscapesTheHost(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	r := forwardAuthRequest("/")
	r.Header.Set("X-Original-Host", `<img src=x onerror=alert(1)>`)
	res, body := runCredentialCheck(h, r)
	wantPass(t, res, body, forwardAuthRemoved)
	page := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	if strings.Contains(page, "<img src=x") {
		t.Error("the host went onto the page as markup")
	}
	if !strings.Contains(page, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Error("the host is not on the page as text")
	}
}

// Nothing the forward-auth decision used to do on a call is left: no event,
// no ban -- for a trap, for an address, by the rate -- and no rate-limit
// answer, however often the same client is asked about.
func TestCredentialCheckHasNoSideEffects(t *testing.T) {
	h := installedHandler(t)
	banList := filepath.Join(t.TempDir(), "ban.list")
	h.BanMgr = ban.New(h.DB, banList, time.Hour)
	s := *h.cfg()
	s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/trap-for-the-test"}}
	s.RateLimit.Default.RequestsPerMin = 1
	s.Nginx.AdvancedEnabled = true
	s.Nginx.WebBotAuth.Enabled = true
	s.Nginx.PrivacyPass.Enabled = true
	h.SetSettings(s)

	recorded := 0
	prev := events.OnInsert
	events.OnInsert = func(*events.Event) { recorded++ }
	t.Cleanup(func() { events.OnInsert = prev })

	for i := 0; i < 30; i++ {
		for _, r := range []*http.Request{
			forwardAuthRequest("/trap-for-the-test"),
			forwardAuthRequest("/item?id=1;xp_cmdshell"),
			detourRequest("/trap-for-the-test"),
			detourRequest("/wp-login.php"),
		} {
			res, _ := runCredentialCheck(h, r)
			if res.StatusCode != http.StatusOK || res.Header.Get("X-Unmask-Action") != "pass" {
				t.Fatalf("call %d for %s: %d %q, want 200 pass", i, r.Header.Get("X-Original-URI"), res.StatusCode, res.Header.Get("X-Unmask-Action"))
			}
			for _, k := range []string{"X-Unmask-Zone", "X-Unmask-Chmode"} {
				if v := res.Header.Get(k); v != "" {
					t.Fatalf("call %d: %s %q -- the check answers no rate limit", i, k, v)
				}
			}
		}
	}
	if recorded != 0 {
		t.Errorf("%d event(s) recorded", recorded)
	}
	var n int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d ban(s) written", n)
	}
	if bans := h.BanMgr.Snapshot(); len(bans) != 0 {
		t.Errorf("the ban manager holds %d ban(s)", len(bans))
	}
	if h.BanMgr.IsAddressBanned(t.Context(), "203.0.113.50") {
		t.Error("the address the calls named is banned")
	}
	if _, err := os.Stat(banList); !os.IsNotExist(err) {
		t.Errorf("the ban list was written (stat: %v)", err)
	}
}
