// Verifying a request's credential: a Web Bot Auth signature, a Privacy Pass
// token.
//
// nginx asks where its gate has sent a request that carries one, on the way to
// the challenge or to a refusal (vouch).  The rest of the file is the
// credential check, GET / POST /unmask/api/check, which is how nginx asked
// until 0.1.64, by a subrequest ahead of the gate: an nginx that has not been
// reloaded since the update runs that configuration still.  It reads two
// answers off the response, X-Unmask-Action and X-Unmask-Reason, and the
// request skips the challenge only on "pass" with the reason
// "signed_agent:<operator>" or "privacy_pass:<issuer>".  Any other answer
// leaves nginx's own judgement in place, so the handler judges nothing else:
// it verifies the credential and says what it verified.
//
// Neither way writes an event, counts anything or bans anybody for a
// credential that verifies -- the module has done all of that for the request.
//
// The path was forward-auth's decision endpoint as well.  Forward-auth was
// removed in 0.1.62; a forward-auth configuration left behind gets "pass" too
// (a 404 would be a 500 on every request it guards), and the admin says it is
// there (forward_auth_notice.go).

package handlers

import (
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// credentialHeader is what nginx asks to have verified (server.inc.tmpl,
// ^~ /unmask/; http.conf.tmpl, $unmask_credential): the kinds the request
// carries that nginx would let it through for, "signed", "token" or
// "signed,token".  Empty on everything else that comes to the daemon, whatever
// the client itself wrote there.
const credentialHeader = "X-Unmask-Credential"

// The locations of server.inc a verified request goes on to, one for each kind.
const (
	vouchedSigned = "@unmask_vouched_signed"
	vouchedToken  = "@unmask_vouched_token"
)

// vouch answers a request nginx asks about, where its credential verifies, and
// reports whether it did.  The answer sends nginx on with the request
// (X-Accel-Redirect); the client never sees it.  Where nothing verifies the
// caller answers, as it does for a request that carries nothing.
//
// nginx takes some of the headers of such an answer over into the site's own:
// Content-Type, Set-Cookie, Cache-Control, Expires, Content-Disposition,
// Accept-Ranges.  A picture would go out as the type of the line below.  So
// there is none of them here, the type net/http guesses included.
//
// The status and the body are for an nginx that does not follow the redirect:
// the request stays refused, and says why.
func (h *Handler) vouch(w http.ResponseWriter, r *http.Request) bool {
	var signed, token bool
	for kind := range strings.SplitSeq(r.Header.Get(credentialHeader), ",") {
		signed = signed || kind == "signed"
		token = token || kind == "token"
	}
	if !signed && !token {
		return false
	}
	// An nginx that is given nothing of all this has neither of the two
	// locations, and passes on what a client itself writes in the header.
	cfg := *h.cfg()
	if nginxconf.CredentialsOff(cfg) != "" {
		return false
	}
	// A ban outranks a credential.  nginx does not ask about a banned client.
	if r.Header.Get("X-Banned") == "1" {
		return false
	}
	to := ""
	switch reason := h.verifyCredential(r, cfg, signed, token); {
	case strings.HasPrefix(reason, reasonSigned):
		to = vouchedSigned
	case strings.HasPrefix(reason, reasonToken):
		to = vouchedToken
	default:
		return false
	}
	w.Header().Set("X-Accel-Redirect", to)
	w.Header()["Content-Type"] = nil
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, "unmask: verified, and nginx did not take the request on\n")
	return true
}

// The reasons of a credential that verified, each followed by whose it is.
const (
	reasonSigned = "signed_agent:"
	reasonToken  = "privacy_pass:"
)

// The reasons the check answers with besides the two verified ones.  None
// starts with signed_agent: or privacy_pass:, so nginx skips no challenge on
// them.
const (
	credentialUnverified = "unverified"
	credentialBanned     = "banned"
	forwardAuthRemoved   = "forward_auth_removed"
)

// CredentialCheck answers 200 with X-Unmask-Action: pass on every call; the
// reason is "signed_agent:<operator>" only for a verified signature from an
// allowlisted operator, "privacy_pass:<issuer>" only for a verified,
// unspent token from a trusted issuer.
func (h *Handler) CredentialCheck(w http.ResponseWriter, r *http.Request) {
	reason := credentialUnverified
	// The module's configuration always sent X-Banned ($unmask_banned, "0"
	// or "1"); the forward-auth snippets never did.
	switch r.Header.Get("X-Banned") {
	case "":
		h.noteForwardAuthCall(r)
		reason = forwardAuthRemoved
	case "1":
		// A ban outranks a credential, as it always has.  nginx's ban
		// branch runs before it asks, so a banned client gets here only
		// while that branch stands aside (a site in observe mode); its
		// credential is left unspent.
		reason = credentialBanned
	default:
		if verified := h.verifyCredential(r, *h.cfg(), true, true); verified != "" {
			reason = verified
		}
	}
	w.Header().Set("X-Unmask-Action", "pass")
	w.Header().Set("X-Unmask-Reason", reason)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("pass\n"))
}

// verifyCredential returns the pass reason for a credential that verifies, ""
// for none, looking at the kinds it is asked for.  A signature is checked
// before a token: a token is spent by the check, and one that comes with a
// good signature is not needed.
func (h *Handler) verifyCredential(r *http.Request, cfg settings.Settings, signed, token bool) string {
	if signed && cfg.Nginx.WebBotAuthActive() && h.WebBotAuth != nil && r.Header.Get("Signature-Input") != "" {
		res := h.WebBotAuth.Verify(r.Context(), wbaVerifyRequest(r))
		if res.OK && cfg.Nginx.WebBotAuth.IsOperatorAllowed(res.Operator) {
			return reasonSigned + res.Operator
		}
		if !res.OK && res.Reason != "" {
			// Only a request that carried a Signature-Input gets here, so
			// this is quiet for ordinary traffic, and a directory, clock or
			// allowlist problem does not pass for a forgery unseen.
			log.Printf("unmask: web-bot-auth: signature rejected: %s", LogSafe(res.Reason))
		}
	}
	if token && cfg.Nginx.PrivacyPassActive() && h.PrivacyPass != nil {
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "PrivateToken") {
			// Bound to requestHost(r), the host the challenge was issued
			// for, so the recomputed challenge digest is the one the token
			// was minted against.
			res := h.PrivacyPass.VerifyForOrigin(authz, requestHost(r))
			if res.OK {
				return reasonToken + res.Issuer
			}
			if res.Reason != "" {
				log.Printf("unmask: privacy-pass: token rejected: %s", LogSafe(res.Reason))
			}
		}
	}
	return ""
}

// wbaVerifyRequest reconstructs the CLIENT's request for signature
// verification.  The inbound r describes nginx's own request to the daemon,
// not what the bot signed: r.URL is the challenge's address, or a refusal's.
// A bot signs derived components of ITS request -- "@authority" = the target
// site's host, "@path" = the fetched path -- so verifying against the raw r
// could never match.  Those components are rebuilt from the X-Original-*
// headers nginx sends; the signature headers themselves travel in r.Header and
// are used as-is.
func wbaVerifyRequest(r *http.Request) *http.Request {
	vr := r.Clone(r.Context())
	if h := r.Header.Get("X-Original-Host"); h != "" {
		vr.Host = h
	}
	if u := r.Header.Get("X-Original-URI"); u != "" {
		if parsed, err := url.ParseRequestURI(u); err == nil {
			vr.URL = parsed
		}
	}
	if m := r.Header.Get("X-Original-Method"); m != "" {
		vr.Method = m
	}
	// Absolute-URL pieces for "@target-uri" / "@scheme".  The public side of
	// every supported deployment terminates TLS (the challenge flow assumes
	// it), so https is the right default when the proxy didn't say.
	vr.URL.Host = vr.Host
	if proto := r.Header.Get("X-Original-Proto"); proto != "" {
		vr.URL.Scheme = proto
	} else {
		vr.URL.Scheme = "https"
	}
	return vr
}
