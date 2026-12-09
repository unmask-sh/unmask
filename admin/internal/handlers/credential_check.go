// The credential check: GET / POST /unmask/api/check.
//
// The nginx module detours a request that carries a Web Bot Auth signature or
// a Privacy Pass token, and is about to be challenged, to this endpoint
// (server.inc.tmpl: /_unmask/_signed_route, /_unmask/_pat_route).  nginx
// reads two answers off the response, X-Unmask-Action and X-Unmask-Reason,
// and the request skips the challenge only on "pass" with the reason
// "signed_agent:<operator>" or "privacy_pass:<issuer>" (the maps in
// http.conf.tmpl).  Any other answer leaves the module's own judgement in
// place, so the handler judges nothing else: it verifies the credential and
// says what it verified.  It writes no event, counts nothing and bans
// nobody -- the module has already done all of that for the request.
//
// The path was forward-auth's decision endpoint as well.  Forward-auth was
// removed in 0.1.62, and the path stays for the detour; a forward-auth
// configuration left behind gets "pass" too (a 404 would be a 500 on every
// request it guards), and the admin says it is there
// (forward_auth_notice.go).

package handlers

import (
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/settings"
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
	// The module's detour always sends X-Banned ($unmask_banned, "0" or
	// "1"); the forward-auth snippets never did.
	switch r.Header.Get("X-Banned") {
	case "":
		h.noteForwardAuthCall(r)
		reason = forwardAuthRemoved
	case "1":
		// A ban outranks a credential, as it always has.  The module's ban
		// branch runs before the detour, so a banned client gets here only
		// while that branch stands aside (a site in observe mode); its
		// credential is left unspent.
		reason = credentialBanned
	default:
		if verified := h.verifyCredential(r, *h.cfg()); verified != "" {
			reason = verified
		}
	}
	w.Header().Set("X-Unmask-Action", "pass")
	w.Header().Set("X-Unmask-Reason", reason)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("pass\n"))
}

// verifyCredential returns the pass reason for a credential that verifies,
// "" for none.  A signature is checked before a token, as the detour's
// order has it: a request carrying both goes down the signed route, whose
// map honours signed_agent: alone.
func (h *Handler) verifyCredential(r *http.Request, cfg settings.Settings) string {
	if cfg.Nginx.WebBotAuthActive() && h.WebBotAuth != nil && r.Header.Get("Signature-Input") != "" {
		res := h.WebBotAuth.Verify(r.Context(), wbaVerifyRequest(r))
		if res.OK && cfg.Nginx.WebBotAuth.IsOperatorAllowed(res.Operator) {
			return "signed_agent:" + res.Operator
		}
		if !res.OK && res.Reason != "" {
			// Only a request that carried a Signature-Input gets here, so
			// this is quiet for ordinary traffic, and a directory, clock or
			// allowlist problem does not pass for a forgery unseen.
			log.Printf("unmask: web-bot-auth: signature rejected: %s", LogSafe(res.Reason))
		}
	}
	if cfg.Nginx.PrivacyPassActive() && h.PrivacyPass != nil {
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "PrivateToken") {
			// Bound to requestHost(r), the host the challenge was issued
			// for, so the recomputed challenge digest is the one the token
			// was minted against.
			res := h.PrivacyPass.VerifyForOrigin(authz, requestHost(r))
			if res.OK {
				return "privacy_pass:" + res.Issuer
			}
			if res.Reason != "" {
				log.Printf("unmask: privacy-pass: token rejected: %s", LogSafe(res.Reason))
			}
		}
	}
	return ""
}

// wbaVerifyRequest reconstructs the CLIENT's request for signature
// verification.  The check is reached through a subrequest, so the inbound
// r describes the hop, not what the bot signed: r.Host is the daemon's
// upstream and r.URL is /unmask/api/check.  A bot signs derived components
// of ITS request -- "@authority" = the target site's host, "@path" = the
// fetched path -- so verifying against the raw r could never match.  Those
// components are rebuilt from the X-Original-* headers the detour sends;
// the signature headers themselves travel in r.Header and are used as-is.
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
