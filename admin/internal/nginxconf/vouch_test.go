package nginxconf

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// The credentials of the tests: what the daemon standing in for the admin's
// takes for good is what says so.
const (
	goodSignature = "Signature-Input: sig1=();tag=\"good\"\r\nSignature: sig1=:AA==:\r\n"
	badSignature  = "Signature-Input: sig1=();tag=\"bad\"\r\nSignature: sig1=:AA==:\r\n"
	goodToken     = "Authorization: PrivateToken token=good\r\n"
	badToken      = "Authorization: PrivateToken token=bad\r\n"
)

// credentialsOn is the config.yml, from inside its nginx: section on, with Web
// Bot Auth and Privacy Pass turned on.
const credentialsOn = "  rate_compose_mode: always\n" +
	"  advanced_enabled: true\n  web_bot_auth:\n    enabled: true\n  privacy_pass:\n    enabled: true\n"

// credentialNginx is nginxFlows for the two features: ok is false on an nginx
// before 1.17.6, which is given nothing of them (CredentialsOff).
func credentialNginx(t *testing.T) (bin, mod string, ok bool) {
	t.Helper()
	bin, mod, flows := nginxFlows(t)
	if !slices.Contains(flows, "always") {
		t.Log("nginx before 1.17.6 is given nothing of Web Bot Auth and Privacy Pass")
		return bin, mod, false
	}
	return bin, mod, true
}

// vouch answers a question about a credential as the daemon does
// (handlers.vouch): it sends nginx on with a request that carries a good one of
// a kind it was asked about.
func vouch(w http.ResponseWriter, r *http.Request) bool {
	asked, to := strings.Split(r.Header.Get("X-Unmask-Credential"), ","), ""
	switch {
	case slices.Contains(asked, "signed") && strings.Contains(r.Header.Get("Signature-Input"), "good"):
		to = "@unmask_vouched_signed"
	case slices.Contains(asked, "token") && strings.HasSuffix(r.Header.Get("Authorization"), "good"):
		to = "@unmask_vouched_token"
	default:
		return false
	}
	w.Header().Set("X-Accel-Redirect", to)
	w.Header()["Content-Type"] = nil
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, "NOT TAKEN ON\n")
	return true
}
