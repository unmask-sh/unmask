package nginxconf

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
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
const credentialsOn = "  advanced_enabled: true\n  web_bot_auth:\n    enabled: true\n  privacy_pass:\n    enabled: true\n"

// credentialNginx is nginxFlows for the two features: on is credentialsOn with
// the flow this nginx has by itself, and "" on an nginx before 1.11.7, which is
// given nothing of them (CredentialsOff).
func credentialNginx(t *testing.T) (bin, mod, on string) {
	t.Helper()
	bin, mod, flows := nginxFlows(t)
	if !VolatileMaps(settings.Settings{}) {
		t.Log("nginx before 1.11.7 is given nothing of Web Bot Auth and Privacy Pass")
		return bin, mod, ""
	}
	return bin, mod, "  rate_compose_mode: " + flows[len(flows)-1] + "\n" + credentialsOn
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
