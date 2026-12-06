package handlers

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/assets"
)

// TestEveryVerifyCarriesTheBeaconToken: each POST the challenge script makes
// to /api/verify sends the page's beacon token (bt).
//
// The daemon keeps what it knows of a verify first-hand under that token --
// the CAPTCHA score, and that it refused the answer -- and writes it on the
// beacon that reports the outcome.  The over-block breaker counts a failed
// answer only by that mark, so a verify sent without the token is one whose
// refusals it cannot count.  The arithmetic question's verify went without
// it, and was counted only because the behavioural check ahead of it had
// been refused under the same token.
func TestEveryVerifyCarriesTheBeaconToken(t *testing.T) {
	js, err := assets.Static.ReadFile("static/challenge.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(js)
	const call = "fetch(API_BASE + '/verify'"
	n := 0
	for at := 0; ; {
		i := strings.Index(src[at:], call)
		if i < 0 {
			break
		}
		i += at
		end := strings.Index(src[i:], ".then(")
		if end < 0 {
			t.Fatalf("the verify request at byte %d has no .then(: the test no longer reads the script's shape", i)
		}
		n++
		if req := src[i : i+end]; !strings.Contains(req, "bt:") || !strings.Contains(req, "window.UNMASK.beacon_token") {
			t.Errorf("a verify request sends no beacon token (bt):\n%s", req)
		}
		at = i + len(call)
	}
	// The provider's token, the behavioural check, the arithmetic question.
	if n != 3 {
		t.Fatalf("found %d verify requests in challenge.js, want 3: the test is not reading what it thinks", n)
	}
}
