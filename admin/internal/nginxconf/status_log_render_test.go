package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The daemon's log line carries the status after lp=, and lp= carries the
// path of a pass holder's request when the site answered 4xx -- and of no
// other line of a pass holder's.  (What nginx writes for each is
// TestNginxLogsWhatAPassHolderWasRefused's to say.)
func TestLogCarriesTheStatusAndARefusedPassHoldersPath(t *testing.T) {
	var s settings.Settings
	http := renderHTTP(t, s)
	for _, want := range []string{
		// Keyed on what let the request through, on the status, read as the
		// line is written, and on the AI service that sent the visitor.
		`map "$unmask_why_log:$status:$unmask_ai_log" $unmask_lp_log {`,
		"    default              $unmask_req_path;\n",
		// unmask answered: no path.
		"    \"~^:\"                \"\";\n",
		// A pass holder: the path beside a 4xx, and for one an AI service
		// sent; none otherwise -- those two rows first, since nginx takes
		// the first expression that matches.
		"    \"~^cookie:4\"         $unmask_req_path;\n    \"~^cookie:[0-9]+:.\"  $unmask_req_path;\n    \"~^cookie:\"          \"\";\n",
		" why=$unmask_why_log lp=$unmask_lp_log st=$status bx=$unmask_bypassed og=$unmask_origin_log rq=$unmask_rq_log ai=$unmask_ai_log pa=$unmask_part_log ua=$unmask_ua_log';",
	} {
		if !strings.Contains(http, want) {
			t.Errorf("http.inc lacks %q", want)
		}
	}
	if strings.Contains(http, "map $unmask_why_log $unmask_lp_log {") {
		t.Error("http.inc still keys lp= on the reason alone")
	}
	// The path is still the one cut at the query and at 200 characters.
	if !strings.Contains(http, `"~^(?<req_path_v>[^ ?]{1,200})"  $req_path_v;`) {
		t.Error("lp= is no longer cut at the query and at 200 characters")
	}
}
