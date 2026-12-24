package main

import (
	"os"
	"strings"
	"testing"
)

// Advice a reader cannot act on is worse than no advice: they follow it, land
// in the same place, and conclude the check is broken.
//
// `doctor` is not on privDropExempt, so a root invocation drops to the daemon
// account before any check runs.  The nginx -t check therefore ALWAYS sees a
// non-root euid, and its old text ("re-run `sudo unmask doctor`") named the
// exact command that had just failed to help -- observed across a 7-node fleet,
// where running it under sudo changed nothing.
func TestDoctorNeverTellsTheOperatorToSudoItself(t *testing.T) {
	if privDropExempt["doctor"] || os.Geteuid() == 0 {
		t.Skip("doctor keeps root; the advice below is reachable again")
	}
	saved := droppedFromRoot
	t.Cleanup(func() { droppedFromRoot = saved })
	nginxAsDaemonUser(t, "/etc/nginx/nginx.conf", `cannot load certificate key "/x.key": Permission denied`)
	fail := func(_, m string) { t.Errorf("a finding about the install: %s", m) }

	// The state a root invocation leaves behind, and a plain user's.
	for _, dropped := range []string{"unmask", ""} {
		droppedFromRoot = dropped
		var got string
		checkNginxConfTest(nginxConfig{}, fail, func(_, m string) { got = m }, fail)
		if strings.Contains(got, "sudo unmask doctor") {
			t.Errorf("doctor tells the operator to re-run itself under sudo, which cannot help: %q", got)
		}
		if !strings.Contains(got, "`nginx -t` as root") {
			t.Errorf("the advice should name a command that works (nginx -t, as root), got %q", got)
		}
		if !strings.Contains(got, dropped) {
			t.Errorf("the advice should name the account that ran the test, got %q", got)
		}
	}
}
