package handlers

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// hardDenyUA (what names a UA deny on the deny page's event) must honor the
// hold too, or a challenge-target native holds inert would be named as the
// rule that denied.
func TestHardDenyUAHoldsNewDenyTargetUnderReview(t *testing.T) {
	saved := nginxconf.ChallengeTargetGroups
	nginxconf.ChallengeTargetGroups = append(append([]nginxconf.ChallengeTargetGroup{}, saved...),
		nginxconf.ChallengeTargetGroup{
			ID:       "test_future_ct",
			Label:    "synthetic future deny target",
			AddedIn:  "v9.9.9",
			Patterns: []string{"TestFutureBot"},
		})
	t.Cleanup(func() { nginxconf.ChallengeTargetGroups = saved })

	mk := func(policy, reviewed string) settings.Nginx {
		var n settings.Nginx
		n.UpgradeReviewPolicy = policy
		n.EnforcementReviewedVersion = reviewed
		n.ChallengeTargets.PresetAction = map[string]string{"test_future_ct": settings.RateChallengeDeny}
		return n
	}

	if !hardDenyUA("TestFutureBot", mk(settings.UpgradeReviewApply, "v0.1.0")) {
		t.Error("apply: a new deny challenge-target must deny")
	}
	if hardDenyUA("TestFutureBot", mk(settings.UpgradeReviewReview, "v0.1.0")) {
		t.Error("review + old reviewed: a held deny challenge-target must NOT deny (native parity)")
	}
}
