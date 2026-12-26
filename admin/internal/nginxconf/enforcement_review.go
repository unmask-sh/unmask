// enforcement_review.go: the "don't silently change enforcement on upgrade"
// hold.  A version bump can add a default-on ENFORCEMENT preset (JA4 verdict,
// honeypot path, challenge-target UA -- things that add a challenge/deny).  On
// an install running the "review" upgrade policy such a preset stays inert until
// the operator acknowledges the upgrade (advancing EnforcementReviewedVersion),
// so a growing operator base is not surprised by a tightened ruleset after a
// plain `dnf upgrade`.
//
// Deliberately asymmetric: RESCUE / bypass presets (search-bot rescue, bypass
// paths, redirect-exempt) are NEVER held -- loosening what passes must not wait
// on a review (CLAUDE.md: search bots always get through).  OPT-IN presets are
// never held either: turning one on is the operator's consent.
//
// Distinct from the removed seen_version opt-in gate: that gated EVERY new
// preset, in both directions, silently, on a version that drifted with every
// save.  This gates only tightening presets, only under an explicit policy, on a
// version that advances only on an explicit acknowledge, and surfaces what it
// holds (HeldEnforcementPresets -> settings banner + `unmask upgrade-review`).
//
// What a release makes a setting of the operator's own stop that it let through
// before waits the same way (HeldPreset.Own).  One made after the upgrade does
// not: the page says what it does, and saving it is the go-ahead (ConsentBySave).
package nginxconf

import (
	"slices"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// EnforcementHeld reports whether a default-on tightening preset added in
// addedIn must stay inert given this install's upgrade-review policy.  Callers
// pass it ONLY for tightening, default-on presets (never rescue/bypass, never an
// opt-in preset the operator explicitly enabled).
func EnforcementHeld(n settings.Nginx, addedIn string) bool {
	if n.ResolvedUpgradeReviewPolicy() != settings.UpgradeReviewReview {
		return false
	}
	// PresetIsNew treats an empty / unparseable reviewed version as "runs tip"
	// (nothing is new), so an existing config that never recorded one holds
	// nothing -- switching to "review" without a baseline is safe, not a sudden
	// blackout of every preset.
	return PresetIsNew(n.EnforcementReviewedVersion, addedIn)
}

// HoneypotGroupHeld reports whether g is held inert pending upgrade review:
// an on-by-default group newer than the reviewed release.  A group that went
// on by default after it shipped (DefaultOnIn) counts from that release --
// except on an install that had turned it on while it was opt-in, which was
// the operator's go-ahead.  An opt-in group is never held: naming it is
// consent.  Every reader asks this one question (render,
// ResolveHoneypotAction, HeldEnforcementPresets).
func HoneypotGroupHeld(n settings.Nginx, g HoneypotGroup) bool {
	switch {
	case g.OptIn:
		return false
	case g.DefaultOnIn != "":
		return !slices.Contains(n.Honeypot.EnabledPresets, g.ID) && EnforcementHeld(n, g.DefaultOnIn)
	}
	return EnforcementHeld(n, g.AddedIn)
}

// HeldPreset is one enforcement preset currently held pending upgrade review.
type HeldPreset struct {
	Category string // "ja4" | "challenge-target" | "honeypot" | "rate-limit" | "ua" | "asn" | "deny" | "gateway"
	ID       string
	Label    string
	AddedIn  string
	// Own: no preset, but a setting the operator made, which stops more from
	// AddedIn on; Names is what of it, for a text in another language than
	// Label's.
	Own   bool
	Names []string
}

// ConsentBySave: where nothing waited for the review before a save of the
// settings page (before is HeldEnforcementPresets of the settings it changes),
// and after it only settings of the operator's own do, the save is their
// go-ahead to what the page says of those, and the release is reviewed with it.
func ConsentBySave(before []HeldPreset, s *settings.Settings, version string) {
	held := HeldEnforcementPresets(*s)
	if len(before) > 0 || len(held) == 0 || slices.ContainsFunc(held, func(p HeldPreset) bool { return !p.Own }) {
		return
	}
	s.Nginx.EnforcementReviewedVersion = "v" + version
}

// HeldEnforcementPresets lists the default-on tightening presets held inert
// under the review policy -- exactly what the operator activates by
// acknowledging the upgrade.  Empty under the "apply" policy, or when nothing is
// newer than the reviewed version.  Drives the settings banner / review page and
// the `unmask upgrade-review` CLI.
func HeldEnforcementPresets(s settings.Settings) []HeldPreset {
	n := s.Nginx
	if n.ResolvedUpgradeReviewPolicy() != settings.UpgradeReviewReview {
		return nil
	}
	var out []HeldPreset

	// JA4 verdicts: default-on, opt-out (DisabledPresets).
	disV := toSet(n.JA4Verdicts.DisabledPresets)
	for _, g := range JA4VerdictGroups {
		if disV[g.ID] {
			continue
		}
		if EnforcementHeld(n, g.AddedIn) {
			out = append(out, HeldPreset{Category: "ja4", ID: g.ID, Label: g.Label, AddedIn: g.AddedIn})
		}
	}

	// Challenge targets: default-on, opt-out.
	disT := toSet(n.ChallengeTargets.DisabledPresets)
	for _, g := range ChallengeTargetGroups {
		if disT[g.ID] {
			continue
		}
		if EnforcementHeld(n, g.AddedIn) {
			out = append(out, HeldPreset{Category: "challenge-target", ID: g.ID, Label: g.Label, AddedIn: g.AddedIn})
		}
	}

	// The pass-cookie reuse cap: default-on since ReuseAddedIn; its per-pass
	// tier since ReusePassAddedIn (listed on its own once the cap itself is
	// acknowledged, so the review names what is still held).
	if !s.RateLimit.Reuse.Disabled && EnforcementHeld(n, settings.ReuseAddedIn) {
		out = append(out, HeldPreset{Category: "rate-limit", ID: "reuse_cap",
			Label: "Pass-cookie reuse cap", AddedIn: settings.ReuseAddedIn})
	} else if !s.RateLimit.Reuse.Disabled && EnforcementHeld(n, settings.ReusePassAddedIn) {
		out = append(out, HeldPreset{Category: "rate-limit", ID: "reuse_pass",
			Label: "Pass-cookie reuse cap: per-pass budget", AddedIn: settings.ReusePassAddedIn})
	}

	// The proof-of-work pass budget: default-on since PassBudgetAddedIn.
	if !s.RateLimit.PassBudget.Disabled && EnforcementHeld(n, settings.PassBudgetAddedIn) {
		out = append(out, HeldPreset{Category: "rate-limit", ID: "pass_budget",
			Label: "Proof-of-work pass budget", AddedIn: settings.PassBudgetAddedIn})
	}

	// "Stop" on the UA filter at the vendor's own addresses: only where a
	// crawler with a published list is stopped.
	if names := StopsAwaitingReview(n); len(names) > 0 {
		out = append(out, HeldPreset{Category: "ua", ID: "stop_at_home", Own: true, Names: names,
			Label: "Stop on the UA filter stops the genuine crawler too: " + NameSome(names), AddedIn: stopAtHomeAddedIn})
	}
	out = append(out, heldSettings(s)...)

	// The UA-TLS consistency tier: default-on since UATLSAddedIn.
	if s.Global.UATLSEnabled() && EnforcementHeld(n, settings.UATLSAddedIn) {
		out = append(out, HeldPreset{Category: "ua", ID: "ua_tls_consistency",
			Label: "UA-TLS consistency check", AddedIn: settings.UATLSAddedIn})
	}

	// The rule on herds from a cloud: default-on since CloudHerdAddedIn.
	if n.Asn.CloudHerdEnabled() && EnforcementHeld(n, settings.CloudHerdAddedIn) {
		out = append(out, HeldPreset{Category: "asn", ID: "cloud_herd",
			Label: "CAPTCHA for one browser from dozens of a cloud's addresses", AddedIn: settings.CloudHerdAddedIn})
	}

	// Honeypot: only the default-on (non-opt-in) groups.  An opt-in group is
	// active only when the operator listed it -- that is consent, not a surprise.
	disH := toSet(n.Honeypot.DisabledPresets)
	for _, g := range HoneypotPresetGroups {
		if g.OptIn || disH[g.ID] {
			continue
		}
		if HoneypotGroupHeld(n, g) {
			// The release whose change is held: a group turned on by
			// default later is held from then.
			since := g.AddedIn
			if g.DefaultOnIn != "" {
				since = g.DefaultOnIn
			}
			out = append(out, HeldPreset{Category: "honeypot", ID: g.ID, Label: g.Label, AddedIn: since})
		}
	}
	return out
}

// ReuseCapActive: whether the pass-cookie reuse cap is in force -- on (the
// default) and not held by the upgrade review.  The render and the daemon's
// rate route both ask this, so the two wires cannot disagree.
func ReuseCapActive(s settings.Settings) bool {
	return !s.RateLimit.Reuse.Disabled && !EnforcementHeld(s.Nginx, settings.ReuseAddedIn)
}

// ReusePassActive: whether the cap's per-pass tier is in force -- the cap
// active, and the release that added the tier acknowledged.  While it is
// held, the address tiers count on their own, and a solved CAPTCHA's holder
// on the rate route is a plain rate-limit hit as before (reuseCapHit).
func ReusePassActive(s settings.Settings) bool {
	return ReuseCapActive(s) && !EnforcementHeld(s.Nginx, settings.ReusePassAddedIn)
}

// UATLSActive: whether the UA-TLS consistency tier is in force -- on (the
// default) and not held by the upgrade review.  The render and the daemon's
// serve both ask this, so the two wires cannot disagree.
func UATLSActive(s settings.Settings) bool {
	return s.Global.UATLSEnabled() && !EnforcementHeld(s.Nginx, settings.UATLSAddedIn)
}

// CloudHerdActive: whether the rule on herds from a cloud is in force -- on
// (the default) and not held by the upgrade review.  The daemon's alone: the
// module never hears of it, and no reload is needed.
func CloudHerdActive(s settings.Settings) bool {
	return s.Nginx.Asn.CloudHerdEnabled() && !EnforcementHeld(s.Nginx, settings.CloudHerdAddedIn)
}

// PassBudgetActive: whether the proof-of-work pass budget is in force -- on
// (the default) and not held by the upgrade review.
func PassBudgetActive(s settings.Settings) bool {
	return !s.RateLimit.PassBudget.Disabled && !EnforcementHeld(s.Nginx, settings.PassBudgetAddedIn)
}
