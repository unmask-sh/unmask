package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// cmdUpgradeReview inspects and manages the "don't silently change enforcement
// on upgrade" hold from the shell -- the headless / fleet path that does not go
// through the settings UI.
//
//	unmask upgrade-review                 # list what is held
//	unmask upgrade-review --apply         # acknowledge: put all of it into effect
//	unmask upgrade-review --policy review # set the policy (review | apply)
func cmdUpgradeReview(args []string) error {
	fs := flag.NewFlagSet("upgrade-review", flag.ExitOnError)
	configPath := fs.String("config", os.Getenv("UNMASK_CONFIG"), "path to config.yml")
	apply := fs.Bool("apply", false, "acknowledge the upgrade: put everything it tightens into effect")
	policy := fs.String("policy", "", `set the upgrade-review policy: "review" or "apply"`)
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	resolved := settings.ResolvePath(*configPath)
	s, err := settings.Load(resolved)
	if err != nil {
		return fmt.Errorf("load config %s: %w", resolved, err)
	}

	// --policy: set and persist.  updateConfig reads and writes the file
	// under its lock, so a save by the running daemon in between is not
	// overwritten with this process's older copy.
	if *policy != "" {
		switch *policy {
		case settings.UpgradeReviewApply, settings.UpgradeReviewReview:
		default:
			return fmt.Errorf("invalid -policy %q (want %q or %q)", *policy, settings.UpgradeReviewReview, settings.UpgradeReviewApply)
		}
		err := updateConfig(resolved, func(s *settings.Settings) error {
			s.Nginx.UpgradeReviewPolicy = *policy
			// Switching TO review with no baseline would hold nothing until a later
			// ack; stamp the current version so review protects upgrades from here on
			// (a no-op for "apply", and it never overwrites an existing baseline).
			if *policy == settings.UpgradeReviewReview && !nginxconf.VersionParseable(s.Nginx.EnforcementReviewedVersion) {
				s.Nginx.EnforcementReviewedVersion = "v" + Version
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("save config: %w", err)
		}
		fmt.Printf("upgrade-review policy set to %q in %s\n", *policy, resolved)
		fmt.Println(applyRenderHint(s, "apply"))
		return nil
	}

	held := nginxconf.HeldEnforcementPresets(s)

	// --apply: acknowledge the upgrade -> advance the reviewed version so every
	// held preset activates on the next render.
	if *apply {
		if s.Nginx.ResolvedUpgradeReviewPolicy() != settings.UpgradeReviewReview {
			fmt.Printf("policy is %q: nothing is held, nothing to acknowledge.\n", settings.UpgradeReviewApply)
			return nil
		}
		if len(held) == 0 {
			fmt.Println("nothing is held; nothing to acknowledge.")
			return nil
		}
		err := updateConfig(resolved, func(s *settings.Settings) error {
			held = nginxconf.HeldEnforcementPresets(*s) // the file as it is under the lock
			s.Nginx.EnforcementReviewedVersion = "v" + Version
			return nil
		})
		if err != nil {
			return fmt.Errorf("save config: %w", err)
		}
		fmt.Printf("acknowledged %d tightening change(s), reviewed up to v%s:\n", len(held), Version)
		for _, h := range held {
			fmt.Printf("  + [%s] %s (added %s)\n", h.Category, h.ID, h.AddedIn)
		}
		fmt.Println(applyRenderHint(s, "activate"))
		return nil
	}

	// default: report status + list held presets.
	reviewed := s.Nginx.EnforcementReviewedVersion
	if reviewed == "" {
		reviewed = "(unset -- runs tip, nothing held)"
	}
	fmt.Printf("upgrade-review policy:        %s\n", s.Nginx.ResolvedUpgradeReviewPolicy())
	fmt.Printf("enforcement reviewed up to:  %s\n", reviewed)
	fmt.Printf("this binary:                 v%s\n\n", Version)
	if len(held) == 0 {
		fmt.Println("nothing is held for review.")
		return nil
	}
	fmt.Printf("%d tightening change(s) held pending review (without effect until acknowledged):\n", len(held))
	for _, h := range held {
		fmt.Printf("  [%-16s] %-22s %s (added %s)\n", h.Category, h.ID, h.Label, h.AddedIn)
	}
	fmt.Println("\nactivate all with: unmask upgrade-review --apply")
	return nil
}

// heldIDs names what is held, for a line of doctor's.
func heldIDs(held []nginxconf.HeldPreset) string {
	ids := make([]string, 0, len(held))
	for _, h := range held {
		ids = append(ids, h.ID)
	}
	return nginxconf.NameSome(ids)
}

// applyRenderHint: how what was just written to config.yml reaches nginx.  Not
// by a reload while the plugin's fail-safe (or a build of nginx) has the
// module out of the configuration that would load.
func applyRenderHint(s settings.Settings, verb string) string {
	if failsafeHoldsNginx(nginxconf.LiveOutputDir(s)) {
		return "re-render to " + verb + ": unmask render-nginx -- and do not reload nginx now: the module is out of its configuration (see `unmask doctor`)"
	}
	return "re-render and reload nginx to " + verb + ": unmask render-nginx && nginx -s reload"
}
