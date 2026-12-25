// held_settings.go: what this release makes settings of the operator's own
// refuse that they let through before.  Where upgrades are reviewed, each
// waits for the review as a new preset does (HeldPreset.Own), and acts until
// then as it did:
//
//   - "deny" as the action of the Operating mode, of a trap or of the
//     outdated-browser check, and one that a JA4 verdict inherits from the rate
//     limit: the proof of work (DenyWaits);
//   - the gateway's list of hostnames, on :80: any hostname is answered
//     (GatewayListWaits).
//
// "Stop" on the UA filter at a vendor's own addresses is the third
// (bypass_lists.go).
package nginxconf

import (
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// refusalsAddedIn is the release that made them refuse.
const refusalsAddedIn = "v0.1.64"

// DenyWaits is asked by the render, by the daemon's answers and by the
// judgement test, so that the three cannot disagree.
func DenyWaits(n settings.Nginx) bool { return EnforcementHeld(n, refusalsAddedIn) }

// DenyWaiting lists where a "deny" is set that waits, by the settings page's
// tabs; nil when none does.
func DenyWaiting(s settings.Settings) (tabs []string) {
	if !DenyWaits(s.Nginx) {
		return nil
	}
	deny := func(chain string) bool { return chain == settings.RateChallengeDeny }
	add := func(tab string, denies bool) {
		if denies {
			tabs = append(tabs, tab)
		}
	}
	hp := s.Nginx.Honeypot
	add("global", deny(s.Global.KnownBrowserAction) || deny(s.Global.UnknownUAAction))
	add("honeypot", slices.ContainsFunc(honeypotGroupsOn(s.Nginx), func(g HoneypotGroup) bool {
		return deny(EffectiveHoneypotChain(hp.PresetAction[g.ID], s))
	}) || slices.ContainsFunc(hp.URLs, func(u settings.HoneypotURL) bool {
		return !u.Disabled && strings.TrimSpace(u.Path) != "" && deny(EffectiveHoneypotChain(u.Action, s))
	}))
	add("ua-filter", s.Global.StaleBrowserEnabled() && deny(s.Global.StaleBrowserResolvedAction()))
	add("ja4-verdicts", slices.ContainsFunc(ja4VerdictsInForce(s.Nginx), func(r JA4VerdictRule) bool {
		return r.Action == JA4ActionBot && ResolveJA4VerdictAction(r.Verdict, s.Nginx) == "" && deny(s.JA4DefaultChain())
	}))
	return tabs
}

// GatewayListWaits: the gateway has a list of hostnames that is not held on :80
// yet.  One that listens on 443 alone has nothing to wait for: the handshake
// holds the list there, as it did.
func GatewayListWaits(s settings.Settings) bool {
	g := s.Gateway
	g.Normalize()
	return g.Active() && g.ListenHTTP() && !g.HostnamesAll() && EnforcementHeld(s.Nginx, refusalsAddedIn)
}

// heldSettings is the two of them for HeldEnforcementPresets.
func heldSettings(s settings.Settings) (out []HeldPreset) {
	if tabs := DenyWaiting(s); len(tabs) > 0 {
		where := map[string]string{"global": "the Operating mode", "honeypot": "a honeypot rule",
			"ua-filter": "the outdated-browser check", "ja4-verdicts": "a JA4 verdict"}
		var names []string
		for _, tab := range tabs {
			names = append(names, where[tab])
		}
		out = append(out, HeldPreset{Category: "deny", ID: "deny_refuses", Own: true, Names: tabs, AddedIn: refusalsAddedIn,
			Label: `"Deny" refuses, where a client that solved the proof of work got in: ` + strings.Join(names, ", ")})
	}
	if GatewayListWaits(s) {
		names := s.Gateway.HostnameList()
		out = append(out, HeldPreset{Category: "gateway", ID: "gateway_hostnames", Own: true, Names: names, AddedIn: refusalsAddedIn,
			Label: "The gateway refuses a hostname that is not on its list on port 80 too; the list: " + NameSome(names)})
	}
	return out
}
