package settings

import (
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
)

// What the settings page checks in a rule besides its patterns: the action's
// word, a custom rule's conditions, an address, a zone's name.  A config.yml
// written by hand or by a configuration manager never passes the page, and
// such a row was dropped, or read as one that does nothing, without a word: a
// country's `action: block` was rendered as skip while the tab listed the rule
// as enabled and `unmask doctor` found nothing wrong.

// Readable returns the rule as nginx is given it, or why it is given none.
//
// A value that cannot be read is left out where its line has others -- any of
// them is enough, so the rule matches no more than it says -- and named in
// left.  A line of its own is not left out: all of them have to hold, and what
// remained matched more than the rule says.  "path ^/api/ and method DELETE"
// with a deny answered 403 to all of /api/.  Nor is a key of a line that is
// none of ours (UnknownKey).
//
// What the page refuses for its own form's sake is no reason to drop a rule: a
// long name, a list of patterns longer than the page's field takes.  Nor is a
// pattern Go cannot compile: nginx, whose engine takes more, gets it as it is
// written, as it does those of the other lists (PatternIssues names it).  A
// deny whose path began with a lookahead was gone with the update.
func (r CustomRule) Readable() (read CustomRule, left []string, err error) {
	r.Label = strings.TrimSpace(r.Label)
	if r.Action = strings.TrimSpace(r.Action); !IsValidCustomRuleAction(r.Action) {
		return r, nil, errCustomRuleAction(r.Action)
	}
	r.RatePerMin = min(max(r.RatePerMin, 0), customRuleRateMax)
	r.RateAction = strings.TrimSpace(r.RateAction)
	if r.RatePerMin > 0 && !IsValidCustomRuleRateAction(r.RateAction) {
		left = append(left, errCustomRuleRateAction(r.RateAction).Error())
	}
	if r.RatePerMin == 0 || !IsValidCustomRuleRateAction(r.RateAction) {
		r.RateAction = ""
	}
	if len(r.Conditions) == 0 {
		return r, nil, errCustomRuleNoCondition
	}
	conds := make([]CustomCondition, len(r.Conditions))
	for i, c := range r.Conditions {
		line := fmt.Sprintf("condition %d (%s)", i+1, c.Kind)
		if err := c.UnknownKey(); err != nil {
			return r, nil, fmt.Errorf("%s: %w", line, err)
		}
		c.Kind, c.Memo = strings.ToLower(strings.TrimSpace(c.Kind)), strings.TrimSpace(c.Memo)
		if !IsValidCustomConditionKind(c.Kind) {
			return r, nil, fmt.Errorf("%s: %w", line, errCustomConditionKind(c.Kind))
		}
		var known []string
		var why error
		seen := map[string]bool{}
		for _, v := range c.Values {
			if v = strings.TrimSpace(v); v == "" {
				continue
			}
			if !CustomCondIsRegex(c.Kind) {
				read, err := customCondValue(c.Kind, v)
				if err != nil {
					why = err
					left = append(left, line+": "+err.Error())
					continue
				}
				v = read
			}
			if !seen[v] { // NormalizeCustomCondition has the reason
				seen[v] = true
				known = append(known, v)
			}
		}
		if len(known) == 0 && why != nil {
			return r, nil, fmt.Errorf("%s: %w", line, why)
		}
		if len(known) == 0 {
			return r, nil, errors.New(line + " has no value")
		}
		if CustomCondIsRegex(c.Kind) && len(known) > 1 {
			// Not into one the page would refuse: its field would show it as
			// the operator's, and nginx reads no parameter over 4 KB.
			if one := joinRegexes(known); CheckRegex(one) == nil {
				known = []string{one}
			}
		}
		c.Values = known
		conds[i] = c
	}
	r.Conditions = conds
	return r, left, nil
}

// UnknownKey names what the line has in a config.yml beside its kind, its
// values and its note, or is nil.  Such a key was dropped, and what was left of
// the line could be the opposite of what it says: with "not: true" beside
// "country: JP" a deny was for Japan.  And the next save of any page took it
// out of the file.
//
// The rule's own keys are another matter, and the warning Load logs is enough
// there: whom a rule is for is in its lines, and a version gone back to must
// not lose every rule to a date or a name a later one wrote beside them.
func (c CustomCondition) UnknownKey() error {
	if len(c.Unknown) == 0 {
		return nil
	}
	return fmt.Errorf("%q is not one of kind, values, memo", slices.Min(slices.Collect(maps.Keys(c.Unknown))))
}

// joinRegexes is one expression for any of several, which is what a line of
// several regexes means: the page has one field a line and a comma in it is
// part of the pattern, so a saved page turned "^/a" and "^/b" into the one
// expression "^/a, ^/b", which matches neither.  An expression with a group or
// a flag of its own keeps it to itself.
func joinRegexes(values []string) string {
	out := make([]string, len(values))
	for i, v := range values {
		if strings.Contains(v, "(?") {
			v = "(?:" + v + ")"
		}
		out[i] = v
	}
	return strings.Join(out, "|")
}

// readCustomRules brings the rules of a config.yml into the form the page
// saves, in place, so that the renderer, the daemon and the page read the same
// rule.  A rule without an id, or with one that is another rule's, gets one
// made from what the rule says, and one whose id is not of the form an id made
// from that: the same in every process that loads the file, since the access
// log names the rule by it.  A rule with none was listed as enabled and never
// rendered.  A rule with a part that cannot be read stays as it is written,
// for the page to show; unappliedRows says what is wrong with it.
func readCustomRules(rules []CustomRule) {
	taken := map[string]bool{}
	for i := range rules {
		r := &rules[i]
		id := strings.ToLower(strings.TrimSpace(r.ID))
		if !customRuleIDRE.MatchString(id) || taken[id] {
			h := fnv.New64a()
			if id != "" && !taken[id] {
				_, _ = io.WriteString(h, id)
			} else {
				// These fields of a line, and as they were printed when the
				// first ids were made: a rule keeps its name in the log.
				type line struct {
					Kind   string
					Values []string
					Memo   string
				}
				lines := make([]line, len(r.Conditions))
				for j, c := range r.Conditions {
					lines[j] = line{c.Kind, c.Values, c.Memo}
				}
				fmt.Fprintf(h, "%q %q %d %q %+v", r.Label, r.Action, r.RatePerMin, r.RateAction, lines)
			}
			made := "cr" + strconv.FormatUint(h.Sum64(), 36)
			id = made
			for n := int64(1); taken[id]; n++ {
				id = made + strconv.FormatInt(n, 36)
			}
		}
		r.ID, taken[id] = id, true
		if read, left, err := r.Readable(); err == nil && len(left) == 0 {
			*r = read
		}
	}
}

// customRuleKey names rule i of nginx.custom_rules for the log and the doctor.
func customRuleKey(i int, r CustomRule) string {
	key := fmt.Sprintf("nginx.custom_rules[%d]", i)
	if r.Label != "" {
		key += " (" + r.Label + ")"
	}
	return key
}

// unappliedRows lists the enabled rows that are not used as they are written:
// a word that is no action, a custom rule that cannot be read, an address that
// is none, a rate zone without a name of its own.  PatternIssues reports them.
func (s Settings) unappliedRows() []PatternIssue {
	var out []PatternIssue
	say := func(key, problem, instead string) {
		out = append(out, PatternIssue{Key: key, Problem: problem, Instead: instead})
	}
	off := func(rows []bool, i int) bool { return i < len(rows) && rows[i] }
	word := func(key, got, instead string, known ...string) {
		if got = strings.TrimSpace(got); got != "" && !slices.Contains(known, got) {
			say(key, fmt.Sprintf("%q is not one of %s", got, strings.Join(known, ", ")), instead)
		}
	}
	chain := func(key, got string) {
		word(key, got, "the default is used", RateChallengePoWOnly, RateChallengeCaptchaOnly, RateChallengePoWThenCaptcha, RateChallengeDeny)
	}
	n := s.Nginx

	// The country and the network rules: netAction reads these in any case.
	axis := func(key, got, instead string) {
		if strings.TrimSpace(got) != "" && netAction(got, "") == "" {
			word(key, strings.ToLower(got), instead, GeoActionSkip, GeoActionPoWOnly, GeoActionCaptchaOnly, GeoActionPoWThenCaptcha, GeoActionDeny)
		}
	}
	asNone := func(inherited string) string {
		return "the rule does what one without an action does (" + inherited + ")"
	}
	axis("nginx.geo.default_action", n.Geo.DefaultAction, GeoActionSkip+" is used")
	axis("nginx.geo.default_rule_action", n.Geo.DefaultRuleAction, GeoActionPoWThenCaptcha+" is used")
	for _, r := range n.Geo.Rules {
		if r.Enabled {
			axis("nginx.geo.rules["+r.Country+"].action", r.Action, asNone(n.Geo.ResolvedDefaultRuleAction()))
		}
	}
	axis("nginx.asn.default_action", n.Asn.DefaultAction, GeoActionSkip+" is used")
	axis("nginx.asn.default_rule_action", n.Asn.DefaultRuleAction, GeoActionPoWThenCaptcha+" is used")
	for _, r := range n.Asn.Rules {
		name := r.Org
		if name == "" {
			name = fmt.Sprintf("AS%d", r.ASN)
		}
		if r.Enabled {
			axis("nginx.asn.rules["+name+"].action", r.Action, asNone(n.Asn.ResolvedDefaultRuleAction()))
		}
	}
	for _, p := range n.Asn.Providers {
		if p.Enabled {
			axis("nginx.asn.providers["+p.ID+"].action", p.Action, asNone(n.Asn.ResolvedDefaultRuleAction()))
		}
	}

	for i, r := range n.CustomRules {
		if !r.Enabled {
			continue
		}
		key := customRuleKey(i, r)
		_, left, err := r.Readable()
		if err != nil {
			say(key, err.Error(), "the rule is not applied")
		}
		for _, l := range left {
			say(key, l, "the rule is applied without that value")
		}
	}

	// The lists' own rows and defaults that name a chain.
	chain("nginx.honeypot.default_action", n.Honeypot.DefaultAction)
	for _, u := range n.Honeypot.URLs {
		if !u.Disabled {
			chain("nginx.honeypot.urls["+u.Path+"].action", u.Action)
		}
	}
	chain("nginx.challenge_targets.default_action", n.ChallengeTargets.DefaultAction)
	for i, p := range n.ChallengeTargets.Extra {
		if i < len(n.ChallengeTargets.ExtraAction) && !off(n.ChallengeTargets.ExtraDisabled, i) {
			chain("nginx.challenge_targets.extra_action["+p+"]", n.ChallengeTargets.ExtraAction[i])
		}
	}
	chain("nginx.ja4_verdicts.default_action", n.JA4Verdicts.DefaultAction)
	chain("nginx.bans.manual_default_action", n.Bans.ManualDefaultAction)
	for i, e := range n.JA4Verdicts.Extra {
		if !off(n.JA4Verdicts.ExtraDisabled, i) {
			word("nginx.ja4_verdicts.extra["+e.Pattern+"].action", e.Action, "the row counts as ok", "bot", "suspect", "ok")
		}
	}
	for _, m := range []struct {
		key, instead string
		modes        map[string]string
	}{
		{"nginx.search_bots.upstream_group_mode", "the group keeps its own default", n.SearchBots.UpstreamGroupMode},
		{"nginx.search_bots.upstream_pattern_mode", "the crawler follows its group", n.SearchBots.UpstreamPatternMode},
	} {
		names := make([]string, 0, len(m.modes))
		for name := range m.modes {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			word(m.key+"["+name+"]", m.modes[name], m.instead, "white", "black", "none")
		}
	}

	addresses := func(key string, rows []string, disabled []bool) {
		for i, a := range rows {
			if a = strings.TrimSpace(a); a == "" || off(disabled, i) || net.ParseIP(a) != nil {
				continue
			}
			if _, _, err := net.ParseCIDR(a); err != nil {
				say(key, fmt.Sprintf("%q is not an address or a range", a), "the row is not applied")
			}
		}
	}
	addresses("nginx.bypass_ips", n.BypassIPs, n.BypassIPsDisabled)
	addresses("nginx.stats_exclude_ips", n.StatsExcludeIPs, nil)

	zones := map[string]bool{}
	for i, z := range s.RateLimit.Zones {
		if z.Disabled {
			continue
		}
		name := strings.TrimSpace(z.Name)
		if name == "" {
			say(fmt.Sprintf("rate_limit.zones[%d]", i), "the zone has no name", "it is not applied")
			continue
		}
		of := strings.TrimSpace(z.Site) + " " + name
		if zones[of] {
			say("rate_limit.zones["+name+"]", "another zone has the same name", "the first of them is applied")
		}
		zones[of] = true
	}
	return out
}
