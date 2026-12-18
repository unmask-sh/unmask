package settings

import (
	"regexp"
	"strings"
)

// removedKeyRE matches the strict probe's complaint about a key that one of
// the warnRemoved* functions names on a line of its own.  Left in, the probe
// reports the key a second time, as "ignored, defaults used", beside the line
// that says what the key did and why its loss changes nothing -- and the
// generic line is the one that reads as though a setting the operator made
// had been thrown away (a 0.1.62 config with window_sec printed both).
//
// A key goes in here together with its warnRemoved* function;
// TestRemovedKeysWarnOnce holds each of them to the one line.
var removedKeyRE = regexp.MustCompile(`field (` +
	`all not found in type settings\.ChallengeTargetsConfig|` +
	`passthrough not found in type settings\.GlobalConfig|` +
	`(upstream_disabled|upstream_ua_enabled|upstream_pattern_mode) not found in type settings\.SearchBotsConfig|` +
	`audit_retention_days not found in type settings\.Settings|` +
	`pass_per_hour not found in type settings\.ReuseLimitConfig|` +
	`trust_forwarded_site not found in type settings\.Nginx|` +
	`window_sec not found in type settings\.(RateLimitValues|AxisLimitConfig|RateZone))$`)

// withoutKeysWarnedElsewhere drops the strict probe's lines for the keys
// removedKeyRE names, returning "" when no finding is left.
func withoutKeysWarnedElsewhere(msg string) string {
	return withoutProbeLines(msg, removedKeyRE)
}

// withoutProbeLines drops the lines of a strict-probe error that match re.
// A bare "yaml: unmarshal errors:" header with every detail line gone is
// noise, not a finding, and comes back as "".
func withoutProbeLines(msg string, re *regexp.Regexp) string {
	lines := strings.Split(msg, "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		if re.MatchString(ln) {
			continue
		}
		kept = append(kept, ln)
	}
	if len(kept) == 1 && strings.HasSuffix(strings.TrimSpace(kept[0]), "unmarshal errors:") {
		return ""
	}
	return strings.Join(kept, "\n")
}
