package settings

import (
	"regexp"
	"strings"
)

// Operator patterns are regular expressions, and that is a trap the operator
// walks into by doing the obvious thing: pasting the value they want to block.
// A User-Agent pasted verbatim compiles, passes every check, and matches
// nothing -- "(X11; Linux x86_64)" is a capture group, so the pattern requires
// the UA with its parentheses removed.  Observed in production: a rule that
// read correctly in the config while the traffic it named walked past it.
//
// So a pattern may declare itself literal by carrying this marker.  The marker
// rides in the pattern string rather than in a parallel "mode" column: there
// are nine of these lists, the columns beside them are already parallel slices
// (title / enabled / created / updated / action), and every one of those is a
// place where a dropped entry silently shifts the rows below it -- twice today
// alone.  One string, one meaning, no alignment to keep.
//
// A regex that genuinely has to start with the marker text is written with its
// first character in a class: "[l]iteral:...".
const (
	// ContainsMarker: the text appears somewhere in the value.  The nginx maps
	// match unanchored, so this is what "paste the thing you want to block"
	// should have meant all along.
	ContainsMarker = "contains:"
	// ExactMarker: the value is this text and nothing else.
	ExactMarker = "exact:"
	// SubdomainMarker: the value is this host or any subdomain of it
	// (example.com matches example.com and *.example.com, anchored so it can
	// never reach example.com.attacker.com).  Used by the admin-host allowlist,
	// where "contains" would be a subdomain-injection footgun.
	SubdomainMarker = "subdomain:"
)

// PatternMode: how a stored pattern is read.
type PatternMode string

const (
	ModeRegex     PatternMode = "regex"
	ModeContains  PatternMode = "contains"
	ModeExact     PatternMode = "exact"
	ModeSubdomain PatternMode = "subdomain"
)

// PatternModeOf: which reading a stored pattern declares.
func PatternModeOf(p string) PatternMode {
	switch {
	case strings.HasPrefix(p, ContainsMarker):
		return ModeContains
	case strings.HasPrefix(p, ExactMarker):
		return ModeExact
	case strings.HasPrefix(p, SubdomainMarker):
		return ModeSubdomain
	}
	return ModeRegex
}

// IsLiteralPattern: does this pattern mean itself, character for character?
func IsLiteralPattern(p string) bool { return PatternModeOf(p) != ModeRegex }

// PatternText: what the operator typed, without the marker.  For display and
// for editing -- the UI shows the string they pasted, not its escaped form.
func PatternText(p string) string {
	p = strings.TrimPrefix(p, ContainsMarker)
	p = strings.TrimPrefix(p, ExactMarker)
	return strings.TrimPrefix(p, SubdomainMarker)
}

// PatternRegex: the expression to match with, in the one form both engines
// read.  A regex pattern passes through; a literal one is escaped, and an
// exact one is anchored as well.
//
// Escaping is by backslash (regexp.QuoteMeta), which is safe here in a way it
// is not in operator input: this output is generated, so it cannot carry the
// unbalanced backslash the input validator exists to reject.  What the
// nginx config needs on top -- the quote and the backslash escaped for the
// double-quoted map key -- is the renderer's (nginxconf's "rx" template
// func), applied to every mode alike: this is a regex for both engines and
// does not know what it is written inside.
func PatternRegex(p string) string {
	mode := PatternModeOf(p)
	if mode == ModeRegex {
		return p
	}
	q := regexp.QuoteMeta(PatternText(p))
	if mode == ModeExact {
		return "^" + q + "$"
	}
	if mode == ModeSubdomain {
		// The host itself or any subdomain of it, both ends anchored: a leading
		// label sequence must end in a dot, so example.com.attacker.com cannot
		// match.  (The admin-host allowlist matches this in Go, not nginx; this
		// keeps the rendered form correct should a host field ever use nginx.)
		return "^(?:.+\\.)?" + q + "$"
	}
	return q
}

// JA4PatternRegex is PatternRegex for a row of the JA4 tab: the expression
// nginx's fingerprint maps carry and the daemon holds a fingerprint against,
// both of them with regard to case.  A row that is a regular expression is
// held against the fingerprint from its first character on, and one that is
// the whole text as well; "contains" is the text anywhere in it.
func JA4PatternRegex(p string) string {
	if PatternModeOf(p) == ModeContains {
		return PatternRegex(p)
	}
	return "^" + PatternRegex(p)
}

// MakePatternWithMode: store this text under the given reading.  Idempotent,
// so a UI that cycles the modes does not stack markers.
func MakePatternWithMode(text string, mode PatternMode) string {
	text = PatternText(text)
	switch mode {
	case ModeContains:
		return ContainsMarker + text
	case ModeExact:
		return ExactMarker + text
	case ModeSubdomain:
		return SubdomainMarker + text
	}
	return text
}

// NormalizePattern: at most one marker.  The settings form puts the marker
// back at submit time, so an operator who also typed it into the box -- the
// obvious thing after reading "exact:Bot" in config.yml -- stored it twice,
// and "exact:exact:Bot" is an exact match for the literal text "exact:Bot".
// Observed in production as an allowlist rule that rescued nothing while the
// config read correctly at a glance.  The first marker is the reading; any
// marker repeated after it is dropped.
func NormalizePattern(p string) string {
	mode := PatternModeOf(p)
	if mode == ModeRegex {
		return p
	}
	text := p
	for PatternModeOf(text) != ModeRegex {
		text = PatternText(text)
	}
	// A marker with nothing after it is no pattern.  Kept, "exact:" would be an
	// exact match for the empty string -- on the allowlist, a row that rescues
	// every request sent without a User-Agent.
	if text == "" {
		return ""
	}
	return MakePatternWithMode(text, mode)
}
