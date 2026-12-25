package settings

import "strings"

// A JA4 verdict's name is written as a quoted value of nginx's $ja4_verdict
// map, and nginx reads a `$` in a map value as a variable: a name ending in
// `$` -- what the hunt page made of a pattern anchored with `$` -- made
// nginx refuse the configuration ("invalid variable name"), and `$name`
// inside one would read another variable.  A quote or a backslash would end
// the value.

// ValidVerdictLabel: whether name can be a JA4 verdict's name -- not empty,
// none of `"` `\` `$` and no control character.
func ValidVerdictLabel(name string) bool {
	if name == "" || strings.ContainsAny(name, "\"\\$") {
		return false
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// Applied reports whether row i of Extra is one nginx is given: switched on,
// with a verdict that can name one and a pattern that can stand between the
// map's quotes and says something.  The render asks it, and so does what the
// daemon says of a fingerprint, which would otherwise name a row nginx does
// not know.
func (c JA4VerdictsConfig) Applied(i int) bool {
	if i < 0 || i >= len(c.Extra) || i < len(c.ExtraDisabled) && c.ExtraDisabled[i] {
		return false
	}
	r := c.Extra[i]
	return PatternText(r.Pattern) != "" && !strings.ContainsAny(r.Pattern, "\"\\\x00\r\n") && ValidVerdictLabel(r.Verdict)
}
