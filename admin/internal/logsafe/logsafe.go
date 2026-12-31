// Package logsafe makes request-derived values safe to put in a log line.
//
// The daemon logs the path, the Host, the client address, a vendor's name
// and a few other values that came in over the wire or out of a database,
// and log.Printf writes them as-is.  A newline in one of those does not stay
// inside the message: it ends the line, and what follows is a new line that
// looks exactly like one the daemon wrote.  r.URL.Path is already
// percent-decoded by the time a handler sees it, so "%0aadmin IP denied:
// ip=..." is all it takes to write a plausible entry that never happened --
// which is worth something to whoever wants an operator reading the log to
// reach the wrong conclusion.
//
// The escapes are the Go source ones so a forged line is visible as text
// rather than silently dropped, and the value stays readable: an operator
// grepping for a path still finds it.  Other C0 controls go the same way,
// since a bare escape sequence in a terminal is its own small surprise.
//
// handlers.LogSafe and LogSafeAll are these, kept under their old names for
// the callers that have them; the packages below handlers (ban) use this
// one.
package logsafe

import (
	"strings"
	"unicode/utf8"
)

// escaper holds each control character and its escape as a literal pair.
// They are spelled out rather than built in a loop because CodeQL's
// go/log-injection query counts a strings.Replacer as a sanitizer only when
// it can read "\n" or "\r" among the strings the replacer was made with;
// one it cannot read leaves every log line downstream of it flagged.
var escaper = strings.NewReplacer(
	"\n", `\n`, "\r", `\r`, "\t", `\t`,
	"\x00", `\x00`, "\x01", `\x01`, "\x02", `\x02`, "\x03", `\x03`,
	"\x04", `\x04`, "\x05", `\x05`, "\x06", `\x06`, "\x07", `\x07`,
	"\x08", `\x08`, "\x0b", `\x0b`, "\x0c", `\x0c`, "\x0e", `\x0e`,
	"\x0f", `\x0f`, "\x10", `\x10`, "\x11", `\x11`, "\x12", `\x12`,
	"\x13", `\x13`, "\x14", `\x14`, "\x15", `\x15`, "\x16", `\x16`,
	"\x17", `\x17`, "\x18", `\x18`, "\x19", `\x19`, "\x1a", `\x1a`,
	"\x1b", `\x1b`, "\x1c", `\x1c`, "\x1d", `\x1d`, "\x1e", `\x1e`,
	"\x1f", `\x1f`, "\x7f", `\x7f`,
)

// String returns s with every control character escaped.  A string with
// none comes back as it is, without a copy.
func String(s string) string {
	return escaper.Replace(s)
}

// Strings applies String across a slice, for the %v of a host / allowlist.
func Strings(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = String(s)
	}
	return out
}

// Cut returns the first n bytes of s at most, ending between two characters:
// half of one is shown as "\uFFFD".  A browser's error message in its own
// language, a User-Agent or a path may have one at the cut.  Bytes that are
// not UTF-8 are cut where they stand.
func Cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for end := n; end >= 0 && end > n-utf8.UTFMax; end-- {
		if utf8.RuneStart(s[end]) {
			return s[:end]
		}
	}
	return s[:n]
}
