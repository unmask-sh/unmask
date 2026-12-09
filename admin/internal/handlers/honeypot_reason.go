// What a honeypot ban's reason says: the rule that fired and the URL that
// tripped it, one spelling for every place a trap ban is written.

package handlers

import (
	"strings"
	"unicode/utf8"
)

// HoneypotTrip is what a honeypot ban's reason is written from: the rule that
// fired and the URL that tripped it, in the parts the two wires have.  Any
// part may be empty -- the scheme on an access-log line from a configuration
// that predates the field, or on a forward-auth check whose server sends no
// X-Original-Scheme; the rule when the settings changed between nginx's match
// and the daemon's -- and the reason says what it can.
type HoneypotTrip struct {
	Scheme, Host, URI, Rule string
}

// HoneypotReason writes the ban reason for a honeypot trip: which rule fired,
// and which URL -- scheme, host and path -- tripped it.
//
//	SQL injection signatures: https://www.example.com/x?id=1'+UNION+SELECT+1
//	hit https://www.example.com/cgi-bin/x    (no rule resolved)
//	honeypot on www.example.com              (no path: an older log line)
//
// The rule leads because it is the one part the operator cannot read off the
// URL, and the one an attacker does not supply.  The host comes before the
// path because on a multi-site install /cgi-bin/ exists on every vhost that
// has one, and "which site is being scanned" is usually the first question.
// Host and path are the request's own, attacker-supplied like the scheme
// header; all are bounded and none is interpreted.  One function for both
// wires, because a reason is what the operator reads months later and two
// spellings of the same event read as two different events.
//
// honeypotReason is the unexported spelling used inside this package; the
// exported one exists for the native wire, which builds the same reason from
// an access-log line in main.go.
func HoneypotReason(t HoneypotTrip) string { return honeypotReason(t) }

// The parts are budgeted to fit the reason column (VARCHAR(255) on both
// backends, counted in characters) under forward-auth's "auth_request: "
// prefix, rather than trimmed afterwards: the rule and the host are cut at
// their own limits first and the path takes what they leave (at least 103
// characters; some 190 under a preset's name), so a scanner sending a
// kilobyte of path cannot decide how much of the rule or the host survives
// the insert.  A cut value ends in an ellipsis, so a path cut mid-way does
// not read as a complete URL, and falls on a rune boundary: a custom rule's
// title is the operator's text.
//
// reasonRuleMax is also the title's limit on the honeypot tab
// (applyHoneypotForm, and the page as the operator types), so the cut here
// is for titles stored before that limit existed.  80 fits the titles this
// operator writes on the other rule lists (up to 66 so far).
const (
	reasonMaxLen    = 255
	reasonPrefixMax = 14 // len("auth_request: ")
	reasonRuleMax   = 80
	reasonSchemeMax = 8 // len("https://")
	reasonHostMax   = 48
)

func honeypotReason(t HoneypotTrip) string {
	host := cutRunes(strings.TrimSpace(t.Host), reasonHostMax)
	rule := cutRunes(strings.TrimSpace(t.Rule), reasonRuleMax)
	lead := utf8.RuneCountInString(rule) + 2 // "<rule>: "
	if rule == "" {
		lead = 4 // "hit "
	}
	uri := cutRunes(strings.TrimSpace(t.URI), reasonMaxLen-reasonPrefixMax-lead-reasonSchemeMax-utf8.RuneCountInString(host))
	if uri == "" {
		// Nothing to name.  "honeypot" alone is what the column said before a
		// trip carried its URL, and it stays truthful when one does not.
		if host == "" {
			return "honeypot"
		}
		return "honeypot on " + host
	}
	url := host + uri
	if host != "" {
		// Only http and https are schemes here -- the header is
		// request-supplied on a forward-auth check -- and a host-less path has
		// nothing to be absolute to.
		switch scheme := strings.ToLower(strings.TrimSpace(t.Scheme)); scheme {
		case "http", "https":
			url = scheme + "://" + url
		}
	}
	if rule == "" {
		return "hit " + url
	}
	return rule + ": " + url
}

// cutRunes returns s, or its first n-1 runes and an ellipsis when it is longer
// than n runes -- within the budget, and never splitting a multi-byte
// character.
func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for pos := range s {
		if i == n-1 {
			return s[:pos] + "…"
		}
		i++
	}
	return s
}
