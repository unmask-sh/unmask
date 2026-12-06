package nginxconf

import (
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The patterns unmask ships are run by nginx against what the visitor sends
// -- the URL, the User-Agent -- exactly as an operator's own are, so they are
// held to the rule the settings page holds an operator to
// (settings.CheckRegex): no repetition over a group that itself repeats in a
// way the subject can satisfy in more than one way.  The sql-injection
// honeypot group shipped nine such patterns, and one request made for them
// held an nginx worker until its regex engine gave up.
//
// A pattern Go's regexp cannot parse (a lookahead, which nginx's engine
// reads) is outside what the check can see and is skipped.
func TestShippedPatternsPassTheOperatorCheck(t *testing.T) {
	n := 0
	check := func(where, p string) {
		t.Helper()
		if _, err := regexp.Compile(p); err != nil {
			return
		}
		n++
		if err := settings.CheckRegex(p); err != nil {
			t.Errorf("%s: %q: %v", where, p, err)
		}
	}
	for _, g := range HoneypotPresetGroups {
		for _, p := range g.Patterns {
			check("honeypot preset "+g.ID, p)
		}
	}
	for _, g := range BypassPathPresetGroups {
		for _, r := range g.Rules {
			check("bypass-path preset "+g.ID, r.Pattern)
		}
	}
	for _, g := range ProtectedPathPresetGroups {
		for _, r := range g.Rules {
			check("protected-path preset "+g.ID, r.Pattern)
		}
	}
	for _, g := range ChallengeTargetGroups {
		for _, p := range g.Patterns {
			check("challenge-target preset "+g.ID, p)
		}
	}
	for _, g := range JA4VerdictGroups {
		for _, r := range g.Rules {
			check("JA4 preset "+g.ID, r.Pattern)
		}
	}
	if n < 50 {
		t.Errorf("only %d shipped patterns were checked; the preset lists moved", n)
	}
}

// openRepeatMax is the largest count, {n,m}, a repetition may carry and
// still be bounded for the rule below.
const openRepeatMax = 256

// wideAtom: a single character that can be nearly anything -- ".", a negated
// class, a class of more than a hundred code points.  A digit or a word
// character is not: a run of those ends where the next name begins.
func wideAtom(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpCharClass:
		n := 0
		for i := 0; i+1 < len(re.Rune); i += 2 {
			n += int(re.Rune[i+1]-re.Rune[i]) + 1
		}
		return n > 100
	case syntax.OpCapture:
		return wideAtom(re.Sub[0])
	}
	return false
}

// wideOpenRepeats counts the repetitions without an upper bound (*, +, {n,},
// or a count past openRepeatMax) over a wideAtom that something has to match
// after.  One at the very end of the pattern is not counted: nothing can
// fail behind it.  (A repetition over a group is the nested shape, which
// settings.CheckRegex reads.)
func wideOpenRepeats(re *syntax.Regexp, last bool) int {
	n := 0
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		open := re.Op != syntax.OpRepeat || re.Max < 0 || re.Max > openRepeatMax
		if open && !last && wideAtom(re.Sub[0]) {
			n++
		}
		last = false // what repeats is followed by itself
	}
	for i, sub := range re.Sub {
		subLast := last
		if re.Op == syntax.OpConcat {
			subLast = last && i == len(re.Sub)-1
		}
		n += wideOpenRepeats(sub, subLast)
	}
	return n
}

// anchoredAtStart: the pattern can only match from the start of the subject.
func anchoredAtStart(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText, syntax.OpBeginLine:
		return true
	case syntax.OpConcat:
		return len(re.Sub) > 0 && anchoredAtStart(re.Sub[0])
	case syntax.OpCapture:
		return anchoredAtStart(re.Sub[0])
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if !anchoredAtStart(sub) {
				return false
			}
		}
		return len(re.Sub) > 0
	}
	return false
}

// leavesWideRepetitionOpen is the rule: a pattern nginx runs against what a
// client wrote has no open repetition over a wide character in its middle --
// or exactly one, when the pattern is anchored at its start.  Unanchored,
// the pattern is tried at every position of the subject, and each try runs
// such a repetition to the end of the subject before it fails; two of them
// behind an anchor do the same to each other.  With a bound ({0,64}) each
// try costs the bound at most.  ok is false for a pattern Go's parser does
// not read (a lookahead), which is outside what the rule can see.
func leavesWideRepetitionOpen(p string) (bad, ok bool) {
	tree, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return false, false
	}
	n := wideOpenRepeats(tree, true)
	if anchoredAtStart(tree) {
		return n > 1, true
	}
	return n > 0, true
}

// The rule itself, on the shapes it was written for.
func TestWideRepetitionRule(t *testing.T) {
	for p, want := range map[string]bool{
		`Version/[0-9][0-9.]* .*Safari/`:              true,  // tried at every position, each try to the end
		`Version/[0-9][0-9.]* .{0,200}Safari/`:        false, // bounded
		`^s:.*Version/1[01]\.[0-9.]* .*Safari/`:       true,  // two behind the anchor
		`^s:.*Version/1[01]\.[0-9.]* .{0,200}Safari/`: false, // one behind the anchor
		`^/[^/]*sitemap[^/]*\.xml$`:                   true,
		`^/[^/]{0,64}sitemap[^/]{0,64}\.xml$`:         false,
		`/wp-content/themes/.*\.php`:                  true,
		`Notification(Service)?Extension/.*CFNetwork`: true,
		`^/static/.*\.(?:css|js)$`:                    false, // one, anchored
		`(?:^|; )_bv=([^;]+)`:                         false, // at the end: nothing fails behind it
		`Chrome/[0-9]+\.`:                             false, // a run of digits ends by itself
		`^t13d[0-9]+h[12]_8daaf6152771_`:              false,
		`bot.{0,300}crawler`:                          true, // a count past the bound is the open case
	} {
		bad, ok := leavesWideRepetitionOpen(p)
		if !ok {
			t.Errorf("%q: not parsed", p)
		} else if bad != want {
			t.Errorf("%q: open wide repetition = %v, want %v", p, bad, want)
		}
	}
}

// templateRegexes lists the regular expressions written out in the nginx
// templates -- the rows of a map, the operand of an `if` or a `location` --
// leaving out the ones a template action fills in (those come from the
// lists, which the test reads directly).
func templateRegexes(t *testing.T) map[string]string {
	t.Helper()
	quoted := regexp.MustCompile(`"~\*?((?:[^"\\]|\\.)+)"`)
	bare := regexp.MustCompile(`(?:^|\s)~\*?\s*([^\s"{;*][^\s"{;]*)`)
	out := map[string]string{}
	ents, err := templatesFS.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := templatesFS.ReadFile("templates/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		for i, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "#") {
				continue
			}
			ms := quoted.FindAllStringSubmatch(ln, -1)
			if len(ms) == 0 {
				ms = bare.FindAllStringSubmatch(ln, -1)
			}
			for _, m := range ms {
				if strings.Contains(m[1], "{{") {
					continue
				}
				out[e.Name()+":"+strconv.Itoa(i+1)] = m[1]
			}
		}
	}
	return out
}

// Every pattern unmask ships for nginx to run against what a client wrote --
// the ones written out in the templates, the presets, the crawler list as
// the User-Agent maps read it -- keeps to the rule above.  Three User-Agent
// rows and a honeypot row did not: Go's engine, which the unit tests run,
// reads them in time linear in the subject whatever their shape, so nothing
// here noticed.
func TestShippedPatternsLeaveNoWideRepetitionOpen(t *testing.T) {
	checked := 0
	check := func(where, p string) {
		t.Helper()
		bad, ok := leavesWideRepetitionOpen(p)
		if !ok {
			return
		}
		checked++
		if bad {
			t.Errorf("%s: %q leaves a repetition over any character open in its middle: bound it ({0,64}), or anchor the pattern and keep one", where, p)
		}
	}

	inTemplates := templateRegexes(t)
	if len(inTemplates) < 30 {
		t.Errorf("only %d regular expressions found in the templates; the reader went blind", len(inTemplates))
	}
	for where, p := range inTemplates {
		check("template "+where, p)
	}

	for _, g := range HoneypotPresetGroups {
		for _, p := range g.Patterns {
			check("honeypot preset "+g.ID, settings.PatternRegex(p))
		}
	}
	for _, g := range BypassPathPresetGroups {
		for _, r := range g.Rules {
			check("bypass-path preset "+g.ID, settings.PatternRegex(r.Pattern))
		}
	}
	for _, g := range ProtectedPathPresetGroups {
		for _, r := range g.Rules {
			check("protected-path preset "+g.ID, settings.PatternRegex(r.Pattern))
		}
	}
	for _, g := range ChallengeTargetGroups {
		for _, p := range g.Patterns {
			check("challenge-target preset "+g.ID, settings.PatternRegex(p))
		}
	}
	for _, g := range JA4VerdictGroups {
		for _, r := range g.Rules {
			check("JA4 preset "+g.ID, settings.PatternRegex(r.Pattern))
		}
	}
	crawlers := 0
	for cat, ents := range classify.UpstreamRescueList() {
		for _, e := range ents {
			crawlers++
			check("crawler list ("+cat+") "+e.Pattern, settings.PatternRegex(classify.MatchExpr(e.Pattern)))
		}
	}
	if crawlers < 300 {
		t.Errorf("only %d crawler patterns were read; the list did not load", crawlers)
	}
	if checked < 400 {
		t.Errorf("only %d shipped patterns were checked", checked)
	}
}
