package handlers

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// A honeypot ban's reason is read months after the trip, often by someone
// deciding whether to lift it.  It has to say which rule fired -- an SQL
// injection probe and a WordPress scan are different decisions -- and which
// URL was probed, host first: on a multi-site install /cgi-bin/ exists on
// every vhost that has one, and a path alone cannot answer "which site is
// being scanned".
func TestHoneypotReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		trip HoneypotTrip
		want string
	}{
		{"rule, scheme, host and path", HoneypotTrip{"https", "www.example.com", "/cgi-bin/test?cmd=id", "CGI / Tomcat"}, "CGI / Tomcat: https://www.example.com/cgi-bin/test?cmd=id"},
		{"no scheme on a line from an older configuration", HoneypotTrip{"", "www.example.com", "/cgi-bin/test", "CGI / Tomcat"}, "CGI / Tomcat: www.example.com/cgi-bin/test"},
		{"no rule resolved still says what was hit", HoneypotTrip{"https", "www.example.com", "/cgi-bin/test", ""}, "hit https://www.example.com/cgi-bin/test"},
		{"no host: the path alone, with nothing to be absolute to", HoneypotTrip{"https", "", "/cgi-bin/test", "CGI / Tomcat"}, "CGI / Tomcat: /cgi-bin/test"},
		{"a scheme other than http(s) is not written", HoneypotTrip{"javascript", "www.example.com", "/x", "r"}, "r: www.example.com/x"},
		{"the scheme is normalised", HoneypotTrip{" HTTP ", "www.example.com", "/x", "r"}, "r: http://www.example.com/x"},
		{"no path still names the host", HoneypotTrip{"https", "www.example.com", "", "r"}, "honeypot on www.example.com"},
		{"neither", HoneypotTrip{}, "honeypot"},
		{"whitespace is not a value", HoneypotTrip{" ", "  ", "  ", " "}, "honeypot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := HoneypotReason(tc.trip); got != tc.want {
				t.Errorf("HoneypotReason(%+v) = %q, want %q", tc.trip, got, tc.want)
			}
		})
	}
	// Host, path and scheme are attacker-supplied, and a custom rule's title is
	// free text, so every part is bounded.  The reason column is VARCHAR(255);
	// a scanner that sends a kilobyte of path must not be able to decide how
	// much of the row survives the insert.
	long := "/cgi-bin/x?" + strings.Repeat("a", 400)
	got := HoneypotReason(HoneypotTrip{"https", strings.Repeat("h", 200), long, strings.Repeat("r", 100)})
	if n := utf8.RuneCountInString(got); n > reasonMaxLen {
		t.Errorf("reason is %d chars, past what the column holds: %q", n, got[:80])
	}
	// Each cut value ends in an ellipsis, inside its budget: the operator can
	// see that the title, the host or the path goes on, instead of reading a
	// path cut mid-way as the complete URL.
	if want := strings.Repeat("r", reasonRuleMax-1) + "…: https://" + strings.Repeat("h", reasonHostMax-1) + "…/cgi-bin/x?"; !strings.HasPrefix(got, want) {
		t.Errorf("the rule and the host do not survive a long path, marked as cut: %q", got[:120])
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("a cut path is not marked: %q", got[len(got)-40:])
	}
	// The path takes what the rule and the host leave: under a preset's name
	// and an ordinary host it keeps far more than under the longest title.
	short := HoneypotReason(HoneypotTrip{"https", "www.example.com", long, "WordPress"})
	if n := utf8.RuneCountInString(short); n != reasonMaxLen {
		t.Errorf("a long path under a short rule fills %d chars, want the whole %d", n, reasonMaxLen)
	}
	if !strings.HasPrefix(short, "WordPress: https://www.example.com/cgi-bin/x?"+strings.Repeat("a", 150)) {
		t.Errorf("the path under a short rule is cut early: %q", short[:80])
	}
	// A cut falls on a rune boundary: the title is the operator's text, and a
	// half character would make the row invalid UTF-8.
	jp := HoneypotReason(HoneypotTrip{"https", "www.example.com", "/x", strings.Repeat("罠", reasonRuleMax+8)})
	if !utf8.ValidString(jp) || !strings.HasPrefix(jp, strings.Repeat("罠", reasonRuleMax-1)+"…: https://") {
		t.Errorf("a multi-byte title is not cut on a rune boundary: %q", jp)
	}
	// A value that fits is left alone, ellipsis and all.
	if got := HoneypotReason(HoneypotTrip{"https", "www.example.com", "/x", strings.Repeat("r", reasonRuleMax)}); !strings.HasPrefix(got, strings.Repeat("r", reasonRuleMax)+": ") {
		t.Errorf("a title within the budget was cut: %q", got)
	}
}
