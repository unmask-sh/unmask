package handlers

import "testing"

// The window is one of the page's four choices; anything else is the
// default.  Each window is a list the daemon computes and keeps, so a
// request does not get to name its own.
func TestAdvisorWindowIsOneOfThePagesChoices(t *testing.T) {
	cases := map[string]int{
		"6": 6, "24": 24, "72": 72, "168": 168, " 72 ": 72,
		"": 24, "1": 24, "7": 24, "25": 24, "336": 24, "-6": 24, "abc": 24, "6h": 24,
	}
	for in, want := range cases {
		if got := advisorWindow(in); got != want {
			t.Errorf("advisorWindow(%q) = %d, want %d", in, got, want)
		}
	}
}
