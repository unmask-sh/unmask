package dashboard

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestALongMessageIsCutBetweenCharacters: Firefox and Edge give a script's
// error in the visitor's language, and the JavaScript errors card shows 120
// bytes of it.  In Japanese two cuts of three fell inside a character, and the
// row ended in "\uFFFD…".
func TestALongMessageIsCutBetweenCharacters(t *testing.T) {
	for pad := 0; pad < 3; pad++ {
		in := strings.Repeat("x", pad) + strings.Repeat("値がありません", 20)
		got := truncate(in, 120)
		if !utf8.ValidString(got) || !strings.HasSuffix(got, "…") {
			t.Errorf("pad %d: %q", pad, got)
		}
		if n := len(got) - len("…"); n > 120 || n < 118 {
			t.Errorf("pad %d: %d bytes, want 118 to 120", pad, n)
		}
	}
	if got := truncate("短い", 120); got != "短い" {
		t.Errorf("a short text comes back as it is, got %q", got)
	}
}
