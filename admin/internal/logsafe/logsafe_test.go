package logsafe

import (
	"fmt"
	"testing"
	"unsafe"
)

func TestString(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":            "203.0.113.9",
		"/x\nadmin IP denied: y": `/x\nadmin IP denied: y`,
		"a\r\nb":                 `a\r\nb`,
		"tab\there":              `tab\there`,
		"esc\x1b[31m":            `esc\x1b[31m`,
		"del\x7f":                `del\x7f`,
		"日本語 and a \n newline":   `日本語 and a \n newline`,
	} {
		if got := String(in); got != want {
			t.Errorf("String(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStrings(t *testing.T) {
	got := Strings([]string{"a", "b\nc"})
	if len(got) != 2 || got[0] != "a" || got[1] != `b\nc` {
		t.Fatalf("Strings: %q", got)
	}
	if got := Strings(nil); len(got) != 0 {
		t.Fatalf("Strings(nil): %q", got)
	}
}

// TestStringEveryControl walks the whole ASCII range, so a pair missing from
// escaper's table, or a typo in one, shows up as the byte it lets through.
func TestStringEveryControl(t *testing.T) {
	for c := 0; c < 0x80; c++ {
		in := string(rune(c))
		want := in
		switch {
		case c == '\n':
			want = `\n`
		case c == '\r':
			want = `\r`
		case c == '\t':
			want = `\t`
		case c < 0x20 || c == 0x7f:
			want = fmt.Sprintf(`\x%02x`, c)
		}
		if got := String(in); got != want {
			t.Errorf("String(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestStringLeavesTheRestAlone: the escape is per byte, and only the control
// bytes change.  Bytes that are not valid UTF-8 pass through as they came,
// and a value with nothing to escape is returned itself, not a copy.
func TestStringLeavesTheRestAlone(t *testing.T) {
	if got, want := String("\xff/x\n"), "\xff/x\\n"; got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
	clean := "203.0.113.9 example.com /path?q=1 日本語"
	got := String(clean)
	if got != clean {
		t.Fatalf("String(%q) = %q", clean, got)
	}
	if unsafe.StringData(got) != unsafe.StringData(clean) {
		t.Error("String copied a value that had nothing to escape")
	}
}

// TestCut: at most n bytes, never half a character; what is not UTF-8 is cut
// where it stands, not eaten up to the last byte that could begin one.
func TestCut(t *testing.T) {
	for _, c := range []struct {
		s    string
		n    int
		want string
	}{
		{"abc", 5, "abc"},
		{"abc", 3, "abc"},
		{"abcdef", 3, "abc"},
		{"あいう", 9, "あいう"},
		{"あいう", 8, "あい"},
		{"あいう", 7, "あい"},
		{"あいう", 6, "あい"},
		{"あいう", 2, ""},
		{"a😀b", 4, "a"},
		{"a😀b", 5, "a😀"},
		{"é" + "x", 1, ""},
		{"abc", 0, ""},
		{"", 0, ""},
		{"\x83\x83\x83\x83\x83\x83\x83\x83", 6, "\x83\x83\x83\x83\x83\x83"},
	} {
		if got := Cut(c.s, c.n); got != c.want {
			t.Errorf("Cut(%q, %d) = %q, want %q", c.s, c.n, got, c.want)
		}
	}
}
