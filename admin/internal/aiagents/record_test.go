package aiagents

import (
	"fmt"
	"testing"
)

func TestHoursOfARow(t *testing.T) {
	for in, want := range map[string]string{
		"13:2 15:1":              "[{13 2} {15 1}]",
		"":                       "[]",
		"24:1 -1:2 x:1 3 4: 5:0": "[]",
		"0:7":                    "[{0 7}]",
	} {
		if got := fmt.Sprint(ParseHours(in)); got != want {
			t.Errorf("ParseHours(%q) = %s, want %s", in, got, want)
		}
	}
	var hs []HourReads
	for h := 23; h >= 0; h-- {
		hs = AddHour(hs, h, 1)
		hs = AddHour(hs, h, 123456788)
	}
	text := FormatHours(hs)
	back := ParseHours(text)
	if len(back) != 24 || back[0] != (HourReads{0, 123456789}) || back[23] != (HourReads{23, 123456789}) {
		t.Errorf("a full day came back as %v", back)
	}
	// unmask_ai_page_daily.hours takes a whole day of any page.
	if len(text) > 512 {
		t.Errorf("a full day takes %d characters, more than the column has", len(text))
	}
	if hs[0].Hour != 23 {
		t.Error("FormatHours put its argument in order")
	}
}
