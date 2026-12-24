package i18n

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/unmask-sh/unmask/admin/assets"
)

// A value in the English catalog written in Japanese means an edit picked the
// wrong locale.  That is easy to do when a script decides "is this the JA
// copy?" from the value it is about to overwrite -- after the first pass both
// copies read as Japanese, so the second edit lands on whichever it sees
// first.  It happened twice while reworking the UA-filter copy, and it is
// invisible until someone views the admin in English.
//
// Kana and CJK punctuation are the tell.  Kanji alone would false-positive on
// an English string that legitimately quotes a Japanese term.
func TestEnglishCatalogHasNoJapaneseValues(t *testing.T) {
	en, ja := dict[LangEN], dict[LangJA]
	if len(en) == 0 || len(ja) == 0 {
		t.Fatal("catalogs are empty")
	}
	for key, val := range en {
		if !hasJapaneseScript(val) {
			continue
		}
		// Report only when the JA catalog holds the same text: that is the
		// signature of a value copied across locales, as opposed to English
		// copy that deliberately quotes something Japanese.
		if ja[key] == val {
			t.Errorf("en[%q] is identical to the Japanese value -- the locale was mixed up:\n  %.140s", key, val)
		}
	}
}

// The other shape of the same slip: each catalog holding the other one's
// text, so neither value is a copy and the test above passes.  The advisor's
// "Ask the model" setting sat like that for a month -- English on the
// Japanese page, Japanese on the English one.
func TestCatalogsNotSwapped(t *testing.T) {
	en, ja := dict[LangEN], dict[LangJA]
	for key, val := range en {
		if hasJapaneseScript(val) && !hasJapaneseScript(ja[key]) {
			t.Errorf("en[%q] is Japanese while ja[%q] is not -- the two look swapped:\n  en: %.100s\n  ja: %.100s", key, key, val, ja[key])
		}
	}
}

func hasJapaneseScript(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
		switch r {
		case '「', '」', '、', '。':
			return true
		}
	}
	return false
}

// A word written into a template instead of the catalog is in one language on
// both pages: the shared-ban page counted in Japanese units on the English
// one.  Comments may say what they like.
func TestTemplatesWriteNoJapaneseOfTheirOwn(t *testing.T) {
	// What is right as it stands: a language's own name, and the script that
	// picks one of two words by the page's language.
	own := []string{`>日本語</option>`, `>简体中文</option>`, `>繁體中文</option>`,
		`const ja = ['日','月','火','水','木','金','土'];`, `docLang.indexOf('ja') === 0 ?`}
	files, err := fs.Glob(assets.Templates, "templates/*.html")
	if err != nil || len(files) == 0 {
		t.Fatal(err, len(files))
	}
	blocks := regexp.MustCompile(`(?s)\{\{-?\s*/\*.*?\*/\s*-?\}\}|<!--.*?-->|/\*.*?\*/`)
	line := regexp.MustCompile(`(^|[\s;{}(,])//.*$`)
	for _, f := range files {
		b, err := fs.ReadFile(assets.Templates, f)
		if err != nil {
			t.Fatal(err)
		}
		text := blocks.ReplaceAllStringFunc(string(b), func(c string) string { return strings.Repeat("\n", strings.Count(c, "\n")) })
		japanese := func(s string) bool {
			return strings.ContainsFunc(s, func(r rune) bool { return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana) })
		}
		for i, l := range strings.Split(text, "\n") {
			if japanese(l) && japanese(line.ReplaceAllString(l, "$1")) &&
				!slices.ContainsFunc(own, func(o string) bool { return strings.Contains(l, o) }) {
				t.Errorf("%s:%d: %s", f, i+1, strings.TrimSpace(l))
			}
		}
	}
}
