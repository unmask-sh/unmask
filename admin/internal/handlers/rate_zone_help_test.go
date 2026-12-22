package handlers

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
)

// The help of the zones table is what an operator goes by: a zone adds a
// limit, it does not take the default's place.  It said the first match wins
// and the default applies where nothing matches, so an API given more room
// than the default stayed at the default.
func TestTheZonesHelpSaysThatEveryLimitCounts(t *testing.T) {
	for lang, want := range map[string]string{
		"en": "a zone cannot give its paths more room than the default",
		"ja": "zone を足しても default より緩くはなりません",
	} {
		help := i18n.T(i18n.Lang(lang), "settings.rate_limit.zones_help")
		if !strings.Contains(help, want) {
			t.Errorf("%s: the help of the zones does not say %q", lang, want)
		}
		for _, old := range []string{"first match", "最初に一致した zone"} {
			if strings.Contains(help, old) {
				t.Errorf("%s: the help still says %q", lang, old)
			}
		}
	}
}
