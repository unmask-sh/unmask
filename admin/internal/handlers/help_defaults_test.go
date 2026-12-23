package handlers

import (
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/assets"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The help texts state the default an unset field takes, by name or by
// figure.  Five of them stated an earlier one: the default had moved and the
// text beside the field had not.
func TestHelpNamesTheDefaultTheCodeTakes(t *testing.T) {
	var g settings.GlobalConfig
	named := `(?:Default|既定は)\s*<(?:code|strong)>([a-z_]+)</`
	for _, c := range []struct{ key, re, want string }{
		{"settings.ua.stale_action_help", named, g.StaleBrowserResolvedAction()},
		{"settings.ua.header_action_help", named, g.HeaderIntegrityResolvedAction()},
		{"settings.ua.uatls_action_help", named, g.UATLSResolvedAction()},
		{"settings.ua.stale_lag_help", `\((?:既定|default) (\d+)\)`, strconv.Itoa(g.StaleBrowserLagN())},
		{"settings.ua.stale_help_long", `(?:既定の|default) (\d+)`, strconv.Itoa(g.StaleBrowserLagN())},
		{"settings.roaming.mode_help", `(?:rebind 回数</strong>\(既定|allowed per hour \(default) (\d+)\)`, strconv.Itoa(settings.RebindConfig{}.MaxRebindsPerHourResolved())},
	} {
		for _, lang := range []i18n.Lang{i18n.LangJA, i18n.LangEN} {
			m := regexp.MustCompile(c.re).FindStringSubmatch(i18n.T(lang, c.key))
			if m == nil {
				t.Errorf("%s (%s) names no default", c.key, lang)
			} else if m[1] != c.want {
				t.Errorf("%s (%s) says %s, an unset field takes %s", c.key, lang, m[1], c.want)
			}
		}
	}

	// The last line of the "?" beside the stale-browser action.
	page, err := fs.ReadFile(assets.Templates, "templates/settings.html")
	if err != nil {
		t.Fatal(err)
	}
	_, help, _ := strings.Cut(string(page), `id="ua-stale-help"`)
	help, _, _ = strings.Cut(help, "</script>")
	if want := `"settings.select.unset_logic_fixed" "` + g.StaleBrowserResolvedAction() + `"`; !strings.Contains(help, want) {
		t.Errorf("the stale-browser help does not say %s", want)
	}
}
