package handlers

import (
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// heldRow is one line of the dashboard's upgrade-review banner.
type heldRow struct {
	nginxconf.HeldPreset
	Text string
}

// heldRows: a preset goes by its label, as on its tab; what a setting of the
// operator's own does more is said in their language.
func heldRows(lang i18n.Lang, held []nginxconf.HeldPreset) []heldRow {
	rows := make([]heldRow, 0, len(held))
	for _, p := range held {
		row := heldRow{HeldPreset: p, Text: p.Label}
		if p.Own {
			names := slices.Clone(p.Names)
			if p.Category == "deny" { // the tabs it is set on
				for i, tab := range names {
					names[i] = i18n.T(lang, "settings.tab."+strings.ReplaceAll(tab, "-", "_"))
				}
			}
			row.Text = i18n.Tf(lang, "overview.upgrade_review.own."+p.ID, nameSome(lang, names))
		}
		rows = append(rows, row)
	}
	return rows
}

// nameSome is nginxconf.NameSome in the operator's language.
func nameSome(lang i18n.Lang, names []string) string {
	some, more := nginxconf.FirstNames(names)
	if more == 0 {
		return some
	}
	return i18n.Tf(lang, "overview.upgrade_review.more", some, more)
}

// denyWaitsKey is the subject of the note a settings tab shows while a deny that
// is set on it waits for the upgrade review; "" where none does.
func denyWaitsKey(tab string, s settings.Settings) string {
	if !slices.Contains(nginxconf.DenyWaiting(s), tab) {
		return ""
	}
	return "settings.deny_waits." + tab
}
