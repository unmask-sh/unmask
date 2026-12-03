package handlers

import (
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// fillRangeGate marks the UA-filter rows of the names held to their vendor's
// published addresses (nginxconf/uagate.go): whose addresses, and whether
// the gate is in force for the row -- the name is passed, the standing policy
// is on, and the address data is loaded and fresh.
func fillRangeGate(v *upstreamView, n settings.Nginx) {
	if v == nil {
		return
	}
	live := map[string]bool{}
	for _, g := range nginxconf.RangeGatedUA(n) {
		live[g.Pattern] = true
	}
	for gi := range v.Groups {
		for ri := range v.Groups[gi].Rows {
			row := &v.Groups[gi].Rows[ri]
			g := nginxconf.RangeGateFor(row.Pattern)
			if g == nil {
				continue
			}
			row.GateVendor = g.Vendor
			row.GateActive = live[row.Pattern]
		}
	}
}
