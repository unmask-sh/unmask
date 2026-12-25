package handlers

import (
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// fillRangeGate marks the UA-filter rows of the names held to their vendor's
// published addresses (nginxconf/uagate.go): whose addresses, and whether
// the gate is in force for the row -- the name is passed, the standing policy
// is on, and the address data is loaded and fresh.  A crawler whose list rests
// because another crawler of it is stopped (nginxconf/bypass_lists.go) is held
// so too, and is marked so in place of the badge about its list.
func fillRangeGate(v *upstreamView, n settings.Nginx) {
	if v == nil {
		return
	}
	live := map[string]nginxconf.UARangeGate{}
	for _, g := range nginxconf.RangeGatedUA(n) {
		live[g.Pattern] = g
	}
	for gi := range v.Groups {
		for ri := range v.Groups[gi].Rows {
			row := &v.Groups[gi].Rows[ri]
			g, held := live[row.Pattern]
			if !held {
				known := nginxconf.RangeGateFor(row.Pattern)
				if known == nil {
					continue
				}
				g = *known
			}
			row.GateVendor, row.GateActive = g.Vendor, held
			row.RangeBacked = row.RangeBacked && !held
		}
	}
}
