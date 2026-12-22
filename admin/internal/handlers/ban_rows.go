package handlers

import (
	"net/netip"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// banRows finds the row of the ban list an address on a page falls under: the
// one that names the address, else the narrowest prefix that holds it -- the
// /64 a ban on an IPv6 client is on.  Rows on a fingerprint alone name no
// address and are not in it.
type banRows struct {
	byIP map[string]ban.Entry
	nets []banNet
}

type banNet struct {
	prefix netip.Prefix
	row    ban.Entry
}

// newBanRows indexes the ban list (ban.Manager.Snapshot).
func newBanRows(rows []ban.Entry) banRows {
	b := banRows{byIP: map[string]ban.Entry{}}
	for _, e := range rows {
		if e.IP == "" {
			continue
		}
		if _, dup := b.byIP[e.IP]; !dup {
			b.byIP[e.IP] = e
		}
		if p, err := netip.ParsePrefix(e.IP); err == nil {
			b.nets = append(b.nets, banNet{p, e})
		}
	}
	return b
}

func (b banRows) of(ip string) (row ban.Entry, found bool) {
	if e, ok := b.byIP[ip]; ok {
		return e, true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return row, false
	}
	bits := -1
	for _, n := range b.nets {
		if n.prefix.Bits() > bits && n.prefix.Contains(a) {
			row, bits = n.row, n.prefix.Bits()
		}
	}
	return row, bits >= 0
}
