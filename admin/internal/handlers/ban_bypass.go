package handlers

import (
	"net/netip"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/relay"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The ban guard's allowlist (nginxconf.NewIPBypassMatcher: the crawler
// ranges and the operator's bypass addresses) was built anew for every ban
// it vetted -- some 4,700 ranges parsed, about 6 ms, on the access log's
// worker for every honeypot hit, so a client hammering a trap kept the
// worker busy until the socket dropped lines.  It is kept now for one
// published settings snapshot (a save swaps the pointer), one load of the
// crawler ranges (nginxconf.IPRangeGeneration) and banBypassMaxAge at most,
// as the automatic presets also depend on how old the ranges are.
var (
	banBypassMu    sync.Mutex
	banBypassSnap  *settings.Settings
	banBypassGen   uint64
	banBypassBuilt time.Time
	banBypassM     *nginxconf.IPBypassMatcher
	banSparedM     *nginxconf.IPBypassMatcher
)

const banBypassMaxAge = 10 * time.Minute

// BanBypassMatch: whether ip is on the ban guard's allowlist (the ban
// manager's whitelist).
func (h *Handler) BanBypassMatch(ip string) bool {
	m, _ := h.banMatchers()
	return m.Match(ip)
}

// BanSpared: whether ip is an address a crawler's vendor publishes on a list
// that rests (nginxconf.NewRestingListMatcher), which the daemon's own bans
// keep off and an operator's does not.
func (h *Handler) BanSpared(ip string) bool {
	_, m := h.banMatchers()
	return m.Match(ip)
}

func (h *Handler) banMatchers() (bypass, spared *nginxconf.IPBypassMatcher) {
	snap := h.cfg()
	gen := nginxconf.IPRangeGeneration()
	banBypassMu.Lock()
	defer banBypassMu.Unlock()
	if banBypassM == nil || banBypassSnap != snap || banBypassGen != gen || time.Since(banBypassBuilt) > banBypassMaxAge {
		banBypassM, banSparedM = nginxconf.NewIPBypassMatcher(snap.Nginx), nginxconf.NewRestingListMatcher(snap.Nginx)
		banBypassSnap, banBypassGen, banBypassBuilt = snap, gen, time.Now()
	}
	return banBypassM, banSparedM
}

// banNet64 is the /64 a BAN button beside ip bans, and "" for an address that
// is banned by itself: an IPv4 address, and an IPv6 one that is no single
// visitor's -- a relay's exit, a CDN's, the proxy's side, whatever an
// automatic ban keeps off (ban.Manager.AutoBanRefused).  The /64 of a relay's
// exit is everybody the relay sends out in that town.  The pages tell the
// dialog (data-net64), and AdminHuntAction reads the form by it.
func (h *Handler) banNet64(ip string) string {
	net64 := ban.Net64(ip)
	if net64 == "" || h.BanMgr.AutoBanRefused(ip, "") != "" {
		return ""
	}
	return net64
}

// BanSharedExit: the relay ip is a shared exit of -- iCloud Private Relay, a
// secure web gateway: the relay list, while it is in use (relay.Active) --
// for the ban manager, which places no automatic ban on such an address
// (ban.Manager.SetSharedExit).  Everyone the relay sends out through the
// address shares it: one visitor's request to a trap banned them all.
func (h *Handler) BanSharedExit(ip string) (string, bool) {
	t := relay.Active()
	if t == nil {
		return "", false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	hit, ok := t.Lookup(a)
	if !ok {
		return "", false
	}
	return relay.Name(hit.Relay), true
}
