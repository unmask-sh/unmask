package nginxconf

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// IPBypassMatcher tests whether an IP is allowlisted: the enabled bypass-IP
// presets (= Googlebot / Bingbot / GPTBot official ranges, internal LBs) plus
// the operator's enabled bypass_ips rows.
//
// The render hands this allowlist to nginx ($is_bypass_ip: the module's
// run-time bypass-ip.txt, else the static geo in http.inc), but the daemon's
// own checks (the ban guards, the pass budget, crawler verification) need to
// test it in Go.  Centralising it here keeps every caller CIDR- and
// preset-aware so a trusted crawler is never challenged or banned.
type IPBypassMatcher struct {
	nets []*net.IPNet
	ips  map[string]bool
}

// NewIPBypassMatcher precompiles the BAN-guard bypass ranges once (= the trusted
// set: presets + bypass_ips, NOT stats_exclude).  It is cheap relative to regex
// compilation, but callers on hot paths should still cache it alongside their
// other per-settings matchers.  For the CHALLENGE bypass (which also exempts
// stats_exclude IPs, mirroring native's $is_bypass_ip) use
// NewChallengeBypassMatcher instead.
func NewIPBypassMatcher(n settings.Nginx) *IPBypassMatcher {
	nets, ips := parseBypassRanges(BypassIPCIDRs(n))
	return &IPBypassMatcher{nets: nets, ips: ips}
}

// NewChallengeBypassMatcher precompiles the CHALLENGE bypass ranges (the ban-guard
// set PLUS stats_exclude), so the daemon's checks exempt exactly the IPs
// native's $is_bypass_ip does from the challenge.
func NewChallengeBypassMatcher(n settings.Nginx) *IPBypassMatcher {
	nets, ips := parseBypassRanges(ChallengeBypassIPCIDRs(n))
	return &IPBypassMatcher{nets: nets, ips: ips}
}

// NewRestingListMatcher precompiles the ranges of the published lists that rest
// for a crawler the operator stopped (bypass_lists.go).  They pass nobody.  But
// the vendor's other crawlers come from the same addresses and go on passing by
// their names, and what the daemon bans by itself, or takes from a feed, stays
// off them as it did while the list was on.  So it does where a search engine
// was stopped (ListStops.Spared).  An address of any other list whose crawlers
// are all stopped is like the next.
func NewRestingListMatcher(n settings.Nginx) *IPBypassMatcher {
	var spared []string
	for _, st := range BypassListStops(n) {
		if st.Rests && st.Spared {
			spared = append(spared, st.ID)
		}
	}
	nets, ips := parseBypassRanges(FlattenBypassPresets(spared))
	return &IPBypassMatcher{nets: nets, ips: ips}
}

// And returns the matcher of m's addresses and o's together.
func (m *IPBypassMatcher) And(o *IPBypassMatcher) *IPBypassMatcher {
	if o.Empty() {
		return m
	}
	out := &IPBypassMatcher{nets: slices.Concat(m.nets, o.nets), ips: maps.Clone(o.ips)}
	maps.Copy(out.ips, m.ips)
	return out
}

// Match reports whether ip is allowlisted.  An empty or unparseable ip is never
// a match (= ja4_only feed entries and garbage both fall through).  A prefix
// ("2001:db8:1:2::/64", an address-wide ban's key) matches when it overlaps
// any allowlisted range or address (Overlaps): a ban on it would take the
// allowlisted addresses with it, since the module reads the ban list before
// the bypass.
func (m *IPBypassMatcher) Match(ip string) bool {
	if m == nil || ip == "" {
		return false
	}
	if strings.IndexByte(ip, '/') >= 0 {
		p, err := netip.ParsePrefix(strings.TrimSpace(ip))
		if err != nil {
			return false
		}
		return m.Overlaps(p)
	}
	pip := net.ParseIP(ip)
	if pip == nil {
		return false
	}
	if m.ips[pip.String()] {
		return true
	}
	for _, nw := range m.nets {
		if nw.Contains(pip) {
			return true
		}
	}
	return false
}

// Overlaps reports whether p shares an address with any allowlisted range or
// address: a range inside p, p inside a range, or an allowlisted address in p.
func (m *IPBypassMatcher) Overlaps(p netip.Prefix) bool {
	if m == nil || !p.IsValid() {
		return false
	}
	p = unmapPrefix(p)
	for _, nw := range m.nets {
		q, err := netip.ParsePrefix(nw.String())
		if err != nil {
			continue
		}
		if p.Overlaps(unmapPrefix(q)) {
			return true
		}
	}
	for ip := range m.ips {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// unmapPrefix turns a v4-mapped prefix ("::ffff:198.51.100.0/120") into the
// IPv4 one it spells, so it compares with the IPv4 ranges; others are only
// masked.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// Empty reports whether the matcher holds no ranges (= bypass disabled).
func (m *IPBypassMatcher) Empty() bool {
	return m == nil || (len(m.nets) == 0 && len(m.ips) == 0)
}

// BypassIPCIDRs is the BAN-guard / trusted allowlist: the enabled bypass presets
// expanded to CIDRs plus the enabled bypass_ips rows (disabled rows skipped).  It
// backs the honeypot/manual auto-ban whitelist and the community-bans guard, so a
// trusted crawler (Googlebot / Bingbot / GPTBot) or an operator bypass IP is
// never auto-banned (CLAUDE.md #4).  It deliberately does NOT include
// stats_exclude_ips: stats exclusion is a dashboard filter, not a ban-policy
// grant -- no RELEASED version ever exempted those from bans (an unreleased
// interim commit briefly did), and folding the
// private-networks preset in here would make the whole RFC1918 space unbannable.
// The CHALLENGE bypass, which DOES mirror native's stats-exclude exemption, is
// ChallengeBypassIPCIDRs.
func BypassIPCIDRs(n settings.Nginx) []string {
	out := FlattenBypassPresets(EffectiveBypassIPPresets(n))
	for i, ip := range n.BypassIPs {
		if i < len(n.BypassIPsDisabled) && n.BypassIPsDisabled[i] {
			continue
		}
		if ip = strings.TrimSpace(ip); ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

// ChallengeBypassIPCIDRs is the CHALLENGE bypass set: BypassIPCIDRs plus the
// stats_exclude list.  The native render folds all of these into `geo
// $is_bypass_ip`, so the daemon's checks of the same question read the same
// set -- else they derive "bypass IP" from a different set than nginx and
// disagree about the same request.  Unlike
// the ban guard, a monitoring probe legitimately wants BOTH stats exclusion and
// challenge bypass; it does not want to become unbannable, which is why the two
// sets differ.
func ChallengeBypassIPCIDRs(n settings.Nginx) []string {
	return append(BypassIPCIDRs(n), statsExcludeList(n)...)
}

func parseBypassRanges(cidrs []string) ([]*net.IPNet, map[string]bool) {
	nets := make([]*net.IPNet, 0, len(cidrs))
	ips := make(map[string]bool)
	for _, c := range cidrs {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		if strings.Contains(c, "/") {
			if _, nw, err := net.ParseCIDR(c); err == nil {
				nets = append(nets, nw)
			}
		} else if pip := net.ParseIP(c); pip != nil {
			ips[pip.String()] = true
		}
	}
	return nets, ips
}
