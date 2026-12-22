package ban

import (
	"log"
	"net/netip"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/logsafe"
)

// An automatic ban is meant for one visitor.  Behind a load balancer or a
// proxy whose word for the visitor nginx does not take (no set_real_ip_from
// for it) every visitor comes from its address: one scanner at a trap, and
// the site was closed to all of them for a day.  So none goes on
//
//   - loopback, or an address of a load balancer the operator lists as
//     trusted: no visitor has one;
//   - a private, link-local or carrier-NAT address, unless the ban is on the
//     address and a fingerprint together.  On an intranet such an address is
//     a visitor's, and the fingerprint keeps the ban to one.  Where TLS ends
//     in front of nginx there is no fingerprint to tell them apart by.
//
// A ban placed by hand goes where the operator puts it, and one that is
// there already stays in force until it runs out.

// SetTrustedProxy installs the lookup that says whether an address is one of
// a load balancer's the operator trusts (settings > Network), read live like
// the whitelist; nil clears it.
func (m *Manager) SetTrustedProxy(fn func(ip string) bool) {
	if m == nil {
		return
	}
	m.wlMu.Lock()
	m.trustedProxyFn = fn
	m.wlMu.Unlock()
}

// onProxySide reports whether an automatic ban on ip would be one on every
// visitor.  ja4: the fingerprint the ban is limited to, "" for one on the
// address as a whole.
func (m *Manager) onProxySide(ip, ja4 string) bool {
	if m == nil || ip == "" {
		return false
	}
	if p, err := netip.ParsePrefix(ip); err == nil {
		ip = p.Addr().String()
	}
	switch ipgeo.LocalKind(ip) {
	case "":
	case "loopback", "unspecified":
		return true
	default:
		if ja4 == "" {
			return true
		}
	}
	m.wlMu.RLock()
	fn := m.trustedProxyFn
	m.wlMu.RUnlock()
	return fn != nil && fn(ip)
}

// refuseProxySide notes that an automatic ban was withheld from an address
// on the proxy's side: for the pages (ProxySideRefusal), and in the log once
// a minute.
func (m *Manager) refuseProxySide(ip, what string) {
	now := time.Now()
	m.mu.Lock()
	m.proxySideIP, m.proxySideAt = ip, now
	say := now.Sub(m.proxySideLoggedAt) > time.Minute
	if say {
		m.proxySideLoggedAt = now
	}
	m.mu.Unlock()
	if say {
		// The address came off the wire (logsafe).
		log.Printf("ban: %s is a proxy's or a load balancer's own address, not a visitor's: %s not placed, it would have held for everyone behind it (settings > Network: trusted load balancers)", logsafe.String(ip), logsafe.String(what))
	}
}

// ProxySideRefusal is the address an automatic ban was last withheld from
// for being a proxy's, and when: a sign that nginx does not see the visitors'
// own.  "" when none was since the daemon started.
func (m *Manager) ProxySideRefusal() (ip string, at time.Time) {
	if m == nil {
		return "", time.Time{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.proxySideIP, m.proxySideAt
}
