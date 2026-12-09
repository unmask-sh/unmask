// Request helpers: the site a request is for, the scheme and port it came
// in on, and the proxies whose forwarded headers are believed.

package handlers

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// normalizeSite turns a request Host into a stable site identifier:
// lowercased, :port stripped, capped at 64 bytes (= the unmask_event.site
// column width).  An empty / unusable host falls back to defaultSite.
func normalizeSite(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return defaultSite
	}
	// Strip a :port suffix — handles "host:8080" and "[::1]:8080".
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	// Drop a trailing FQDN dot.  Browsers and curl will happily send
	// `Host: example.com.` (= absolute DNS form), but the operator typed
	// `example.com` into the per-site config -- without this strip the two
	// would key different rows and the request would fall back to defaultSite
	// (= an operator running monitor-mode on the default while challenging
	// per-site would be silently bypassable via that one extra dot).
	host = strings.TrimRight(host, ".")
	// Keep only hostname-safe characters (a-z 0-9 . - _ and : for IPv6
	// literals).  Bounds the value so it is safe to interpolate into the site
	// SQL fragment and stops a junk Host from polluting the site column.
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_', r == ':':
			return r
		default:
			return -1
		}
	}, host)
	if len(host) > 64 {
		host = host[:64]
	}
	if host == "" {
		return defaultSite
	}
	return host
}

// schemeFromRequest derives the request scheme ("http" / "https") server-
// side.  Trusts X-Forwarded-Proto because the nginx-rendered admin upstream
// sets it via `proxy_set_header X-Forwarded-Proto $scheme;` unconditionally
// (= the value reflects what nginx itself terminated on and the client cannot
// influence it).  Falls back to r.TLS for direct-to-admin requests (= dev
// mode without nginx in front).  Returns "" only when neither is available.
func schemeFromRequest(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); v != "" {
		v = strings.ToLower(v)
		if v == "https" || v == "http" {
			return v
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return ""
}

// localPortNote returns the port THIS nginx accepted on (X-Unmask-Local-Port)
// when it disagrees with the client-facing port recorded for the event, else 0.
//
// They disagree exactly when a load balancer forwarded the request: it sends
// X-Forwarded-Proto but commonly no X-Forwarded-Port (GCP's does not), so the
// client-facing port is inferred from the scheme.  Carrying the accepted port
// only in that case keeps the payload unchanged for everyone not behind an LB,
// and lets the hunt popover show the inference beside the fact it was inferred
// from -- an LB terminating on a non-standard port is visible instead of
// silently recorded as 443.
func localPortNote(r *http.Request, reportedPort int) int {
	v := strings.TrimSpace(r.Header.Get("X-Unmask-Local-Port"))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || n > 65535 || n == reportedPort {
		return 0
	}
	return n
}

// portFromRequest returns the listener port from X-Forwarded-Port (= set
// server-side by the nginx-rendered admin upstream so the client cannot
// influence it).  Falls back to the Host header's :port for direct-to-admin
// requests.  0 = unknown.
func portFromRequest(r *http.Request) int {
	if v := strings.TrimSpace(r.Header.Get("X-Forwarded-Port")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	if _, p, err := net.SplitHostPort(r.Host); err == nil {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return 0
}

// siteFromRequest derives the site identifier for an event.  The site is the
// visitor's request Host (= the vhost they reached), so a host serving many
// vhosts splits cleanly in the dashboard with no per-site config.  The
// X-Unmask-Site header is an explicit override for proxies that map vhosts to
// a custom site id.
func siteFromRequest(r *http.Request, cfg settings.Settings) string {
	// X-Unmask-Site lets an operator override the host-derived site.  But the
	// peer being trusted (= loopback in forward-auth) does NOT make the header
	// VALUE trustworthy: nginx's default proxy_pass_request_headers forwards a
	// client-supplied X-Unmask-Site, and the admin can't distinguish that from
	// an operator-set one.  So honor it ONLY when the operator has explicitly
	// opted in (and thereby promised the proxy OVERWRITES the header), else a
	// client spoofs it to select a weaker site's policy (observe_only =
	// install-wide bypass).  Default: derive the site from the proxy-forced
	// X-Original-Host below, which a client can't set.
	if cfg.Nginx.TrustForwardedSite && peerIsTrustedProxy(r.RemoteAddr, trustedProxyPeers(cfg)) {
		if s := strings.TrimSpace(r.Header.Get("X-Unmask-Site")); s != "" {
			return normalizeSite(s)
		}
	}
	return normalizeSite(firstNonEmpty(
		r.Header.Get("X-Original-Host"),
		r.Header.Get("X-Forwarded-Host"),
		r.Host,
	))
}

// trustedProxyPeers builds the CIDR list of the proxies whose forwarded
// headers the daemon believes (the admin's client address, host and scheme):
// the loopback range (= nginx ↔ admin via local upstream, the default
// deployment shape) plus every CIDR configured for LB trust
// (= settings.Nginx.TrustedLBPresets / TrustedLBExtra).  Operators configure
// one list of trusted load balancers; the nginx render reads the same one.
func trustedProxyPeers(cfg settings.Settings) []string {
	peers := []string{"127.0.0.0/8", "::1/128"}
	peers = append(peers, nginxconf.EffectiveLBCIDRs(cfg.Nginx)...)
	return peers
}

// peerIsTrustedProxy reports whether the raw connection address (host:port
// from r.RemoteAddr) falls inside one of the trusted-proxy CIDRs.
func peerIsTrustedProxy(remoteAddr string, cidrs []string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	peer := net.ParseIP(strings.Trim(host, "[]"))
	if peer == nil {
		return false
	}
	for _, c := range cidrs {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			continue
		}
		if ipnet.Contains(peer) {
			return true
		}
	}
	return false
}
