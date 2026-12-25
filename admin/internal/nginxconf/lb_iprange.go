// LB (= Load Balancer / CDN) IP range presets.
//
// When an SSL-terminating LB sits in front, nginx only sees the JA4 of
// the LB <-> backend TLS.  To get the real client JA4 the LB must
// forward it via a header, but a spoofed header coming directly to the
// server is dangerous, so we need a defense that "accepts the header
// only from trusted LB IPs."  This file presets that IP range list per
// vendor.
//
// In nginx-rendered.conf this expands to a `geo $unmask_lb_<vendor>` block
// so a user can simply write something like
//
//	if ($unmask_lb_gcp = 1) { set $effective_ja4 $http_x_client_ja4; }
//
// IP ranges are release snapshots (= updated manually), but for the entries
// with FromCDN: those follow the list the CDN publishes, by way of the hub.
// The vendor's official source is referenced from the Source field of each
// entry.
package nginxconf

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// NginxVarFromHeader: normalize an HTTP header name (e.g. "Cf-Ja4" /
// "X-Client-JA4") to nginx variable notation (e.g. "$http_cf_ja4").
// Values already in nginx variable notation are returned as-is.  Empty
// stays empty.
//
// Use case: convert what the user types as an HTTP header name in the
// settings UI into a form usable inside nginx-rendered.conf, and store
// it (= storage is unified on nginx variable notation).
// httpHeaderVarRE matches a clean nginx $http_ variable.  NginxVarFromHeader's
// result is emitted unquoted into a map directive, so anything outside this
// shape (spaces, ';', '}', newlines) must be rejected or a custom LB header
// could break out into arbitrary http-scope config.
var httpHeaderVarRE = regexp.MustCompile(`^\$http_[a-z0-9_]+$`)

func NginxVarFromHeader(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "$http_") {
		s = strings.ToLower(s)
	} else {
		s = strings.TrimPrefix(s, "$")
		s = strings.ToLower(s)
		s = strings.ReplaceAll(s, "-", "_")
		s = "$http_" + s
	}
	// Reject anything that isn't a clean $http_<name>; the value goes into an
	// unquoted nginx map directive (= injection guard, see httpHeaderVarRE).
	if !httpHeaderVarRE.MatchString(s) {
		return ""
	}
	return s
}

// HeaderFromNginxVar: convert "$http_cf_ja4" back to "Cf-JA4" (= for UI display).
// Values that aren't in nginx variable notation are returned as-is.
//
// Conventional acronyms (= JA4 / JA3 / IP etc.) are displayed in uppercase.
func HeaderFromNginxVar(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "$http_") {
		return s
	}
	name := strings.TrimPrefix(s, "$http_")
	parts := strings.Split(name, "_")
	for i, p := range parts {
		parts[i] = titleHeaderSeg(p)
	}
	return strings.Join(parts, "-")
}

// titleHeaderSeg: format one segment of a header name for display.  Use
// the acronym map if it hits, otherwise title-case with the first letter
// uppered.
func titleHeaderSeg(s string) string {
	if s == "" {
		return s
	}
	if up, ok := headerAcronyms[s]; ok {
		return up
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

var headerAcronyms = map[string]string{
	"ja4": "JA4",
	"ja3": "JA3",
	"ip":  "IP",
	"ua":  "UA",
	"uri": "URI",
	"url": "URL",
	"id":  "ID",
}

// IsTrustedLBIP: returns whether the source IP is in the user-configured
// trusted LB list.  Evaluates the merge of the presets (= vendors enabled
// via TrustedLBPresets) and extras.
//
// Use cases: doctor's real_ip check (checkRealIP) -- an hour of recorded
// client addresses all inside the LB's own ranges means nginx never restored
// the visitor's address -- and the automatic bans, which none of these
// addresses gets (ban.Manager.SetTrustedProxy).
//
// A row that takes in every address, or nearly (0.0.0.0/0, for a load
// balancer whose address is not fixed), names no load balancer's: the
// visitors are in it as well, and it is passed over here.  fc00::/7, a whole
// private range like 10.0.0.0/8, is the widest that counts.
//
// The returned vendor is "gcp" / "cloudflare" / the extras' id etc.
// Returns "" when not trusted.
func IsTrustedLBIP(ip string, n settings.Nginx) (trusted bool, vendor string) {
	if ip == "" {
		return false, ""
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false, ""
	}
	for _, p := range effectiveLBs(n.TrustedLBPresets, n.TrustedLBExtra) {
		for _, cidr := range p.CIDRs {
			_, ipnet, err := net.ParseCIDR(cidr)
			if err != nil {
				// An address of its own, as the page takes it.
				if a := net.ParseIP(cidr); a != nil && a.Equal(parsed) {
					return true, p.ID
				}
				continue
			}
			if ones, _ := ipnet.Mask.Size(); ones < 7 {
				continue
			}
			if ipnet.Contains(parsed) {
				return true, p.ID
			}
		}
	}
	return false, ""
}

// EffectiveLBCIDRs returns the flat CIDR list across every enabled preset +
// custom extra in n.  Used by callers outside this package that need the
// same trust list — the daemon's trusted-proxy peers (trustedProxyPeers),
// which reuse the native-mode LB list so an operator configures one place
// instead of two.
func EffectiveLBCIDRs(n settings.Nginx) []string {
	lbs := effectiveLBs(n.TrustedLBPresets, n.TrustedLBExtra)
	out := make([]string, 0, len(lbs)*4)
	for _, p := range lbs {
		out = append(out, p.CIDRs...)
	}
	return out
}

// EffectiveLBs: the trusted LB / CDN set of settings > Network (enabled
// presets + custom rows), for the gateway's real_ip ranges and the tab.
func EffectiveLBs(n settings.Nginx) []LBIPRange {
	return effectiveLBs(n.TrustedLBPresets, n.TrustedLBExtra)
}

// xForwardedFor is the header every proxy appends the address it was
// connected from to.
const xForwardedFor = "X-Forwarded-For"

// cloudflareWorkers is where the address is from that Cloudflare gives the
// requests a Worker makes, 2a06:98c0:3600::103.  Anyone's Worker can send a
// request to a site behind Cloudflare with an X-Forwarded-For of its own
// making; Cloudflare keeps that and appends this address, which is inside the
// ranges it publishes as its own.  Read past as a proxy's, it left the
// Worker's word standing as the visitor's address: a trap URL asked for in
// anyone's name got them banned.  The address is every Worker's, as an
// address, and the reading stops at it.
// https://developers.cloudflare.com/fundamentals/reference/http-headers/
const cloudflareWorkers = "2a06:98c0:3600::/48"

// realIPTrust is how nginx is to find the visitor's address behind the
// trusted set: the ranges set_real_ip_from names, in the set's order, and the
// header.  The host's http.inc and the gateway's include both render it.
//
// X-Forwarded-For is read from the right, past every trusted address.  A
// vendor's own header names the visitor outright, but nginx reads one header
// for all its proxies, and another load balancer passes on a header by that
// name as the client wrote it: it is read while no other vendor and no range
// of the operator's is in the set.  Beside another, Cloudflare's ranges are
// read past less its Workers' -- in a row of the operator's own as well,
// unless the row names that range itself.
func realIPTrust(lbs []LBIPRange) (from []string, header string) {
	for i, lb := range lbs {
		if i == 0 {
			header = lb.VisitorHeader
		}
		if lb.VisitorHeader != header {
			header = ""
		}
	}
	if header == "" {
		header = xForwardedFor
	}
	for _, lb := range lbs {
		for _, c := range lb.CIDRs {
			if header == xForwardedFor {
				from = append(from, carveOut(c, cloudflareWorkers)...)
			} else {
				from = append(from, c)
			}
		}
		from = append(from, lb.XFFHops...)
	}
	return from, header
}

// carveOut is cidr without the range hole: the prefixes that cover the rest,
// or cidr itself when hole is no part of it (or is all of it).
func carveOut(cidr, hole string) []string {
	p, errP := netip.ParsePrefix(cidr)
	h, errH := netip.ParsePrefix(hole)
	if errP != nil || errH != nil || p.Bits() >= h.Bits() || !p.Contains(h.Addr()) {
		return []string{cidr}
	}
	var rest []string
	for p.Bits() < h.Bits() {
		// The two halves of p: the one the hole is in is halved again.
		b := p.Masked().Addr().AsSlice()
		in := netip.PrefixFrom(p.Masked().Addr(), p.Bits()+1)
		b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
		upper, _ := netip.AddrFromSlice(b)
		out := netip.PrefixFrom(upper, p.Bits()+1)
		if out.Contains(h.Addr()) {
			in, out = out, in
		}
		rest = append(rest, out.String())
		p = in
	}
	return rest
}

// LBPresets: the presets an operator can turn on, each with the ranges in
// force now, for the network tab.  One that has no range is left out: it
// would trust nothing.
func LBPresets() []LBIPRange {
	out := make([]LBIPRange, 0, len(LBIPRanges))
	for _, p := range LBIPRanges {
		if p = withCDNRanges(p); len(p.CIDRs) > 0 {
			out = append(out, p)
		}
	}
	return out
}

// customLBSource is the Source of a row of the operator's own.
const customLBSource = "(custom)"

// effectiveLBs: return the merged list of user-enabled presets + custom
// extras.  Both empty -> empty (= trust no LB.  secure default).  Extras
// win on ID collisions, and on the ranges they hold (oncePerRange).
func effectiveLBs(enabledIDs []string, extras []settings.TrustedLBExtra) []LBIPRange {
	on := map[string]bool{}
	for _, id := range enabledIDs {
		on[id] = true
	}
	out := make([]LBIPRange, 0, len(enabledIDs)+len(extras))
	for _, p := range LBIPRanges {
		if !on[p.ID] {
			continue
		}
		p = withCDNRanges(p)
		if len(p.CIDRs) == 0 {
			continue
		}
		out = append(out, p)
	}
	for _, e := range extras {
		if e.ID == "" || len(e.CIDRs) == 0 || e.Disabled {
			continue
		}
		// The id names a variable and a map key, and the ranges go into a
		// geo block unquoted.  The form checks them, but config.yml has
		// other writers (render_inputs.go); what is not a name or a range
		// is left out, and RenderFor says so (lbExtraWarning).
		cidrs := make([]string, 0, len(e.CIDRs))
		for _, c := range e.CIDRs {
			if c = strings.TrimSpace(c); lbCIDROK(c) {
				cidrs = append(cidrs, c)
			}
		}
		if !lbExtraIDRE.MatchString(e.ID) || len(cidrs) == 0 {
			continue
		}
		e.CIDRs = cidrs
		// The header is an nginx variable name the templates place unquoted
		// in a map, and the label goes on a comment line.  The form checks
		// both, but a hand-edited config reaches here too, and this is the
		// one place every path passes through on its way into a file nginx
		// loads as root.
		hdr := e.Header
		if hdr == settings.LBSendsNoJA4 {
			hdr = NoJA4HeaderVar
		} else if !httpHeaderVarRE.MatchString(hdr) {
			hdr = "$http_x_client_ja4"
		}
		label := strings.TrimSpace(OneLine(e.Label))
		if label == "" {
			label = e.ID
		}
		// Override a preset with the same ID (= when the user wants to
		// override IP / header on their side).
		replaced := false
		for i, p := range out {
			if p.ID == e.ID {
				out[i] = LBIPRange{ID: e.ID, Label: label, Source: customLBSource, Header: hdr, CIDRs: e.CIDRs}
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, LBIPRange{ID: e.ID, Label: label, Source: customLBSource, Header: hdr, CIDRs: e.CIDRs})
		}
	}
	return oncePerRange(out)
}

// oncePerRange leaves a range that two entries hold with one of them.  nginx's
// geo takes the same network twice, but warns of it every time it reads the
// configuration, and goes by the one it reads last.  The entry that stands
// here is a row of the operator's own before a preset, and of two rows the
// later one.  Of two presets that follow one CDN's list it is the first, the
// one that reads no JA4 header: with both boxes ticked nothing says that the
// site's function is there, and without it the header is the visitor's word.
func oncePerRange(lbs []LBIPRange) []LBIPRange {
	takes := func(i, j int) bool { // whether entry i takes over what entry j before it holds
		if own := lbs[i].Source == customLBSource; own != (lbs[j].Source == customLBSource) {
			return own
		}
		return lbs[i].FromCDN == "" || lbs[i].FromCDN != lbs[j].FromCDN
	}
	holder := map[string]int{}
	for i, lb := range lbs {
		for _, c := range lb.CIDRs {
			n := oneSpelling(c)
			if j, held := holder[n]; !held || takes(i, j) {
				holder[n] = i
			}
		}
	}
	out := make([]LBIPRange, 0, len(lbs))
	for i, lb := range lbs {
		var own []string // a list of its own: a preset's CIDRs are shared
		for _, c := range lb.CIDRs {
			n := oneSpelling(c)
			if j, held := holder[n]; held && j == i {
				own = append(own, c)
				delete(holder, n) // where one entry names it twice
			}
		}
		if lb.CIDRs = own; len(own) > 0 || len(lb.XFFHops) > 0 {
			out = append(out, lb)
		}
	}
	return out
}

// oneSpelling is a range as nginx reads it, whatever way a row spells it: a
// single address is a network of its own, and the bits past the prefix's
// length do not count.
func oneSpelling(cidr string) string {
	if p, err := netip.ParsePrefix(cidr); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(cidr); err == nil {
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	return cidr
}

// withCDNRanges: a preset that follows a CDN's published list takes the
// cdn table's ranges for that vendor (the hub's document, else the snapshot
// built into the binary); its own CIDRs, if any, are the fallback.
func withCDNRanges(p LBIPRange) LBIPRange {
	if p.FromCDN == "" {
		return p
	}
	if rs := cdn.Active().Ranges(p.FromCDN); len(rs) > 0 {
		p.CIDRs = rs
	}
	return p
}

// LBIPRange: trusted LB IP ranges for one vendor.
type LBIPRange struct {
	ID     string   // internal ID (= "gcp" / "cloudflare" etc.).  Becomes the value of $unmask_lb_vendor.
	Label  string   // UI display name (= e.g. "GCP HTTPS Load Balancer")
	Source string   // distribution URL (= the snapshot's origin.  for the user to look up an updated list)
	Header string   // the nginx variable this vendor puts JA4 in (= "$http_x_client_ja4" / "$http_cf_ja4" etc.)
	CIDRs  []string // mixed IPv4 / IPv6.  goes directly into a geo directive.
	// XFFHops: ranges the load balancer's own address comes from -- the
	// address it writes into X-Forwarded-For after the visitor's.  nginx's
	// real_ip_recursive reads past an address only when it is listed, so
	// with the real_ip block on these join set_real_ip_from, and nothing
	// else: they are not in the geo that decides whose JA4 header is
	// believed, nor in IsTrustedLBIP.
	//
	// A range here is read past wherever it stands in the header, so a
	// client whose own address is in it is read past as well, and what it
	// wrote ahead of itself is taken for the visitor.  Keep the list to
	// ranges nothing connects from, as far as that can be said; the exact
	// form is the operator's own entry with the load balancer's address.
	XFFHops []string
	// VisitorHeader: the header this vendor names the visitor in, one address
	// that is the vendor's own word whatever the request carried.  Empty: the
	// vendor has none, or none worth more than X-Forwarded-For.  nginx reads
	// it while every trusted proxy is this vendor's (realIPTrust).
	VisitorHeader string
	// AddedIn: release this vendor joined the catalog (v-form).  Drives the
	// settings UI "since vX.Y.Z" label + NEW badge, like every other preset.
	// Empty is defaulted to "v0.1.0" in data.go's init().  UpdatedIn: the last
	// release that changed the vendor's entry ("updated vX"); the ranges'
	// own refreshes do not count.
	AddedIn   string
	UpdatedIn string
	// FromCDN: the cdn package's vendor id whose listed ranges stand in for
	// CIDRs when the table carries it (the hub's list, else the built-in
	// snapshot), so the preset follows the vendor's published list.
	FromCDN string
}

// NoJA4HeaderVar: the nginx variable http.inc declares empty, for a trusted
// LB with no JA4 header to rely on (CloudFront, an operator's own that sends
// none).  Naming a client-settable header there would hand the fingerprint to
// the client.
const NoJA4HeaderVar = "$unmask_lb_no_ja4"

// LBIPRanges: per-vendor IP range snapshots.  Add to this list by appending.
//
// **Important**: the CIDRs listed here are **IPs reserved for the vendor's
// LB infrastructure**.  The vendor officially guarantees these ranges are
// not assigned to customer compute (= GCE instances / EC2 instances /
// customer VPCs).  Users sometimes worry "if I put a bot on GCP at
// 35.191.*, I can attack from here," but **35.191.0.0/16 etc. are not
// handed out to customers**, so that's impossible.
//
// In addition, this IP filter assumes **defense in depth with firewall
// rules**.  Without a firewall protecting nginx from direct access, an
// attacker can spoof their IP as 35.191.* and break through (= unreachable
// through normal routing, but depending on the path it is possible).
//
// Snapshot date: 2026-05-08 (= each vendor's official list at release time).
var LBIPRanges = []LBIPRange{
	{
		ID:     "gcp",
		Label:  "GCP HTTPS Load Balancer (Global / Regional)",
		Source: "https://cloud.google.com/load-balancing/docs/https#health-check-firewall-rules",
		Header: "$http_x_client_ja4", // the convention of issuing X-Client-JA4 via gcloud's custom_request_header
		// 0.1.57: 35.227.0.0/16 out of the proxies' ranges; its last quarter,
		// load balancers' own addresses, stays as XFFHops.
		UpdatedIn: "v0.1.57",
		CIDRs: []string{
			// Source IPs that GCP HTTPS LB uses to forward to backends.
			// The same range issues the GCP health checks.
			// **Not assigned to customer instances** (= reserved for GCP infra).
			//
			// 35.227.0.0/16 stood here until 0.1.57, and it is not such a
			// range: Google assigns its lower three quarters to customers'
			// machines (us-east1, us-west1).  A machine there, reaching
			// the origin directly, was a trusted proxy: its X-Client-JA4
			// was the visitor's fingerprint and, with the real_ip block
			// on, its X-Forwarded-For the visitor's address -- and going
			// through the load balancer it was read past like a proxy, so
			// an address it wrote ahead of its own was taken for it.  The
			// range was listed for its last quarter, where load balancers'
			// own addresses are, and that quarter is XFFHops below.
			"35.191.0.0/16",
			"130.211.0.0/22",
			// IPv6 (= added after 2024).  See official docs.
			"2600:1901:8001::/48",
			"2600:2d00:1:1::/64",
			"2600:2d00:1:b029::/64",
		},
		// The load balancer's own address.  A Google load balancer ends
		// X-Forwarded-For with the address the visitor connected to (its
		// forwarding rule's), after the visitor's own, and real_ip reads
		// past it only when it is listed.  That is what 35.227.0.0/16 was
		// in the preset for, and this is the part of it that holds such
		// addresses: Google publishes 35.227.192.0/18 with the scope
		// "global" (https://www.gstatic.com/ipranges/cloud.json, read
		// 2026-11-12), the addresses of global forwarding rules.  An install
		// whose load balancer's address is in it worked through the /16 and
		// keeps working.
		//
		// Not Google's other "global" ranges, and not its IPv6 one.  A
		// global address is a load balancer's, but that does not make it
		// nobody's source address: behind a global passthrough load
		// balancer the backends answer from the forwarding rule's address
		// themselves.  Every range listed here is one more that a client
		// could be read past in, so the list stays at what the /16 already
		// covered.  A load balancer whose address is elsewhere (another
		// range, IPv6, a regional one) is listed by the operator as a
		// trusted LB of their own, the exact address, as it always had to
		// be; `unmask doctor` names the address when every visitor shows as
		// one.
		XFFHops: []string{
			"35.227.192.0/18",
		},
	},
	{
		// Amazon CloudFront: the origin-facing addresses it fetches from
		// origins with (CLOUDFRONT_ORIGIN_FACING in Amazon's list), kept
		// current by the cdn package (the hub's list, or the snapshot built
		// into the binary; see effectiveLBs).  CloudFront forwards any
		// header a client sends, so the generic X-Client-JA4 convention
		// would let a client through CloudFront choose its own fingerprint:
		// the header is the empty variable http.inc declares for this, and
		// the module's own JA4 (the CloudFront-to-origin handshake) stands.
		// CloudFront's own CloudFront-Viewer-JA4-Fingerprint, which a site's
		// origin request policy can add, is not read either: Amazon does not
		// say what becomes of one the client sent.  What the preset is for is
		// the trust itself: with Nginx.TrustedLBRealIP the visitor's address
		// comes out of X-Forwarded-For, and the daemon's trusted-proxy peers
		// and the gateway's real_ip ranges read the same set.
		ID:      "cloudfront",
		Label:   "Amazon CloudFront",
		Source:  "https://ip-ranges.amazonaws.com/ip-ranges.json",
		Header:  NoJA4HeaderVar,
		FromCDN: "cloudfront",
		AddedIn: "v0.1.53",
	},
	{
		ID:     "cloudflare",
		Label:  "Cloudflare (CDN / WAF)",
		Source: "https://www.cloudflare.com/ips/",
		Header: "$http_cf_ja4", // read Cloudflare's native cf-ja4 header directly
		// Cloudflare's alone to write, and what it asks origins to read;
		// X-Forwarded-For is not (cloudflareWorkers).
		VisitorHeader: "CF-Connecting-IP",
		UpdatedIn:     "v0.1.64",
		CIDRs: []string{
			// IPv4
			"173.245.48.0/20",
			"103.21.244.0/22",
			"103.22.200.0/22",
			"103.31.4.0/22",
			"141.101.64.0/18",
			"108.162.192.0/18",
			"190.93.240.0/20",
			"188.114.96.0/20",
			"197.234.240.0/22",
			"198.41.128.0/17",
			"162.158.0.0/15",
			"104.16.0.0/13",
			"104.24.0.0/14",
			"172.64.0.0/13",
			"131.0.72.0/22",
			// IPv6
			"2400:cb00::/32",
			"2606:4700::/32",
			"2803:f800::/32",
			"2405:b500::/32",
			"2405:8100::/32",
			"2a06:98c0::/29",
			"2c0f:f248::/32",
		},
	},
	{
		// For a site whose own function at CloudFront sets X-Client-JA4 on
		// every request; for any other one it is "cloudfront" above.  The
		// network tab says so beside the two (lbPresetNotes).  The addresses
		// are the same: the ones CloudFront reaches origins from, by the same
		// list.  Until 0.1.64 this entry had 15 ranges of its own, most of
		// them where visitors reach CloudFront, and from the rest of its
		// addresses neither the header nor X-Forwarded-For was read.  With
		// both entries on, the other one stands (oncePerRange).
		ID:        "aws_cloudfront",
		Label:     "Amazon CloudFront, with X-Client-JA4 set by your own function",
		Source:    "https://ip-ranges.amazonaws.com/ip-ranges.json",
		Header:    "$http_x_client_ja4", // set by the site's own function (CloudFront Functions, Lambda@Edge)
		FromCDN:   "cloudfront",
		UpdatedIn: "v0.1.64",
	},
	{
		ID:     "aws_alb",
		Label:  "AWS ALB / ELB (all regions. The right answer is to use your own VPC subnets.)",
		Source: "https://ip-ranges.amazonaws.com/ip-ranges.json",
		Header: "$http_x_client_ja4",
		CIDRs:  []string{
			// ALB calls the backend with VPC-internal IPs, so a global
			// CIDR list is unnecessary.  Users should normally specify
			// the internal subnets of the same VPC as the ALB / ELB.
			// This preset is intentionally empty to prevent misuse.
		},
	},
}

// lbExtraWarning names the entries of nginx.trusted_lb_extra, and the
// ranges, that effectiveLBs leaves out: "" when there are none.
func lbExtraWarning(extras []settings.TrustedLBExtra) string {
	var bad []string
	for _, e := range extras {
		if e.ID == "" || len(e.CIDRs) == 0 || e.Disabled {
			continue
		}
		if !lbExtraIDRE.MatchString(e.ID) {
			bad = append(bad, fmt.Sprintf("the entry %q (its id is not a name: letters, digits, '-', '_')", e.ID))
			continue
		}
		var off []string
		for _, c := range e.CIDRs {
			if c = strings.TrimSpace(c); !lbCIDROK(c) {
				off = append(off, fmt.Sprintf("%q", c))
			}
		}
		if len(off) == len(e.CIDRs) {
			bad = append(bad, fmt.Sprintf("the entry %q (none of its ranges is an address or a CIDR)", e.ID))
		} else if len(off) > 0 {
			bad = append(bad, fmt.Sprintf("from the entry %q, %s (not an address or a CIDR)", e.ID, strings.Join(off, ", ")))
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return "trusted load balancers of your own left out of nginx's configuration: " + strings.Join(bad, "; ") + ".  Fix nginx.trusted_lb_extra in config.yml or on the admin's network tab."
}
