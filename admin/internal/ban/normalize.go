package ban

import (
	"net/netip"
	"regexp"
	"strings"
)

// normalizeIP returns an address in the text form nginx hands the module as
// $remote_addr (inet_ntop, RFC 5952): hexadecimal in lower case, the longest
// run of zero groups as "::", a v4-mapped address as "::ffff:a.b.c.d".  The
// ban file is matched by string equality on both wires, so "2001:DB8::1" and
// "2001:0db8:0:0:0:0:0:1" typed into a ban must become the one spelling the
// request carries.  A prefix ("2001:db8:1:2::/64", an address-wide ban) is
// masked and written the same way.  What does not parse as either is
// returned trimmed, as it was: the file then carries what the operator
// typed, which is at worst a line that matches nothing.
func normalizeIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if strings.IndexByte(s, '/') >= 0 {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return s
		}
		return p.Masked().String()
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	return a.String()
}

// wholeJA4RE is the fingerprint of a connection as the module writes it: the
// hashes in small letters, the ALPN's two characters as they are.
var wholeJA4RE = regexp.MustCompile(`^[a-z][0-9a-z]{2}[a-z][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// TypedKey reads what an operator typed as a ban's address and fingerprint.
// addrBad and ja4Bad: the field, which the scope matches on, names nobody --
// an address with its port or with a "*", two of them, a host name, a part of
// a fingerprint.  Such a row went into the list as a ban in force and held for
// no request.  A fingerprint typed in capitals is taken in small letters.
func TypedKey(ip, ja4, scope string) (typedIP, typedJA4 string, addrBad, ja4Bad bool) {
	ip, ja4 = normalizeIP(ip), strings.TrimSpace(ja4)
	if low := strings.ToLower(ja4); !wholeJA4RE.MatchString(ja4) && wholeJA4RE.MatchString(low) {
		ja4 = low
	}
	if scope == "" {
		scope = DeriveScope(ip, ja4)
	}
	scope = ValidateScope(scope)
	if ip != "" && scope != ScopeJA4Only {
		if _, ok := parsePrefixKey(ip); !ok {
			a, err := netip.ParseAddr(ip)
			addrBad = err != nil || a.Zone() != ""
		}
	}
	ja4Bad = ja4 != "" && scope != ScopeIPOnly && !wholeJA4RE.MatchString(ja4)
	return ip, ja4, addrBad, ja4Bad
}

// altSpelling is the other text an IPv4 address reaches a ban in:
// "::ffff:203.0.113.5" for "203.0.113.5" and the reverse, as nginx and netip
// both print a v4-mapped address.  "" for an address with one spelling (an
// IPv6 one), a prefix, or what does not parse.
//
// An IPv4 client is "203.0.113.5" on an IPv4 socket and "::ffff:203.0.113.5"
// on an IPv6 socket that takes both families, or where a proxy wrote it so.
// A single-address row is matched by its text on both wires, so a ban typed
// as the one did not hold on the client seen as the other -- while a prefix
// row, which is matched as an address, did (addrInPrefix).  The module looks
// a client up under both (ngx_unmask_ban_alt_ip), and so does the mirror.
func altSpelling(ip string) string {
	if strings.IndexByte(ip, '/') >= 0 {
		return ""
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	switch {
	case a.Is4In6():
		return a.Unmap().String()
	case a.Is4():
		return netip.AddrFrom16(a.As16()).String()
	}
	return ""
}

// sameAddr: whether the row address rowIP names the client address ip, in
// either spelling of it.
func sameAddr(rowIP, ip string) bool {
	if rowIP == "" {
		return false
	}
	return rowIP == ip || rowIP == altSpelling(ip)
}

// parsePrefixKey reads a ban key's ip field as a prefix when it is one
// ("203.0.113.0/24", "2001:db8:1:2::/64"); ok is false for a single address
// or anything else.
func parsePrefixKey(ip string) (netip.Prefix, bool) {
	if strings.IndexByte(ip, '/') < 0 {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(ip)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// keysHolding lists the texts a row that holds the address ip can have in its
// ip column: the address in both spellings, and every prefix it is in, as
// normalizeIP writes them.  They are looked up in the table's index, where
// asking which prefixes hold an address would read every row.  nil for what
// is no address.
func keysHolding(ip string) []string {
	a, err := netip.ParseAddr(normalizeIP(ip))
	if err != nil {
		return nil
	}
	keys := []string{a.String()}
	if alt := altSpelling(a.String()); alt != "" {
		keys = append(keys, alt)
	}
	in := []netip.Addr{a}
	if a.Is4In6() { // held by an IPv4 prefix as well (addrInPrefix)
		in = append(in, a.Unmap())
	}
	for _, a := range in {
		for bits := 0; bits <= a.BitLen(); bits++ {
			p, err := a.Prefix(bits)
			if err != nil {
				return keys
			}
			keys = append(keys, p.String())
		}
	}
	return keys
}

// addrInPrefix reports whether the address text ip lies in p.  A v4-mapped
// address is unmapped first so "::ffff:203.0.113.5" lies in 203.0.113.0/24
// the way nginx's dual-stack listener would present it.
func addrInPrefix(p netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	if a.Is4In6() && p.Addr().Is4() {
		a = a.Unmap()
	}
	return p.Contains(a)
}
