package settings

import (
	"regexp"
	"strings"
)

// A per-site rule's Site column becomes a key of nginx's host maps
// (`map $host ... { "<site>" ...; }`), and only a host name works there.
// Saved as typed, a value with a quote or a backslash broke the line -- a
// quoted name made the rule apply to every host, a trailing backslash made
// `nginx -t` fail -- and nginx reads a few words in a map's key position as
// its own: `default` became a second default ("duplicate default map
// parameter"), `include` opened a file.  The scope picker calls the default
// scope "default", so that one is easy to type.

// siteHostRe: a host name as $host carries it (no port), or an IP literal.
var siteHostRe = regexp.MustCompile(`^(?:[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?|\[[0-9A-Fa-f:.]+\])$`)

// mapReservedWords: what nginx's map reads as a parameter in the key
// position, quoted or not.
var mapReservedWords = map[string]bool{"default": true, "include": true, "hostnames": true, "volatile": true}

// ValidSiteHost: whether site can key a host map -- a host name or an IP
// literal, at most 253 bytes, not one of the words map reserves.
func ValidSiteHost(site string) bool {
	if len(site) == 0 || len(site) > 253 || !siteHostRe.MatchString(site) {
		return false
	}
	return !mapReservedWords[strings.ToLower(site)]
}

// SiteNameMax: the characters of a host name the daemon keeps as the site of
// a request (the width of the site column).
const SiteNameMax = 64

// SiteName is site in the form a request's is held against: lower case,
// without the final dot of an absolute name.
func SiteName(site string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(site), "."))
}

// RequestSite is a row's site in the form the daemon keeps a request's: an
// IPv6 address without its brackets, and no more than SiteNameMax characters.
// nginx's maps take the name as $host has it, whole and with the brackets, so
// the row is in force there; compared as it is written, the daemon found no
// request on it.
func RequestSite(site string) string {
	site = strings.Trim(SiteName(site), "[]")
	if len(site) > SiteNameMax {
		site = site[:SiteNameMax]
	}
	return site
}

// normalizeSiteNames puts the sites a config names in that form: a row's, and
// the keys of the per-site records.  nginx's maps look a host up without
// regard to case and the daemon compares the names as they are, so a row
// written "Shop.Example.com" was in force there and unknown here: over the
// limit of a zone whose answer is deny the client was offered a challenge,
// and a trap's own action was not found.
//
// One that names nothing (".") stays as it is written, and matches no request:
// "" is every site.
func normalizeSiteNames(s *Settings) {
	one := func(site *string) {
		if name := SiteName(*site); name != "" {
			*site = name
		}
	}
	n := &s.Nginx
	for _, rows := range [][]BypassPath{n.BypassPaths.Paths, n.Geo.ExemptPaths, n.Asn.ExemptPaths} {
		for i := range rows {
			one(&rows[i].Site)
		}
	}
	for i := range n.ProtectedPaths.Paths {
		one(&n.ProtectedPaths.Paths[i].Site)
	}
	for i := range n.Honeypot.URLs {
		one(&n.Honeypot.URLs[i].Site)
	}
	for i := range s.RateLimit.Zones {
		one(&s.RateLimit.Zones[i].Site)
	}
	siteKeys(s.Challenge.Sites)
	siteKeys(s.Branding.Sites)
}

// siteKeys renames the keys of a per-site map to that form.  One that is
// there under both names keeps the record of the right one.
func siteKeys[V any](m map[string]V) {
	for k, v := range m {
		name := SiteName(k)
		if name == k || name == "" {
			continue
		}
		delete(m, k)
		if _, taken := m[name]; !taken {
			m[name] = v
		}
	}
}
