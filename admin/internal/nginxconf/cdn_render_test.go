package nginxconf

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// directives counts the lines that are the directive -- not a comment that
// names it (http.conf.tmpl explains real_ip in its comments).
func directives(conf, name string) int {
	n := 0
	for _, line := range strings.Split(conf, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), name+" ") {
			n++
		}
	}
	return n
}

func renderHTTP(t *testing.T, s settings.Settings) string {
	t.Helper()
	dir := t.TempDir()
	s.Nginx.OutputDir = dir
	if err := Render(s, dir, "test"); err != nil {
		t.Fatalf("render: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The CloudFront preset takes its ranges from the cdn table (the snapshot
// built into the binary here), names the empty JA4 variable http.inc
// declares, and -- with the real_ip switch -- http.inc carries
// set_real_ip_from for every range, X-Forwarded-For and recursive; without
// the switch, none of the real_ip block.
func TestCloudFrontPresetAndRealIP(t *testing.T) {
	cdn.Set(nil)
	s := settings.Settings{}
	s.Nginx.ConfPath = filepath.Join(t.TempDir(), "nginx.conf") // absent: nothing declared by the host
	s.Nginx.TrustedLBPresets = []string{"cloudfront"}

	lbs := EffectiveLBs(s.Nginx)
	if len(lbs) != 1 || lbs[0].ID != "cloudfront" || lbs[0].Header != NoJA4HeaderVar {
		t.Fatalf("effective set: %+v", lbs)
	}
	want := cdn.Snapshot().Ranges("cloudfront")
	if len(want) == 0 || len(lbs[0].CIDRs) != len(want) {
		t.Fatalf("the preset carries %d ranges, the snapshot %d", len(lbs[0].CIDRs), len(want))
	}

	off := renderHTTP(t, s)
	if !strings.Contains(off, "map $host $unmask_lb_no_ja4") || !strings.Contains(off, `"cloudfront" $unmask_lb_no_ja4;`) {
		t.Error("the empty JA4 variable, or the preset's use of it, is missing")
	}
	if directives(off, "real_ip_header") != 0 || directives(off, "set_real_ip_from") != 0 {
		t.Error("the real_ip block is rendered although the switch is off")
	}
	if !strings.Contains(off, want[0]+` "cloudfront";`) {
		t.Errorf("the vendor geo lacks the first CloudFront range %s", want[0])
	}

	s.Nginx.TrustedLBRealIP = true
	on := renderHTTP(t, s)
	for _, w := range []string{"set_real_ip_from " + want[0] + ";", "set_real_ip_from " + want[len(want)-1] + ";",
		"real_ip_header X-Forwarded-For;", "real_ip_recursive on;"} {
		if !strings.Contains(on, w) {
			t.Errorf("the real_ip block lacks %q", w)
		}
	}
	if n := directives(on, "set_real_ip_from"); n != len(want) {
		t.Errorf("%d set_real_ip_from lines, want %d", n, len(want))
	}
	if directives(on, "real_ip_header") != 1 || directives(on, "real_ip_recursive") != 1 {
		t.Error("real_ip_header / real_ip_recursive must appear once each")
	}

	// The host already sets real_ip_header: ours stays out.
	if err := os.WriteFile(s.Nginx.ConfPath, []byte("http {\n  real_ip_header X-Real-IP; # theirs\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HostDeclaresRealIPHeader(s) {
		t.Fatal("the host's real_ip_header was not seen")
	}
	host := renderHTTP(t, s)
	if directives(host, "real_ip_header") != 0 || directives(host, "set_real_ip_from") != 0 {
		t.Error("the real_ip block is rendered over the host's own real_ip_header")
	}
	// A commented-out one does not count.
	if err := os.WriteFile(s.Nginx.ConfPath, []byte("http {\n  # real_ip_header X-Real-IP;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if HostDeclaresRealIPHeader(s) {
		t.Error("a commented real_ip_header counted as declared")
	}
}

// The CloudFront preset for a site whose own function sets X-Client-JA4
// trusts the addresses CloudFront reaches origins from, as the other one
// does: the published list, IPv4 and IPv6, and a newer one from the hub.
// It had 15 ranges written down once, most of them where visitors reach
// CloudFront: 17 of the list's 47 IPv4 ranges were in them and none of its
// IPv6 ones.  From the rest the header was not read, and with the real_ip
// block on the visitor's address was CloudFront's.
func TestCloudFrontPresetWithAJA4HeaderFollowsTheList(t *testing.T) {
	cdn.Set(nil)
	t.Cleanup(func() { cdn.Set(nil) })
	s := settings.Settings{}
	s.Nginx.ConfPath = filepath.Join(t.TempDir(), "nginx.conf")
	s.Nginx.TrustedLBPresets = []string{"aws_cloudfront"}
	s.Nginx.TrustedLBRealIP = true

	check := func(what string, want []string) {
		t.Helper()
		lbs := EffectiveLBs(s.Nginx)
		if len(lbs) != 1 || lbs[0].ID != "aws_cloudfront" || lbs[0].Header != "$http_x_client_ja4" || !slices.Equal(lbs[0].CIDRs, want) {
			t.Errorf("%s: trusted: %+v, want %d ranges", what, lbs, len(want))
		}
		for _, p := range LBPresets() {
			if p.ID == "aws_cloudfront" && !slices.Equal(p.CIDRs, want) {
				t.Errorf("%s: the network tab shows %d ranges, want %d", what, len(p.CIDRs), len(want))
			}
		}
		inc := renderHTTP(t, s)
		var missing []string
		for _, c := range want {
			if strings.Count(inc, "\n    "+c+` "aws_cloudfront";`) != 1 || strings.Count(inc, "\nset_real_ip_from "+c+";") != 1 {
				missing = append(missing, c)
			}
		}
		if len(missing) != 0 {
			t.Errorf("%s: http.inc has not each range once as the preset's and once for real_ip: %d of %d, %s for one", what, len(missing), len(want), missing[0])
		}
		if n := directives(inc, "set_real_ip_from"); n != len(want) {
			t.Errorf("%s: %d set_real_ip_from lines, want %d", what, n, len(want))
		}
		if !strings.Contains(inc, `"aws_cloudfront" $http_x_client_ja4;`) {
			t.Errorf("%s: the header is not read", what)
		}
	}
	builtIn := cdn.Snapshot().Ranges("cloudfront")
	if v6 := slices.ContainsFunc(builtIn, func(c string) bool { return strings.Contains(c, ":") }); !v6 || strings.Contains(builtIn[0], ":") {
		t.Fatalf("the built-in list has not both families: %v", builtIn)
	}
	check("the built-in list", builtIn)

	hub, err := cdn.Compile(cdn.Doc{SchemaVersion: cdn.SchemaVersion, CDNs: map[string]cdn.Entry{
		"cloudfront": {Name: "CloudFront", Ranges: []string{"192.0.2.0/24", "2001:db8:cf::/48"}}}})
	if err != nil {
		t.Fatal(err)
	}
	cdn.Set(hub)
	check("a list from the hub", []string{"192.0.2.0/24", "2001:db8:cf::/48"})
}

// A range two entries of the trusted set name is rendered once: nginx warns
// of a network its geo is given twice, every time it reads the configuration.
// Both CloudFront presets follow one list; with both on, the one that reads
// no JA4 header stands, as it did for the listed addresses while the other
// one's ranges were wider.  A row of the operator's own keeps what it holds.
func TestARangeIsTrustedOnce(t *testing.T) {
	cdn.Set(nil)
	list := cdn.Snapshot().Ranges("cloudfront")
	row := func(id string, cidrs ...string) settings.TrustedLBExtra {
		return settings.TrustedLBExtra{ID: id, CIDRs: cidrs, Header: "$http_x_edge_ja4"}
	}
	both := []string{"cloudfront", "aws_cloudfront"}
	v6 := netip.MustParsePrefix(list[len(list)-1])
	unmasked := func(cidr string) string { // the network by its first host's address
		p := netip.MustParsePrefix(cidr)
		return netip.PrefixFrom(p.Addr().Next(), p.Bits()).String()
	}
	for _, c := range []struct {
		name    string
		presets []string
		rows    []settings.TrustedLBExtra
		want    map[string]string // id -> its header
		ranges  int
	}{
		{"both presets", both, nil, map[string]string{"cloudfront": NoJA4HeaderVar}, len(list)},
		{"both presets, the first one a row of the operator's own", both, []settings.TrustedLBExtra{row("cloudfront", "192.0.2.0/24")},
			map[string]string{"cloudfront": "$http_x_edge_ja4", "aws_cloudfront": "$http_x_client_ja4"}, len(list) + 1},
		{"both presets, the first one a row of the operator's own that holds the list", both, []settings.TrustedLBExtra{row("cloudfront", list...)},
			map[string]string{"cloudfront": "$http_x_edge_ja4"}, len(list)},
		{"both presets, the second one a row of the operator's own", both, []settings.TrustedLBExtra{row("aws_cloudfront", "192.0.2.0/24")},
			map[string]string{"cloudfront": NoJA4HeaderVar, "aws_cloudfront": "$http_x_edge_ja4"}, len(list) + 1},
		{"a row that holds the list", []string{"aws_cloudfront"}, []settings.TrustedLBExtra{row("ours", append([]string{"192.0.2.0/24"}, list...)...)},
			map[string]string{"ours": "$http_x_edge_ja4"}, len(list) + 1},
		{"a row that holds a part of it", []string{"aws_cloudfront"}, []settings.TrustedLBExtra{row("ours", list[0], list[1])},
			map[string]string{"aws_cloudfront": "$http_x_client_ja4", "ours": "$http_x_edge_ja4"}, len(list)},
		{"a row that spells a range its own way", []string{"aws_cloudfront"}, []settings.TrustedLBExtra{row("ours", unmasked(list[0]), v6.Addr().StringExpanded()+"/"+strconv.Itoa(v6.Bits()))},
			map[string]string{"aws_cloudfront": "$http_x_client_ja4", "ours": "$http_x_edge_ja4"}, len(list)},
		{"an address and the network of one that it is", nil, []settings.TrustedLBExtra{row("one", "192.0.2.1", "2001:db8::1"), row("two", "192.0.2.1/32", "2001:db8::1/128")},
			map[string]string{"two": "$http_x_edge_ja4"}, 2},
		{"two rows that hold one range", nil, []settings.TrustedLBExtra{row("one", "192.0.2.0/24", "198.51.100.0/24"), row("two", "192.0.2.0/24")},
			map[string]string{"one": "$http_x_edge_ja4", "two": "$http_x_edge_ja4"}, 2},
	} {
		s := settings.Settings{}
		s.Nginx.ConfPath = filepath.Join(t.TempDir(), "nginx.conf")
		s.Nginx.TrustedLBPresets, s.Nginx.TrustedLBExtra, s.Nginx.TrustedLBRealIP = c.presets, c.rows, true
		got := map[string]string{}
		owner := map[string]string{} // network -> the entry that holds it
		var twice []string
		network := func(cidr string) string {
			if !strings.Contains(cidr, "/") {
				a := netip.MustParseAddr(cidr)
				return netip.PrefixFrom(a, a.BitLen()).String()
			}
			return netip.MustParsePrefix(cidr).Masked().String()
		}
		for _, lb := range EffectiveLBs(s.Nginx) {
			got[lb.ID] = lb.Header
			for _, cidr := range lb.CIDRs {
				if n := network(cidr); owner[n] != "" {
					twice = append(twice, n)
				} else {
					owner[n] = lb.ID
				}
			}
		}
		if len(twice) != 0 {
			t.Errorf("%s: %d ranges are trusted twice, %s for one", c.name, len(twice), twice[0])
		}
		if !maps.Equal(got, c.want) || len(owner) != c.ranges {
			t.Errorf("%s: trusted: %v with %d ranges, want %v with %d", c.name, got, len(owner), c.want, c.ranges)
		}
		for i, r := range c.rows {
			for _, cidr := range r.CIDRs {
				later := slices.ContainsFunc(c.rows[i+1:], func(l settings.TrustedLBExtra) bool {
					return slices.ContainsFunc(l.CIDRs, func(o string) bool { return network(o) == network(cidr) })
				})
				if holds := owner[network(cidr)] == r.ID; holds == later {
					t.Errorf("%s: %s of the operator's row %s is %s's", c.name, cidr, r.ID, owner[network(cidr)])
				}
			}
		}
		if inc := renderHTTP(t, s); directives(inc, "set_real_ip_from") != c.ranges {
			t.Errorf("%s: %d set_real_ip_from lines, want %d", c.name, directives(inc, "set_real_ip_from"), c.ranges)
		}
	}

	// The load balancer's own address, which only the preset knows, stays
	// one to be read past when a row holds all of the preset's ranges.
	var gcp LBIPRange
	for _, p := range LBIPRanges {
		if p.ID == "gcp" {
			gcp = p
		}
	}
	from, _ := realIPTrust(EffectiveLBs(settings.Nginx{TrustedLBPresets: []string{"gcp"}, TrustedLBExtra: []settings.TrustedLBExtra{row("ours", gcp.CIDRs...)}}))
	if want := append(slices.Clone(gcp.XFFHops), gcp.CIDRs...); !slices.Equal(slices.Sorted(slices.Values(from)), slices.Sorted(slices.Values(want))) {
		t.Errorf("real_ip reads past %v, want %v", from, want)
	}
}

// A load balancer of the operator's own that sends no JA4 is trusted for the
// visitor's address alone.  An empty field stood for X-Client-JA4, which such
// a load balancer passes on as the client wrote it.
func TestOwnLoadBalancerThatSendsNoJA4(t *testing.T) {
	s := settings.Settings{}
	s.Nginx.ConfPath = filepath.Join(t.TempDir(), "nginx.conf")
	s.Nginx.TrustedLBExtra = []settings.TrustedLBExtra{
		{ID: "quiet", CIDRs: []string{"192.0.2.0/24"}, Header: settings.LBSendsNoJA4},
		{ID: "usual", CIDRs: []string{"198.51.100.0/24"}},
	}
	inc := renderHTTP(t, s)
	for _, want := range []string{`"quiet" $unmask_lb_no_ja4;`, `"usual" $http_x_client_ja4;`, `192.0.2.0/24 "quiet";`} {
		if !strings.Contains(inc, want) {
			t.Errorf("http.inc lacks %q", want)
		}
	}
}
