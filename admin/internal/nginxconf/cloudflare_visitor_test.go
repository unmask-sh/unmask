package nginxconf

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

var realIPFromRE = regexp.MustCompile(`(?m)^set_real_ip_from (\S+);$`)

// realIPBlock is what a rendered file tells nginx about the visitor's
// address: the ranges read past, and the header with its recursion.
func realIPBlock(body string) (from []string, header string) {
	for _, m := range realIPFromRE.FindAllStringSubmatch(body, -1) {
		from = append(from, m[1])
	}
	var said []string
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "real_ip_header ") || strings.HasPrefix(line, "real_ip_recursive ") {
			said = append(said, line)
		}
	}
	return from, strings.Join(said, " ")
}

// Which header names the visitor, by who is trusted: CF-Connecting-IP while
// Cloudflare is the whole set, X-Forwarded-For past every trusted address
// otherwise -- another load balancer passes a CF-Connecting-IP on as the
// client wrote it.  And the address every Cloudflare Worker has is not read
// past, in Cloudflare's ranges as the preset has them or as the operator
// copied them.  The host's http.inc and the gateway's include say the same.
func TestTheHeaderThatNamesTheVisitor(t *testing.T) {
	const cf, xff = "real_ip_header CF-Connecting-IP;", "real_ip_header X-Forwarded-For; real_ip_recursive on;"
	worker := netip.MustParseAddr("2a06:98c0:3600::103")
	own := settings.TrustedLBExtra{ID: "office", CIDRs: []string{"203.0.113.0/24"}}
	off := own
	off.Disabled = true
	copied := settings.TrustedLBExtra{ID: "cf_copy", CIDRs: []string{"2a06:98c0::/29"}}
	for _, c := range []struct {
		name    string
		presets []string
		extra   []settings.TrustedLBExtra
		header  string
		worker  bool // read past
	}{
		{"Cloudflare alone", []string{"cloudflare"}, nil, cf, true},
		{"...beside a row that is off", []string{"cloudflare"}, []settings.TrustedLBExtra{off}, cf, true},
		{"with a preset ahead of it", []string{"cloudflare", "gcp"}, nil, xff, false},
		{"with a preset behind it", []string{"cloudflare", "aws_cloudfront"}, nil, xff, false},
		{"with a row of the operator's", []string{"cloudflare"}, []settings.TrustedLBExtra{own}, xff, false},
		{"its ranges in a row of the operator's", nil, []settings.TrustedLBExtra{copied}, xff, false},
		{"another vendor", []string{"gcp"}, nil, xff, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var s settings.Settings
			s.Nginx.ConfPath = filepath.Join(t.TempDir(), "nginx.conf") // absent: nothing declared by the host
			s.Nginx.TrustedLBPresets, s.Nginx.TrustedLBExtra, s.Nginx.TrustedLBRealIP = c.presets, c.extra, true
			from, header := realIPBlock(renderHTTP(t, s))
			if header != c.header {
				t.Errorf("http.inc says %q, want %q", header, c.header)
			}
			past := func(a netip.Addr) bool {
				return slices.ContainsFunc(from, func(r string) bool {
					p, err := netip.ParsePrefix(r)
					return err == nil && p.Contains(a)
				})
			}
			if past(worker) != c.worker {
				t.Errorf("the Workers' address is read past: %v, want %v (%v)", past(worker), c.worker, from)
			}
			if slices.Contains(c.presets, "cloudflare") || len(c.extra) > 0 && c.extra[0].ID == "cf_copy" {
				// Nothing else of the range is lost with it.
				for _, a := range []string{"2a06:98c0::1", "2a06:98c0:35ff::1", "2a06:98c0:3601::1", "2a06:98c1::1", "2a06:98c7:ffff::1"} {
					if !past(netip.MustParseAddr(a)) {
						t.Errorf("%s, one of Cloudflare's, is not read past", a)
					}
				}
			}

			// The gateway, from the same set, in the one place: its own.
			s.Gateway = settings.GatewayConfig{Listen: []string{"http"}, Upstream: "http://127.0.0.1:9"}
			dir := t.TempDir()
			if err := Render(s, dir, "test"); err != nil {
				t.Fatal(err)
			}
			read := func(name string) string {
				b, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			if gwFrom, gwHeader := realIPBlock(read("gateway-proxies.inc")); gwHeader != c.header || !slices.Equal(gwFrom, from) {
				t.Errorf("gateway-proxies.inc says %q over %d ranges, http.inc %q over %d", gwHeader, len(gwFrom), c.header, len(from))
			}
			// Both files are at http scope there, and nginx takes one
			// real_ip_header: with the switch on, the gateway refused its
			// configuration and did not start again.
			if f, h := realIPBlock(read("http.inc")); len(f) > 0 || h != "" {
				t.Errorf("the gateway's http.inc has a real_ip block of its own: %q, %d ranges", h, len(f))
			}
		})
	}
}

func TestCarveOut(t *testing.T) {
	for _, c := range []struct{ cidr, hole, want string }{
		{"10.0.0.0/30", "10.0.0.2/32", "10.0.0.0/31 10.0.0.3/32"},
		{"10.0.0.0/8", "11.0.0.0/16", "10.0.0.0/8"},
		{"10.0.0.0/16", "10.0.0.0/16", "10.0.0.0/16"},
		{"10.0.0.0/16", "10.0.0.0/8", "10.0.0.0/16"},
		{"192.0.2.1", "192.0.2.0/24", "192.0.2.1"}, // a lone address, as the operator wrote it
		{"10.0.0.0/8", "2a06:98c0:3600::/48", "10.0.0.0/8"},
		{"2a06:98c0::/45", "2a06:98c0:6::/48", "2a06:98c0::/46 2a06:98c0:4::/47 2a06:98c0:7::/48"},
	} {
		if got := strings.Join(carveOut(c.cidr, c.hole), " "); got != c.want {
			t.Errorf("carveOut(%s, %s) = %s, want %s", c.cidr, c.hole, got, c.want)
		}
	}
}
