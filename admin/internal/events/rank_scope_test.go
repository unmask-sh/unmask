package events

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"
)

// rankingsOfFour is the hunt's rankings, each as the numbers of the clients it
// lists for a site and hosts, over a log of one client per site and host.  The
// four are told apart by every column ranked: the address (.1 to .4), the
// fingerprint, the name and the lineage all end in the client's number, and
// its network is that number too.
func rankingsOfFour(t *testing.T) map[string]func(site string, hosts []string) ([]string, error) {
	t.Helper()
	d := asnTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	clients := []struct{ n, site, host string }{
		{"1", "a.example", "web1"},
		{"2", "a.example", "web2"},
		{"3", "b.example", "web1"},
		{"4", "b.example", "web2"},
	}
	for _, c := range clients {
		for _, phase := range []Phase{PhaseServe, PhaseBVRebind} {
			if err := Insert(ctx, d, &Event{
				Site: c.site, Host: c.host, IPPacked: PackIP("192.0.2." + c.n), UserAgent: "ua" + c.n, JA4: "ja4-" + c.n,
				Phase: string(phase), Payload: map[string]any{"lineage": "lin" + c.n}, OccurredAt: now,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	resolve := func(ip string) (uint, string) {
		n, _ := strconv.Atoi(ip[len(ip)-1:])
		return uint(n), "net" + ip[len(ip)-1:]
	}
	last := func(s string) string { return s[len(s)-1:] }
	keys := func(rows []RankRow, err error) ([]string, error) {
		var out []string
		for _, r := range rows {
			out = append(out, last(r.Key))
		}
		return out, err
	}
	return map[string]func(site string, hosts []string) ([]string, error){
		"ip":  func(s string, h []string) ([]string, error) { return keys(RankByIP(ctx, d, 60, 10, s, h)) },
		"ja4": func(s string, h []string) ([]string, error) { return keys(RankByJA4(ctx, d, 60, 10, s, h)) },
		"ua":  func(s string, h []string) ([]string, error) { return keys(RankByUA(ctx, d, 60, 10, s, h)) },
		"network": func(s string, h []string) ([]string, error) {
			rows, err := RankByASN(ctx, d, 60, 10, s, h, resolve)
			var out []string
			for _, r := range rows {
				out = append(out, last(r.Org))
			}
			return out, err
		},
		"addresses of a network": func(s string, h []string) ([]string, error) {
			var out []string
			for n := uint(1); n <= 4; n++ {
				ips, _, _, err := IPsInASN(ctx, d, 60, n, s, h, resolve)
				if err != nil {
					return nil, err
				}
				for _, ip := range ips {
					out = append(out, last(ip))
				}
			}
			return out, nil
		},
		"lineage": func(s string, h []string) ([]string, error) {
			rows, err := RankByRebindLineage(ctx, d, 60, 10, s, h)
			var out []string
			for _, r := range rows {
				out = append(out, last(r.Lineage))
			}
			return out, err
		},
	}
}

// rankScopeCase is what is picked in the top bar, and the clients that leaves.
type rankScopeCase struct {
	name  string
	site  string
	hosts []string
	want  []string
}

func checkRankScope(t *testing.T, rankings map[string]func(string, []string) ([]string, error), cases []rankScopeCase) {
	t.Helper()
	for _, c := range cases {
		for name, rank := range rankings {
			got, err := rank(c.site, c.hosts)
			if err != nil {
				t.Errorf("%s, the %s ranking: %v", c.name, name, err)
				continue
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("%s: the %s ranking lists clients %v, want %v", c.name, name, got, c.want)
			}
		}
	}
}

// The rankings stand above a log narrowed to a site and to hosts, with a ban
// button on their rows: another site's visitor among them reads as this
// site's.  Each of them follows the pick.
func TestRankingsFollowTheSiteAndTheHosts(t *testing.T) {
	checkRankScope(t, rankingsOfFour(t), []rankScopeCase{
		{"nothing picked", "", nil, []string{"1", "2", "3", "4"}},
		{"a site", "a.example", nil, []string{"1", "2"}},
		{"a host", "", []string{"web1"}, []string{"1", "3"}},
		{"both hosts", "", []string{"web1", "web2"}, []string{"1", "2", "3", "4"}},
		{"a site and a host", "b.example", []string{"web2"}, []string{"4"}},
	})
}
