package nginxlog

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/live"
)

// A request the gateway refused for its hostname is nobody's visit.  Its line
// has no challenge in it (fc=0) and says that no gate saw it (bp=1), which is
// what a request that was let in looks like, and it was counted as one: the
// crawler's, the pass holder's and the bypass's.  The name is kept for the
// Gateway tab.
func TestARefusedHostnameIsNobodysVisit(t *testing.T) {
	r, d := crawlerSiteReader(t)
	strip := live.New()
	r.SetLive(strip)
	var renders []string
	r.SetRenderSeen(func(id string, _ time.Time) { renders = append(renders, id) })
	line := func(host, kind string, st int, why, ua string) string {
		return fmt.Sprintf("1798183914.878 site=%s kind=%s fc=0 hp=0 ip=198.51.100.7 ja4= hpuri= bp=1 scheme=https cr= rv=d82ca4363e56 rt=0.000 pv=0 sb=0 sfs= sfd= rh= "+
			"bv= bvid= mo=d8af03284d144e73 mc=sig128 why=%s lp= st=%d bx=1 og= rq=doc ai= pa= ua=%s", host, kind, why, st, ua)
	}
	const googlebot, browser = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0.0.0 Safari/537.36"
	for _, l := range []string{
		line("www.example.test", "", 421, "", googlebot),
		line("www.example.test", "pow", 421, "", browser),
		line("203.0.113.9", "", 421, "", browser),
	} {
		r.onLine(l)
	}
	for k, n := range strip.Snapshot(time.Now()).Last {
		if n != 0 {
			t.Errorf("the live strip has %s = %d for refused requests", live.Names[k], n)
		}
	}
	r.flushOnce(true)
	for _, site := range []string{"www.example.test", "203.0.113.9"} {
		if got := minuteKinds(t, d, site); len(got) != 0 {
			t.Errorf("%s: refused requests are counted as %v", site, got)
		}
	}
	if got := crawlerSiteRows(t, d); len(got) != 0 {
		t.Errorf("the crawlers' page counts refused requests: %v", got)
	}
	if got, want := fmt.Sprint(r.RefusedNames()), "[{www.example.test 2} {203.0.113.9 1}]"; got != want {
		t.Errorf("refused names %s, want %s", got, want)
	}
	if len(renders) != 3 {
		t.Errorf("%d lines told which render nginx runs, want all 3", len(renders))
	}

	// The site's own 421 has a reason in why=, and is a visit like any other.
	r.onLine(line("www.example.test", "", 421, "path", browser))
	r.flushOnce(true)
	if got := minuteKinds(t, d, "www.example.test"); got["total"] != 1 || got["bypass_pass"] != 1 {
		t.Errorf("the site's own 421 is counted as %v", got)
	}
}

// Whoever asks chooses the name: what is held stays bounded, and a name that
// is asked for again and again outlasts any number that are asked for once.
func TestRefusedNamesAreBounded(t *testing.T) {
	r := &Reader{}
	for i := range 5 * refusedNamesMax {
		r.refused.add(fmt.Sprintf("scan-%d.test", i))
		if i%100 == 0 {
			r.refused.add("www.example.test")
		}
	}
	r.refused.add("")
	r.refused.add(strings.Repeat("x", hostnameMax+1))
	names := r.RefusedNames()
	if len(names) > refusedNamesMax || names[0].Host != "www.example.test" || names[0].Count != 25 {
		t.Errorf("%d names, the first %v", len(names), names[0])
	}
	if (*Reader)(nil).RefusedNames() != nil {
		t.Error("no reader has refused names")
	}
}
