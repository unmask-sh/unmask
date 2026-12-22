package classify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/assets"
)

// The literal pre-filter in LookupTag is an optimisation, and an optimisation
// that silently loses a crawler is worse than the cost it saves.  Every real
// UA the upstream list ships as an example must still classify -- run them all
// through the gated path and demand a tag for each.
func TestLiteralGateLosesNoCrawler(t *testing.T) {
	var entries []struct {
		Pattern   string   `json:"pattern"`
		Instances []string `json:"instances"`
	}
	if err := json.Unmarshal(assets.CrawlerUserAgentsJSON, &entries); err != nil {
		t.Fatal(err)
	}
	res := getCrawlerTagREs()

	checked, missed := 0, 0
	for _, e := range entries {
		for _, ua := range e.Instances {
			if ua == "" {
				continue
			}
			checked++
			// The ungated answer is the reference: does any tag regex match?
			want := ""
			for _, tag := range res.tagOrder {
				if re := res.tagRE[tag]; re != nil && re.MatchString(ua) {
					want = tag
					break
				}
			}
			if want == "" {
				continue // not classified either way; the gate is not at fault
			}
			if got := LookupTag(ua); got != want {
				missed++
				if missed <= 3 {
					t.Errorf("gate dropped a crawler: pattern %q ua %.70q -> %q, want %q",
						e.Pattern, ua, got, want)
				}
			}
		}
	}
	if checked < 500 {
		t.Fatalf("only %d instances checked; the list did not load", checked)
	}
	t.Logf("%d 件の実 UA を検証、取りこぼし %d 件 / literal %d 個 + 常時照合パターンあり=%v",
		checked, missed, len(res.gate.lits), res.gate.ungated != nil)
}

// The same for the three categories: behind its gate each says of a
// User-Agent what its joined pattern says -- of every one the list gives as a
// crawler's, in capitals too, of the tools the list does not have, and of
// browsers, which are to be told from them by the gate alone.
func TestCategoryGatesSayWhatThePatternsSay(t *testing.T) {
	var entries []struct {
		Instances []string `json:"instances"`
	}
	if err := json.Unmarshal(assets.CrawlerUserAgentsJSON, &entries); err != nil {
		t.Fatal(err)
	}
	browsers := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
		"Mozilla/5.0 (Linux; Android 12; SO-51B Build/61.1.F.0.2; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/143.0.7499.34 Mobile Safari/537.36 Line/15.20.1/IAB",
	}
	uas := append([]string{
		"Mozilla/5.0 (Linux; Android 11; CUBOT NOTE 20 PRO) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
		"Bot/1.0", "robot", "ubot x", "acubot", "my-fetch.js", "prefetch/2", "fetch",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.0.0 Safari/537.36",
	}, browsers...)
	uas = append(uas, extraUserDev...)
	uas = append(uas, extraService...)
	for _, e := range entries {
		uas = append(uas, e.Instances...)
	}
	res := getCategoryREs()
	for name, g := range map[string]*gatedRE{"search_ai": res.searchAI, "service": res.service, "user_dev": res.userDev} {
		matched := 0
		for _, ua := range uas {
			for _, ua := range []string{ua, strings.ToUpper(ua), strings.ToLower(ua)} {
				want := g.re.MatchString(ua)
				if got := g.MatchString(ua); got != want {
					t.Errorf("%s: %.80q: %v behind the gate, %v by the pattern", name, ua, got, want)
				}
				if want {
					matched++
				}
			}
		}
		if matched < 20 {
			t.Errorf("%s: %d User-Agents match, which proves little", name, matched)
		}
		for _, ua := range browsers {
			if g.passes(ua) {
				t.Errorf("%s: the gate lets a browser through to the pattern: %q", name, ua)
			}
		}
	}
}

func TestLiteralInIsInEveryMatch(t *testing.T) {
	for pattern, want := range map[string]string{
		`Googlebot\/`:             "googlebot/",
		`Ahrefs(Bot|SiteAudit)`:   "ahrefs",
		`[wW]get`:                 "get",
		`S[eE][mM]rushBot`:        "rushbot",
		`(sistrix|SISTRIX) [cC]r`: "",
		`FooBot|Bar`:              "",
		`(Foo)?BarBot`:            "barbot",
		`Colou?rBot`:              "colo",
		`Ab{0,3}cd`:               "cd",
		`x.{0,100}yz`:             "yz",
		`(ab)+c`:                  "ab",
		`Y!J`:                     "y!j",
		`a`:                       "",
		`(?!x)`:                   "",
	} {
		if got := literalIn(pattern); got != want {
			t.Errorf("literalIn(%q) = %q, want %q", pattern, got, want)
		}
	}
}
