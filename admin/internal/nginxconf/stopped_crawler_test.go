package nginxconf

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// shippedPresets: the published lists a new install turns on.
func shippedPresets(t *testing.T) []string {
	t.Helper()
	def, err := settings.LoadFromYAML("")
	if err != nil {
		t.Fatal(err)
	}
	return slices.Clone(def.Nginx.BypassIPEnabledPresets)
}

// ownPrefix: a prefix of list id that no list of others has.
func ownPrefix(t *testing.T, id string, others ...string) string {
	t.Helper()
	taken := map[string]bool{}
	for _, p := range FlattenBypassPresets(slices.DeleteFunc(slices.Clone(others), func(o string) bool { return o == id })) {
		taken[p] = true
	}
	for _, p := range bypassIPGroupByID(id).Prefixes() {
		if !taken[p] {
			return p
		}
	}
	t.Fatalf("list %s has no prefix of its own", id)
	return ""
}

// What the UA filter's Stop does to the published lists, on an install that
// has them turned on and on one where the UA filter turned them on.
func TestStoppedCrawlerTakesItsListOut(t *testing.T) {
	pinDataAge(t, time.Hour)
	stop := func(pats ...string) func(*settings.Nginx) {
		return func(n *settings.Nginx) {
			n.SearchBots.UpstreamPatternMode = map[string]string{}
			for _, p := range pats {
				n.SearchBots.UpstreamPatternMode[p] = classify.GroupModeBlack
			}
		}
	}
	stopGroup := func(cat string) func(*settings.Nginx) {
		return func(n *settings.Nginx) {
			n.SearchBots.UpstreamGroupMode = map[string]string{cat: classify.GroupModeBlack}
		}
	}
	google := []string{"google-common", "google-special", "google-user-triggered"}
	cases := []struct {
		name string
		set  func(*settings.Nginx)
		// what leaves the lists that pass; everything else stays
		explicit, derived []string
	}{
		{"nothing stopped", func(*settings.Nginx) {}, nil, nil},
		{"one crawler, a list of its own", stop("GPTBot"), []string{"openai-gptbot"}, []string{"openai-gptbot"}},
		{"one crawler of a list others use", stop("[cC]laude[bB]ot"), []string{"claude"}, []string{"claude"}},
		// Google's training word is no crawler: the group's one-click stop
		// takes the trainers' lists, and neither Google's nor Apple's.
		{"the training group", stopGroup("ai-training"), []string{"ccbot", "claude", "openai-gptbot"}, []string{"ccbot", "claude", "openai-gptbot"}},
		// A search engine keeps its list.  The derived ones are as they were:
		// Google's lists are not derived, and its crawlers pass by name.
		{"another of the search engine's", stop("AdsBot-Google([^-]|$)"), nil, google},
		{"the search engines", stopGroup("search-engine"),
			append([]string{"amazonbot", "amzn-searchbot", "applebot", "bing", "duckassistbot", "duckduckbot", "mistralai-index"}, google...),
			append([]string{"amazonbot", "amzn-searchbot", "applebot", "bing", "duckassistbot", "duckduckbot", "mistralai-index"}, google...)},
	}
	for _, c := range cases {
		for _, install := range []struct {
			what string
			n    settings.Nginx
			gone []string
		}{
			{"turned on", settings.Nginx{BypassIPEnabledPresets: shippedPresets(t)}, c.explicit},
			{"derived", settings.Nginx{}, c.derived},
		} {
			before := EffectiveBypassIPPresets(install.n)
			c.set(&install.n)
			got := EffectiveBypassIPPresets(install.n)
			want := slices.DeleteFunc(slices.Clone(before), func(id string) bool { return slices.Contains(install.gone, id) })
			if !slices.Equal(got, want) {
				t.Errorf("%s, lists %s: passing\n  %v\nwant\n  %v", c.name, install.what, got, want)
			}
			if len(before)-len(want) != len(install.gone) {
				t.Errorf("%s, lists %s: %v were not all on before: %v", c.name, install.what, install.gone, before)
			}
		}
	}
}

// The render of a stopped crawler: its addresses are in neither bypass list,
// and the crawlers that shared the list are held to them by name.
func TestStoppedCrawlerRender(t *testing.T) {
	shipped := shippedPresets(t)
	probe := ownPrefix(t, "claude", shipped...)
	conf, rt := renderGate(t, time.Hour, func(s *settings.Settings) {
		s.Nginx.BypassIPEnabledPresets = shipped
		s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{"[cC]laude[bB]ot": classify.GroupModeBlack}
	})
	if strings.Contains(block(t, conf, bypassGeo), "    "+probe+" ") || strings.Contains(rt, "\n"+probe+"\n") {
		t.Errorf("ClaudeBot stopped: its vendor's %s still passes whatever comes from it", probe)
	}
	if other := ownPrefix(t, "openai-gptbot", shipped...); !strings.Contains(rt, "\n"+other+"\n") {
		t.Errorf("ClaudeBot stopped: %s, another vendor's, left the list", other)
	}
	uas, geo := block(t, conf, gatedUAMap), block(t, conf, gatedGeo("claude"))
	if !strings.Contains(geo, "    "+probe+" 1;") {
		t.Errorf("the vendor's gate lacks %s:\n%.300s", probe, geo)
	}
	plain := block(t, conf, plainUAMap)
	for _, pat := range []string{"Claude-User", "Claude-SearchBot", "Claude-Web", "anthropic-ai"} {
		if !strings.Contains(uas, uaKey(pat)+` "claude";`) {
			t.Errorf("%s is not held to its vendor's addresses:\n%s", pat, uas)
		}
		if strings.Contains(plain, uaKey(pat)) {
			t.Errorf("%s passes by its name alone: anyone can take it", pat)
		}
	}
	if strings.Contains(uas, uaKey("[cC]laude[bB]ot")) || strings.Contains(plain, uaKey("[cC]laude[bB]ot")) {
		t.Errorf("the stopped crawler is still let through by name")
	}
}

// An install where no crawler is stopped renders nothing of this: the words
// of a robots.txt set to Stop are no crawler either.
func TestNothingStoppedRendersNothingNew(t *testing.T) {
	shipped := shippedPresets(t)
	for name, mutate := range map[string]func(*settings.Nginx){
		"as shipped":                 func(*settings.Nginx) {},
		"a crawler at normal checks": func(n *settings.Nginx) { n.SearchBots.UpstreamPatternMode = map[string]string{"GPTBot": "none"} },
		"a crawler with no list":     func(n *settings.Nginx) { n.SearchBots.UpstreamPatternMode = map[string]string{"Bytespider": "black"} },
		"a robots.txt word": func(n *settings.Nginx) {
			n.SearchBots.UpstreamPatternMode = map[string]string{"Google-Extended": "black"}
		},
		"a stop row of one's own": func(n *settings.Nginx) { n.ChallengeTargets.Extra = []string{"bot"} },
	} {
		conf, rt := renderGate(t, time.Hour, func(s *settings.Settings) {
			s.Nginx.BypassIPEnabledPresets = shipped
			mutate(&s.Nginx)
		})
		for _, v := range []string{"$unmask_stopped_", "$unmask_not_stopped", "$unmask_bypass_ip_listed"} {
			if strings.Contains(conf, v) {
				t.Errorf("%s: the render has %s", name, v)
			}
		}
		if !strings.Contains(conf, `map "$unmask_bypass_ip_rt:$unmask_bypass_ip_static" $is_bypass_ip {`) {
			t.Errorf("%s: the bypass is drawn another way", name)
		}
		for _, id := range shipped {
			if p := ownPrefix(t, id); !strings.Contains(rt, "\n"+p+"\n") {
				t.Errorf("%s: list %s no longer passes", name, id)
			}
		}
	}
}
