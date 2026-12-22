package aiagents_test

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/aiagents"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// The User-Agents the vendors document, and what comes with them.
func TestMatchReadsTheVendorsUserAgents(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)":                                                                                                                          "GPTBot",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.3; +https://openai.com/searchbot":                                             "OAI-SearchBot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot":                                                                                                                       "ChatGPT-User",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)":                                                                                                                         "ClaudeBot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)":                                                                                                                     "Claude-User",
		"Claude-User (claude-code/2.1.4; +https://support.anthropic.com/)":                                                                                                                                                                "Claude-User",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36 (compatible; Google-GeminiNotebook; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-gemininotebook)": "Google-GeminiNotebook",
		"Mozilla/5.0 (compatible; Google-NotebookLM)": "Google-GeminiNotebook",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent) Chrome/138.0.0.0 Safari/537.36": "Google-Agent",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amzn-SearchBot/0.1) Chrome/119.0.6045.214 Safari/537.36":                                                                                       "Amzn-SearchBot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-Training/1.0; +https://docs.mistral.ai/robots)":                                                                                      "MistralAI-Training",
		"CCBot/2.0 (https://commoncrawl.org/faq/)":                                                  "CCBot",
		"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)": "meta-externalagent",
		"DuckAssistBot/1.2; (+http://duckduckgo.com/duckassistbot.html)":                            "DuckAssistBot",
		"Mozilla/5.0 (compatible) AI2Bot (+https://www.allenai.org/crawler)":                        "AI2Bot",
		"gptbot/1.0": "GPTBot", // in any letter case, as the crawler list matches
		"":           "",
		"GPT":        "",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36": "",
		// Search engines, whose reads serve an AI too: left out on purpose.
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                                                                        "",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)":                                                                         "",
		"Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)": "",
		// A name inside another word is not that name.
		"ThankYouBot/1.0": "",
	} {
		got := ""
		if c := aiagents.Match(ua); c != nil {
			got = c.Name
		}
		if got != want {
			t.Errorf("Match(%q) = %q, want %q", ua, got, want)
		}
	}
}

// Claude Code reads a page from its user's computer, so its address is on
// nobody's list.
func TestOnUserMachine(t *testing.T) {
	cu, cb := aiagents.ByName("Claude-User"), aiagents.ByName("ClaudeBot")
	if cu == nil || cb == nil {
		t.Fatal("no Claude-User or ClaudeBot in the table")
	}
	if !cu.OnUserMachine("Claude-User (claude-code/2.1.4; +https://support.anthropic.com/)") {
		t.Error("Claude Code is not recognised")
	}
	if cu.OnUserMachine("Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)") {
		t.Error("Claude-User itself reads as Claude Code")
	}
	if cb.OnUserMachine("ClaudeBot claude-code/2.1.4") {
		t.Error("ClaudeBot does not run on anybody's computer")
	}
}

// Every entry holds together, with the crawler list and with the address
// lists: a name the other pages use, a pattern that is in the list, a list of
// addresses that exists.
func TestCrawlersAgreeWithTheListsTheyName(t *testing.T) {
	inList := map[string]bool{}
	for _, entries := range classify.UpstreamRescueList() {
		for _, e := range entries {
			inList[e.Pattern] = true
		}
	}
	known := map[aiagents.Purpose]bool{}
	for _, p := range aiagents.Purposes {
		known[p] = true
	}
	names, tokens := map[string]bool{}, []string{}
	for _, c := range aiagents.Crawlers {
		if names[c.Name] {
			t.Errorf("%s is listed twice", c.Name)
		}
		names[c.Name] = true
		if c.Company == "" || !known[c.Purpose] || len(c.Tokens) == 0 {
			t.Errorf("%s: company %q, purpose %q, tokens %q", c.Name, c.Company, c.Purpose, c.Tokens)
		}
		if len(c.Name) > 48 {
			t.Errorf("%s is wider than the column that keeps it", c.Name)
		}
		tokens = append(tokens, c.Tokens...)
		if c.Pattern != "" {
			if !inList[c.Pattern] {
				t.Errorf("%s: the crawler list has no pattern %q", c.Name, c.Pattern)
			}
			if n := classify.CrawlerNameFromPattern(c.Pattern); n != c.Name {
				t.Errorf("%s: the other pages call it %q", c.Name, n)
			}
		}
		if c.RangeOf != "" {
			if published, _ := nginxconf.CrawlerVendorRange(c.RangeOf, "192.0.2.1"); !published {
				t.Errorf("%s: no address list goes by the name %q", c.Name, c.RangeOf)
			}
		} else if c.Pattern != "" {
			if published, _ := nginxconf.CrawlerVendorRange(c.Name, "192.0.2.1"); published {
				t.Errorf("%s has an address list and is not checked against it", c.Name)
			}
		}
	}
	// One name must not hide another: Match takes the first that fits.
	for i, a := range tokens {
		for j, b := range tokens {
			if i != j && strings.HasPrefix(strings.ToLower(b), strings.ToLower(a)) {
				t.Errorf("the token %q hides %q", a, b)
			}
		}
	}
}

// Held against the User-Agents the crawler list records for each of its
// entries: an AI crawler's read as that crawler, and nobody else's as one.
func TestMatchAgainstTheCrawlerList(t *testing.T) {
	raw, err := os.ReadFile("../../assets/crawler-user-agents.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []struct {
		Pattern   string   `json:"pattern"`
		Instances []string `json:"instances"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	ours := map[string]string{`PerplexityUser`: "Perplexity-User"}
	for _, c := range aiagents.Crawlers {
		if c.Pattern != "" {
			ours[c.Pattern] = c.Name
		}
	}
	seen := 0
	for _, e := range list {
		for _, ua := range e.Instances {
			got := ""
			if c := aiagents.Match(ua); c != nil {
				got = c.Name
			}
			if got != ours[e.Pattern] {
				t.Errorf("%s: Match(%q) = %q, want %q", e.Pattern, ua, got, ours[e.Pattern])
			}
			if got != "" {
				seen++
			}
		}
	}
	if seen < 15 {
		t.Errorf("only %d User-Agents of the list name an AI crawler: the list moved, or the test reads it wrong", seen)
	}
}

func TestServicesAreWellFormed(t *testing.T) {
	id := regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	host := regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
	seen := map[string]string{}
	claim := func(kind, v, by string) {
		if o := seen[kind+v]; o != "" {
			t.Errorf("%s %q is both %s's and %s's", kind, v, o, by)
		}
		seen[kind+v] = by
	}
	for _, s := range aiagents.Services {
		if !id.MatchString(s.ID) || s.Name == "" || s.Company == "" || len(s.Hosts) == 0 {
			t.Errorf("%+v is incomplete", s)
		}
		if aiagents.ServiceByID(s.ID) == nil {
			t.Errorf("%s is not found by its id", s.ID)
		}
		claim("id ", s.ID, s.Name)
		for _, h := range append(append([]string{}, s.Hosts...), s.Apps...) {
			// Hosts and packages are keys of one nginx map; past 46 bytes
			// one no longer fits nginx's default hash bucket.
			if !host.MatchString(h) || strings.HasPrefix(h, "www.") || len(h) > 46 {
				t.Errorf("%s: %q", s.Name, h)
			}
			claim("host ", h, s.Name)
		}
		for _, u := range s.UTM {
			if u != strings.ToLower(u) || strings.ContainsAny(u, " %;{}\"'$") || len(u) > 46 {
				t.Errorf("%s: utm_source %q", s.Name, u)
			}
			claim("utm ", u, s.Name)
		}
	}
}

func BenchmarkMatchBrowser(b *testing.B) {
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if aiagents.Match(ua) != nil {
			b.Fatal("a browser is no crawler")
		}
	}
}
