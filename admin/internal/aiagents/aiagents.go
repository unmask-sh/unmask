// Package aiagents names the AI companies' crawlers and the AI services that
// send people on: which company a crawler belongs to, what it says it reads a
// page for, and which Referer or utm_source a service's links arrive with.
//
// It is what the "read by AI" page counts by (/unmask/admin/ai-reads/).  It
// decides nothing: whether a crawler is let through is the crawler list's
// (classify) and the settings' to say, and a name added here changes no
// request's treatment.  That is also why it is a table of its own.  A name
// added to the crawler list is let through by that name, so a crawler the
// list does not carry -- one whose vendor names it and gives nothing to check
// it by, such as MistralAI-Training -- can be named here and not there.
//
// What a crawler is for is taken from its vendor's own page where there is
// one, not from its name: the crawler list files a crawler under one tag of
// several, which puts a crawler that answers a person's question beside the
// ones that build a search index.
//
// Left out on purpose: the crawlers whose reads serve a search engine and an
// AI alike (Googlebot, bingbot, Applebot), because nothing in the request
// tells which of the two a page was read for.
//
// No dependency on another package of this module, so the log reader, the
// renderer and the pages can all use it.
package aiagents

// Purpose is what a crawler reads a page for.
type Purpose string

const (
	// Train: the page becomes material a model is trained on.
	Train Purpose = "train"
	// Search: the page goes into an index an AI searches.
	Search Purpose = "search"
	// Answer: a person asked the AI something, and it reads the page there
	// and then.
	Answer Purpose = "answer"
)

// Purposes lists the purposes in display order.
var Purposes = []Purpose{Train, Search, Answer}

// Crawler is one AI crawler.
type Crawler struct {
	// Name: as the admin shows it.  For a crawler the crawler list has, the
	// name the other pages call it by (classify.CrawlerNameFromPattern).
	Name string
	// Tokens: what its User-Agent carries, the current one first.
	Tokens []string
	// Company: whose crawler it is.
	Company string
	Purpose Purpose
	// Pattern: its entry in the crawler list, "" when the list has none --
	// what its pass / normal / stop setting is kept under.
	Pattern string
	// RangeOf: the crawler name whose published addresses its requests are
	// checked against (nginxconf.CrawlerVendorRange), "" when unmask has no
	// list to check them against.
	RangeOf string
	// RangePart: the list RangeOf names is one of several its vendor sends
	// this crawler from.  An address inside it is the vendor's; one outside
	// it is not thereby an impostor.
	RangePart bool
}

// Checkable reports whether an address outside the crawler's list says that
// the request was not the crawler's.
func (c *Crawler) Checkable() bool { return c.RangeOf != "" && !c.RangePart }

// Crawlers is every AI crawler the page counts, by company.
var Crawlers = []Crawler{
	// https://developers.openai.com/api/docs/bots
	{Name: "GPTBot", Tokens: []string{"GPTBot"}, Company: "OpenAI", Purpose: Train, Pattern: `GPTBot`, RangeOf: "GPTBot"},
	{Name: "OAI-SearchBot", Tokens: []string{"OAI-SearchBot"}, Company: "OpenAI", Purpose: Search, Pattern: `OAI-SearchBot`, RangeOf: "OAI-SearchBot"},
	{Name: "ChatGPT-User", Tokens: []string{"ChatGPT-User"}, Company: "OpenAI", Purpose: Answer, Pattern: `ChatGPT-User`, RangeOf: "ChatGPT-User"},

	// One list of addresses for the three (claude.com/crawling/bots.json).
	{Name: "ClaudeBot", Tokens: []string{"ClaudeBot"}, Company: "Anthropic", Purpose: Train, Pattern: `[cC]laude[bB]ot`, RangeOf: "ClaudeBot"},
	{Name: "Claude-SearchBot", Tokens: []string{"Claude-SearchBot"}, Company: "Anthropic", Purpose: Search, Pattern: `Claude-SearchBot`, RangeOf: "Claude-SearchBot"},
	{Name: "Claude-User", Tokens: []string{"Claude-User"}, Company: "Anthropic", Purpose: Answer, Pattern: `Claude-User`, RangeOf: "Claude-User"},

	// https://developers.google.com/crawling/docs/crawlers-fetchers/google-user-triggered-fetchers
	// Google-Agent has a list of its own.  The other user-triggered fetchers
	// come from two more, of which unmask loads one
	// (iprange/user-triggered-fetchers.json).
	{Name: "Google-GeminiNotebook", Tokens: []string{"Google-GeminiNotebook", "Google-NotebookLM"}, Company: "Google", Purpose: Answer, RangeOf: "Google-Read-Aloud", RangePart: true},
	{Name: "Google-Agent", Tokens: []string{"Google-Agent"}, Company: "Google", Purpose: Answer, Pattern: `Google-Agent`, RangeOf: "Google-Agent"},
	{Name: "Gemini-Deep-Research", Tokens: []string{"Gemini-Deep-Research"}, Company: "Google", Purpose: Answer, Pattern: `Gemini-Deep-Research`},

	// https://docs.perplexity.ai/guides/bots
	{Name: "PerplexityBot", Tokens: []string{"PerplexityBot"}, Company: "Perplexity", Purpose: Search, Pattern: `PerplexityBot\/`, RangeOf: "PerplexityBot"},
	{Name: "Perplexity-User", Tokens: []string{"Perplexity-User", "PerplexityUser"}, Company: "Perplexity", Purpose: Answer, Pattern: `Perplexity-User`, RangeOf: "Perplexity-User"},

	// https://developers.facebook.com/documentation/sharing/webmasters/web-crawlers
	{Name: "meta-externalagent", Tokens: []string{"meta-externalagent"}, Company: "Meta", Purpose: Train, Pattern: `meta-externalagent\/`},
	{Name: "meta-webindexer", Tokens: []string{"meta-webindexer"}, Company: "Meta", Purpose: Search, Pattern: `meta-webindexer`},

	// https://developer.amazon.com/amazonbot: a list for each.
	{Name: "Amazonbot", Tokens: []string{"Amazonbot"}, Company: "Amazon", Purpose: Train, Pattern: `Amazonbot`, RangeOf: "Amazonbot"},
	{Name: "Amzn-SearchBot", Tokens: []string{"Amzn-SearchBot"}, Company: "Amazon", Purpose: Search, Pattern: `Amzn-SearchBot`, RangeOf: "Amzn-SearchBot"},
	{Name: "Amzn-User", Tokens: []string{"Amzn-User"}, Company: "Amazon", Purpose: Answer, Pattern: `Amzn-User`, RangeOf: "Amzn-User"},

	{Name: "Bytespider", Tokens: []string{"Bytespider"}, Company: "ByteDance", Purpose: Train, Pattern: `Bytespider`},

	// https://duckduckgo.com/duckduckgo-help-pages/results/duckassistbot
	{Name: "DuckAssistBot", Tokens: []string{"DuckAssistBot"}, Company: "DuckDuckGo", Purpose: Answer, Pattern: `DuckAssistBot`, RangeOf: "DuckAssistBot"},

	// https://docs.mistral.ai/robots: a list for each but the first.
	{Name: "MistralAI-Training", Tokens: []string{"MistralAI-Training"}, Company: "Mistral", Purpose: Train},
	{Name: "MistralAI-Index", Tokens: []string{"MistralAI-Index"}, Company: "Mistral", Purpose: Search, Pattern: `MistralAI-Index`, RangeOf: "MistralAI-Index"},
	{Name: "MistralAI-User", Tokens: []string{"MistralAI-User"}, Company: "Mistral", Purpose: Answer, Pattern: `MistralAI-User`, RangeOf: "MistralAI-User"},

	{Name: "YouBot", Tokens: []string{"YouBot"}, Company: "You.com", Purpose: Search, Pattern: `YouBot`},
	{Name: "cohere-ai", Tokens: []string{"cohere-ai"}, Company: "Cohere", Purpose: Train, Pattern: `cohere-ai`},
	// https://commoncrawl.org/ccbot
	{Name: "CCBot", Tokens: []string{"CCBot"}, Company: "Common Crawl", Purpose: Train, Pattern: `CCBot`, RangeOf: "CCBot"},
	{Name: "Diffbot", Tokens: []string{"Diffbot"}, Company: "Diffbot", Purpose: Train, Pattern: `Diffbot\/`},
	{Name: "AI2Bot", Tokens: []string{"AI2Bot"}, Company: "Ai2", Purpose: Train},
	{Name: "PanguBot", Tokens: []string{"PanguBot"}, Company: "Huawei", Purpose: Train},
	{Name: "SBIntuitionsBot", Tokens: []string{"SBIntuitionsBot"}, Company: "SB Intuitions", Purpose: Train, Pattern: `SBIntuitionsBot\/`},
}

// Service is one AI service people come from: a chat or a search whose
// answers link to pages.
type Service struct {
	// ID: what the access log's ai= field carries, [a-z0-9]+.
	ID string
	// Name: as the admin shows it.
	Name string
	// Company: whose service it is, spelled as Crawler.Company is where the
	// company has a crawler too.
	Company string
	// Hosts: the hosts its Referer names, without "www.".
	Hosts []string
	// Apps: the Android packages its app names in a Referer of the form
	// android-app://<package>/.
	Apps []string
	// UTM: the utm_source values its links carry.
	UTM []string
}

// Services is every AI service whose arrivals the page counts.
//
// A link names where it came from in two ways.  The Referer is the browser's
// doing and is lost when an app hands the link to the browser; utm_source is
// the service's own mark on the link, and only some of them write one
// (ChatGPT does, and has stopped and started again).  Neither is there for
// every visit, so what is counted is a lower bound, and the page says so.
var Services = []Service{
	{ID: "chatgpt", Name: "ChatGPT", Company: "OpenAI", Hosts: []string{"chatgpt.com", "chat.openai.com"}, Apps: []string{"com.openai.chatgpt"}, UTM: []string{"chatgpt.com", "openai"}},
	{ID: "claude", Name: "Claude", Company: "Anthropic", Hosts: []string{"claude.ai"}, Apps: []string{"com.anthropic.claude"}, UTM: []string{"claude.ai"}},
	{ID: "gemini", Name: "Gemini", Company: "Google", Hosts: []string{"gemini.google.com"}, Apps: []string{"com.google.android.apps.bard"}, UTM: []string{"gemini"}},
	{ID: "perplexity", Name: "Perplexity", Company: "Perplexity", Hosts: []string{"perplexity.ai"}, Apps: []string{"ai.perplexity.app.android"}, UTM: []string{"perplexity", "perplexity.ai"}},
	{ID: "copilot", Name: "Copilot", Company: "Microsoft", Hosts: []string{"copilot.microsoft.com", "copilot.cloud.microsoft", "copilot.com"}, Apps: []string{"com.microsoft.copilot"}, UTM: []string{"copilot.com"}},
	{ID: "metaai", Name: "Meta AI", Company: "Meta", Hosts: []string{"meta.ai"}},
	{ID: "grok", Name: "Grok", Company: "xAI", Hosts: []string{"grok.com"}, Apps: []string{"ai.x.grok"}},
	{ID: "deepseek", Name: "DeepSeek", Company: "DeepSeek", Hosts: []string{"chat.deepseek.com"}, Apps: []string{"com.deepseek.chat"}},
	{ID: "mistral", Name: "Mistral", Company: "Mistral", Hosts: []string{"chat.mistral.ai"}},
	{ID: "duckai", Name: "Duck.ai", Company: "DuckDuckGo", Hosts: []string{"duck.ai"}},
	{ID: "you", Name: "You.com", Company: "You.com", Hosts: []string{"you.com"}},
	{ID: "poe", Name: "Poe", Company: "Quora", Hosts: []string{"poe.com"}},
	{ID: "kimi", Name: "Kimi", Company: "Moonshot AI", Hosts: []string{"kimi.com", "kimi.moonshot.cn"}},
	{ID: "doubao", Name: "Doubao", Company: "ByteDance", Hosts: []string{"doubao.com"}},
	{ID: "felo", Name: "Felo", Company: "Felo", Hosts: []string{"felo.ai"}},
	{ID: "genspark", Name: "Genspark", Company: "Genspark", Hosts: []string{"genspark.ai"}},
}

// claudeCode is what the User-Agent of Claude Code carries beside
// Claude-User: "Claude-User (claude-code/<version>; ...)".  It fetches a page
// from the computer it runs on, so its requests come from the address of
// whoever uses it and from nowhere on Anthropic's list.
const claudeCode = "claude-code/"

// OnUserMachine reports whether a request of crawler c's comes from its
// user's own computer and not from the company's servers, by its User-Agent.
// An address off the company's list then says nothing.
func (c *Crawler) OnUserMachine(ua string) bool {
	return c.Name == "Claude-User" && indexFold(ua, claudeCode) >= 0
}

var (
	crawlerByName = map[string]*Crawler{}
	serviceByID   = map[string]*Service{}
	// byFirst: the crawlers' tokens under their first letter in lower case.
	byFirst [256][]tokenOf
)

type tokenOf struct {
	token   string
	crawler *Crawler
}

func init() {
	for i := range Crawlers {
		c := &Crawlers[i]
		crawlerByName[c.Name] = c
		for _, t := range c.Tokens {
			f := lower(t[0])
			byFirst[f] = append(byFirst[f], tokenOf{token: t, crawler: c})
		}
	}
	for i := range Services {
		serviceByID[Services[i].ID] = &Services[i]
	}
}

// ByName returns the crawler of that name, nil when there is none.
func ByName(name string) *Crawler { return crawlerByName[name] }

// ServiceByID returns the service with that id, nil when there is none.
func ServiceByID(id string) *Service { return serviceByID[id] }

// Match returns the AI crawler ua names, nil when it names none: the first of
// the tokens that starts a word of it, in any letter case -- the way the
// crawler list's patterns are matched.
//
// It runs on every line of the access log, so it looks only where a word
// starts, and allocates nothing.
func Match(ua string) *Crawler {
	inWord := false
	for i := 0; i < len(ua); i++ {
		c := ua[i]
		if !alnum(c) {
			inWord = false
			continue
		}
		if inWord {
			continue
		}
		inWord = true
		for _, t := range byFirst[lower(c)] {
			if hasPrefixFold(ua[i:], t.token) {
				return t.crawler
			}
		}
	}
	return nil
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// hasPrefixFold: s starts with prefix, ASCII letter case aside.
func hasPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if lower(s[i]) != lower(prefix[i]) {
			return false
		}
	}
	return true
}

// indexFold: where sub starts in s, ASCII letter case aside; -1 for nowhere.
func indexFold(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if hasPrefixFold(s[i:], sub) {
			return i
		}
	}
	return -1
}
