package assets

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

type crawlerEntry struct {
	Pattern string   `json:"pattern"`
	Tags    []string `json:"tags"`
	// OverUpstream: in our file only, why an entry upstream has too is ours.
	OverUpstream string `json:"over_upstream"`
}

func decodeCrawlers(t *testing.T, raw []byte) []crawlerEntry {
	t.Helper()
	var out []crawlerEntry
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

// TestCrawlerSupplementMerged: the shipped list is upstream + our supplement.
// The supplement exists because upstream carries Slack / Twitter / Facebook /
// Discord link-preview bots but not several that are ordinary in Japan --
// Chatwork above all -- so a site using the defaults quietly challenged the
// preview fetcher and links posted in chat rendered bare.  Whitelisting one
// class of unfurler and not another is the inconsistency this closes.
// Mattermost-Bot is the same case from self-hosted chat: every Mattermost
// server fetches its own previews, so there is no vendor range to verify by,
// and its UA stands on the same footing as upstream's Mastodon entry.
// Cardyb is Bluesky's link-card fetcher: a post linking a protected page got
// the challenge page for its card.  HatchFeed says "link preview" in its UA
// and names agent.meta.ai, and was challenged like the others.
func TestCrawlerSupplementMerged(t *testing.T) {
	merged := decodeCrawlers(t, CrawlerUserAgentsJSON)
	upstream := decodeCrawlers(t, upstreamCrawlerUAJSON)
	extra := decodeCrawlers(t, unmaskCrawlerUAJSON)

	have := map[string][]string{}
	for _, e := range merged {
		have[e.Pattern] = e.Tags
	}
	if len(have) != len(merged) {
		t.Errorf("merged has %d entries for %d patterns", len(merged), len(have))
	}
	for _, e := range append(upstream, extra...) {
		if _, ok := have[e.Pattern]; !ok {
			t.Errorf("%q is not in the merged list", e.Pattern)
		}
	}
	// The supplement must reach the merged list...
	for _, want := range []string{"ChatWork LinkPreview", "WebexTeams", "NotionEmbedder", "Mattermost-Bot", "Cardyb", "HatchFeed"} {
		tags, ok := have[want]
		if !ok {
			t.Errorf("%q missing from the shipped crawler list", want)
			continue
		}
		// ...tagged like the upstream unfurlers, so it lands in the same group
		// and the UA-filter tab can switch it off with them.
		if len(tags) != 1 || tags[0] != "social-preview" {
			t.Errorf("%q tags = %v, want [social-preview]", want, tags)
		}
	}
	// OAI-AdsBot is no unfurler: it reads the landing page of an ad submitted
	// to ChatGPT, and sits where upstream puts AdsBot-Google.
	if tags := have["OAI-AdsBot"]; len(tags) != 1 || tags[0] != "advertising" {
		t.Errorf("OAI-AdsBot tags = %v, want [advertising]", tags)
	}
	// Qwantbot is a search engine's crawler that upstream knows only by its
	// older name, Qwantify: it goes in with the search engines.
	if tags := have["Qwantbot"]; len(tags) != 1 || tags[0] != "search-engine" {
		t.Errorf("Qwantbot tags = %v, want [search-engine]", tags)
	}
	// The AI vendors' own words decide between the groups an AI crawler can
	// be in.  Two build an index that is searched; the other two open a page
	// because a person asked something, as ChatGPT-User does.  None trains.
	for name, want := range map[string]string{
		"MistralAI-Index": "search-engine",
		"Amzn-SearchBot":  "search-engine",
		"Amzn-User":       "ai-user",
		"Google-Agent":    "ai-user",
	} {
		if tags := have[name]; len(tags) != 2 || tags[0] != "ai-crawler" || tags[1] != want {
			t.Errorf("%s tags = %v, want [ai-crawler %s]", name, tags, want)
		}
	}
	// ...without disturbing upstream.
	if _, ok := have["Googlebot\\/"]; !ok {
		t.Error("upstream entries must survive the merge")
	}
}

// TestCrawlerSupplementNoDuplicates: an entry that upstream later adds is
// dropped from our file -- the vendored list carries it from then on, with
// upstream's upkeep -- unless ours says in over_upstream why upstream's will
// not do, and that is still so.
func TestCrawlerSupplementNoDuplicates(t *testing.T) {
	upstream := map[string][]string{}
	for _, e := range decodeCrawlers(t, upstreamCrawlerUAJSON) {
		upstream[e.Pattern] = e.Tags
	}
	for _, e := range decodeCrawlers(t, unmaskCrawlerUAJSON) {
		if e.Pattern == "" || len(e.Tags) == 0 {
			t.Errorf("supplement entry %+v needs a pattern and at least one tag", e)
		}
		tags, known := upstream[e.Pattern]
		switch {
		case !known:
		case e.OverUpstream == "":
			t.Errorf("%q is now in upstream, tagged %v — drop it from crawler-user-agents-unmask.json", e.Pattern, tags)
		case slices.Equal(tags, e.Tags):
			t.Errorf("upstream now tags %q as ours does (%v) — drop it from crawler-user-agents-unmask.json", e.Pattern, tags)
		}
	}
}

// TestSupplementStandsInForUpstream: a copy of the upstream list that has our
// names too -- the next one vendored, or the one update-crawler-list fetched
// -- does not list a bot twice, and does not move it: upstream files
// Google-Agent with Selenium and Puppeteer, a group that ships stopped.
func TestSupplementStandsInForUpstream(t *testing.T) {
	newer := []crawlerEntry{
		{Pattern: "Google-Agent", Tags: []string{"browser-automation"}},
		{Pattern: "Amzn-SearchBot", Tags: []string{"ai-crawler"}},
		{Pattern: "HatchFeed", Tags: []string{"social-preview"}},
	}
	for i := range MinCrawlerUAEntries {
		newer = append(newer, crawlerEntry{Pattern: fmt.Sprintf("SomeBot%d", i), Tags: []string{"seo"}})
	}
	raw, err := json.Marshal(newer)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := CrawlerUserAgentsWith(raw)
	if !ok {
		t.Fatal("the newer list was not taken")
	}
	tags := map[string][][]string{}
	for _, e := range decodeCrawlers(t, got) {
		tags[e.Pattern] = append(tags[e.Pattern], e.Tags)
	}
	for _, e := range append(decodeCrawlers(t, unmaskCrawlerUAJSON), newer[3:]...) {
		if len(tags[e.Pattern]) != 1 || !slices.Equal(tags[e.Pattern][0], e.Tags) {
			t.Errorf("%q is listed as %v, want once, as %v", e.Pattern, tags[e.Pattern], e.Tags)
		}
	}
}

// TestCrawlerMergeFallsBackToUpstream: a broken supplement must cost nothing.
// Losing the upstream list would start challenging Googlebot, so the merge
// degrades to upstream-only instead of returning something partial.
func TestCrawlerMergeFallsBackToUpstream(t *testing.T) {
	up := []byte(`[{"pattern":"Googlebot"}]`)
	for name, bad := range map[string][]byte{
		"not json":   []byte(`{{{`),
		"not array":  []byte(`{"pattern":"x"}`),
		"empty file": []byte(``),
	} {
		got := mergeCrawlerUALists(up, bad)
		if string(got) != string(up) {
			t.Errorf("%s: merge returned %q, want the upstream bytes", name, got)
		}
	}
}
