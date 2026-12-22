// Local-mute helpers for the "共有 BAN" tab.
//
// A mute is install-local: the entry stays on the hub (= other installs keep
// enforcing it), but this install drops it before WriteMapFiles, even when
// subscribe_mode = fetch_apply.  The key shape encodes the match identity so
// one entry can be muted without collateral on a different match kind:
//
//	ip_only:<ip>
//	ja4_only:<ja4>
//	ip_ja4:<ip>|<ja4>
package communitybans

import (
	"path/filepath"
	"strings"
)

// MuteKey returns the canonical mute-list key for a feed entry.  Returns ""
// when neither IP nor JA4 is set (= nothing to identify the row by).
//
// The Match field is the primary discriminator; for legacy rows without a
// Match value the key is inferred from which of IP / JA4 is present.
func MuteKey(e FeedEntry) string {
	match := string(e.Match)
	if match == "" {
		switch {
		case e.IP != "" && e.JA4 != "":
			match = "ip_ja4"
		case e.IP != "":
			match = "ip_only"
		case e.JA4 != "":
			match = "ja4_only"
		default:
			return ""
		}
	}
	switch match {
	case "ip_only":
		if e.IP == "" {
			return ""
		}
		return "ip_only:" + e.IP
	case "ja4_only":
		if e.JA4 == "" {
			return ""
		}
		return "ja4_only:" + e.JA4
	case "ip_ja4":
		if e.IP == "" || e.JA4 == "" {
			return ""
		}
		return "ip_ja4:" + e.IP + "|" + e.JA4
	}
	return ""
}

// entryOfMuteKey is the entry a mute key identifies: its match kind and what
// it matches, which is all of it the map files know.  The zero entry for a
// key of another shape.
func entryOfMuteKey(key string) FeedEntry {
	match, id, _ := strings.Cut(strings.TrimSpace(key), ":")
	switch MatchKind(match) {
	case MatchIPOnly:
		return FeedEntry{Match: MatchIPOnly, IP: id}
	case MatchJA4:
		return FeedEntry{Match: MatchJA4, JA4: id}
	case MatchIPJA4:
		ip, ja4, _ := strings.Cut(id, "|")
		return FeedEntry{Match: MatchIPJA4, IP: ip, JA4: ja4}
	}
	return FeedEntry{}
}

// Exclude takes the row a mute key names out of the map files, now and
// without asking the hub: the pulls leave it out from here on (LocalMutes),
// but the next one may be an hour away, or not reach the hub at all, and the
// operator is told to reload nginx for the exclusion.  That reload has to
// find the row gone.
func (c *Client) Exclude(key string) error {
	file, mapKey := mapFileKey(entryOfMuteKey(key))
	if file == "" || mapKey == "" {
		return nil // such a row is in no file
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.SettingsGetter()
	mapDir := c.resolveMapDir(cur)
	n, err := removeMapKeys(filepath.Join(mapDir, file), map[string]bool{mapKey: true})
	if err != nil || n == 0 {
		return err
	}
	c.reloadMatcher(mapDir)
	st := c.guardStateFor(cur)
	delete(st.Applied, strings.TrimSpace(key))
	kept := st.Enforced[:0]
	for _, e := range st.Enforced {
		if f, k := mapFileKey(FeedEntry{Match: e.Match, IP: e.IP, JA4: e.JA4}); f != file || k != mapKey {
			kept = append(kept, e)
		}
	}
	st.Enforced = kept
	c.saveGuardState(cur)
	return nil
}

// muteLookup builds a fast lookup set from the LocalMutes string slice.
// Empty / blank entries are dropped; duplicates collapse.
func muteLookup(mutes []string) map[string]bool {
	if len(mutes) == 0 {
		return nil
	}
	out := make(map[string]bool, len(mutes))
	for _, m := range mutes {
		m = strings.TrimSpace(m)
		if m != "" {
			out[m] = true
		}
	}
	return out
}

// excludeMutedEntries returns the entries that are NOT in the mute set, plus
// the count removed.  When the mute set is empty the input is returned as-is
// with zero skipped.
func excludeMutedEntries(entries []FeedEntry, mutes []string) ([]FeedEntry, int) {
	set := muteLookup(mutes)
	if len(set) == 0 {
		return entries, 0
	}
	kept := make([]FeedEntry, 0, len(entries))
	skipped := 0
	for _, e := range entries {
		if set[MuteKey(e)] {
			skipped++
			continue
		}
		kept = append(kept, e)
	}
	return kept, skipped
}
