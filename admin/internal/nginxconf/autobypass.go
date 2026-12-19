// autobypass.go: derive bypass-IP presets from the UA filter's standing
// intent.
//
// An operator who passes a vendor's crawler by UA string has already decided
// to let that vendor in; what the UA string cannot do is prove the visitor IS
// that vendor.  For vendors that publish egress ranges the stricter form of
// the same decision is available, and uarange.go's resolution already prefers
// it: the moment a vendor's preset is enabled, its UA-string rescue drops and
// only the published addresses pass.  What was missing is the first step --
// existing installs carry the preset list they saved, so a preset added in a
// later release sits unchecked forever and the vendor stays on name-only
// rescue (observed twice in production: an install challenged genuine
// Amazonbot for a month; another passed every ClaudeBot impostor).
//
// The rule here closes that half: a preset is enabled automatically when the
// operator's OWN config says the vendor's UA currently passes.  The visitors
// whose fate changes are exactly the impostors wearing the name.
//
// Guardrails, in order of importance:
//
//   - The data's age is not asked, as it never was for a preset the
//     operator enabled.  A list that has stopped refreshing misses the
//     ranges its vendor added since, and a crawler arriving from one of
//     those is judged like any other client until the list catches up --
//     the same for a derived preset as for an explicit one.  The data is
//     pulled every day and each release carries a current copy; doctor
//     warns once it is more than 30 days old (checkCrawlerRanges).  Until
//     0.1.63 the rule stood down past 30 days, which passed every impostor
//     by the name again, and from 0.1.58 also challenged the genuine
//     crawler: the ranges left with the next render and the names came
//     back only with the next nginx reload.
//   - Blocked vendors stay blocked: intent is read from the UA resolution
//     inputs (group mode + per-pattern disable), so a vendor the operator
//     challenges (group black / pattern disabled) is never granted an address
//     bypass -- bypass outranks the challenge axes, so getting this wrong
//     would override an explicit block.
//   - Derived, never persisted: the config file keeps exactly what the
//     operator wrote.  Opting a preset out is its own recorded decision
//     (BypassIPAutoExcluded), made in the UI by unchecking the auto row.
package nginxconf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/assets"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// patternCategory: upstream crawler pattern -> primary rescue category, built
// once from the same source the rescue itself reads.  Used to resolve each
// pattern's group mode (white/black/none) without re-parsing the JSON per
// request.
var (
	patternCatOnce sync.Once
	patternCat     map[string]string
)

func patternCategories() map[string]string {
	patternCatOnce.Do(func() {
		patternCat = map[string]string{}
		for cat, entries := range classify.UpstreamRescueList() {
			for _, e := range entries {
				patternCat[e.Pattern] = cat
			}
		}
	})
	return patternCat
}

// overrideDataAt reports when the synced copy in dir was assembled: the
// generatedAt of the document the last pull took, which the pull records
// beside the files (snapshotMeta).  Only where there is no such record -- an
// install that synced before the record existed -- do the files' own dates
// stand in for it.
//
// Both used to count, the newer winning, and a pull rewrites the files: the
// date of the write always won, so the data was as old as the last pull that
// succeeded, whatever it had been handed.  A hub, a mirror or anything on
// the way that kept answering with the same signed document -- weeks old,
// months old -- passed the pull every day (an equal date is no rollback),
// and doctor's warning about old data never came into play.
func overrideDataAt(dir string) time.Time {
	if dir == "" {
		return time.Time{}
	}
	if b, err := os.ReadFile(filepath.Join(dir, snapshotMetaBase)); err == nil {
		var m snapshotMeta
		if json.Unmarshal(b, &m) == nil {
			if t, err := time.Parse(time.RFC3339, m.GeneratedAt); err == nil {
				return t
			}
		}
	}
	var best time.Time
	if entries, err := filepath.Glob(filepath.Join(dir, "*.json")); err == nil {
		for _, e := range entries {
			if fi, err := os.Stat(e); err == nil && fi.ModTime().After(best) {
				best = fi.ModTime()
			}
		}
	}
	return best
}

// SyncedDocumentAt reports when the document the last pull took was
// generated, as the pull recorded it; zero when the synced copy carries no
// such record (nothing synced yet, or synced before the record existed).
// Doctor compares it with when the files were written: files written
// yesterday from a document generated three months ago are a pull that
// works and a source that has stopped.
func SyncedDocumentAt() time.Time {
	iprangeMu.RLock()
	dir := iprangeOverrideDir
	iprangeMu.RUnlock()
	if dir == "" {
		return time.Time{}
	}
	b, err := os.ReadFile(filepath.Join(dir, snapshotMetaBase))
	if err != nil {
		return time.Time{}
	}
	var m snapshotMeta
	if json.Unmarshal(b, &m) != nil {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, m.GeneratedAt)
	if err != nil {
		return time.Time{}
	}
	return t
}

// SnapshotDataAt reports the freshest evidence of when this install's
// address data was assembled: the synced copy's date (overrideDataAt), or
// the embed snapshot's when that is the newer.  Zero when nothing is dated
// (very old embeds); nothing is then derived from it (addressDataDated).
func SnapshotDataAt() time.Time {
	iprangeMu.RLock()
	dir := iprangeOverrideDir
	iprangeMu.RUnlock()

	best := overrideDataAt(dir)
	consider := func(t time.Time) {
		if t.After(best) {
			best = t
		}
	}
	if b, err := assets.IPRange.ReadFile("iprange/" + snapshotMetaBase); err == nil {
		var m snapshotMeta
		if json.Unmarshal(b, &m) == nil {
			if t, err := time.Parse(time.RFC3339, m.GeneratedAt); err == nil {
				consider(t)
			}
		}
	}
	return best
}

// snapshotDataAtFn is a test seam: the test suites pin the data's date
// instead of reading the embed's.
var snapshotDataAtFn = SnapshotDataAt

// addressDataDated: whether the address data carries a date.  Every
// release's does; undated data is what the test suites pin to keep the
// derived presets and the gated names (uagate.go) out of tests of other
// things.  Its age is not asked (see the package comment).
func addressDataDated() bool { return !snapshotDataAtFn().IsZero() }

// AutoBypassPresetIDs returns the presets the auto-from-UA rule derives for
// this config, mapped to the UA patterns that justify each one (the UI and
// doctor name them).  Empty when the feature is off, when no vendor
// qualifies, or when the address data carries no date (addressDataDated).
// A derived preset is one whole: its addresses pass
// (EffectiveBypassIPPresets), and the names it backs pass from those
// addresses only (RangePresetsActive).
func AutoBypassPresetIDs(n settings.Nginx) map[string][]string {
	if !n.BypassIPAutoFromUAEnabled() || !addressDataDated() {
		return nil
	}
	return autoBypassIntent(n)
}

// autoBypassIntent is the intent resolution alone, neither the switch nor
// the data's date asked.
func autoBypassIntent(n settings.Nginx) map[string][]string {
	explicit := map[string]bool{}
	for _, id := range n.BypassIPEnabledPresets {
		explicit[id] = true
	}
	excluded := map[string]bool{}
	for _, id := range n.BypassIPAutoExcluded {
		excluded[id] = true
	}
	sb := n.SearchBots
	cats := patternCategories()

	// Intent is judged per PRESET, and a preset is vendor-wide while the UA
	// config is per-pattern: Google's ad crawlers and its search crawler ride
	// the same ranges.  Enabling the preset because one white pattern shows
	// intent would also address-pass every OTHER pattern the ranges back --
	// including one the operator set to black, group-wide or on its own, and
	// bypass outranks the challenge that black asked for.  So the bar is total: a
	// preset derives only when EVERY pattern it backs currently passes by UA
	// (its group, or the crawler set on its own, resolves to white).  Anything
	// short of that is a mixed signal, and mixed signals are the operator's
	// call, not this rule's.
	type tally struct {
		white  []string
		vetoed bool
	}
	tallies := map[string]*tally{}
	for pat, ids := range UARangePresets {
		cat, known := cats[pat]
		passes := known &&
			classify.ResolvePatternMode(cat, pat, sb.UpstreamGroupMode, sb.UpstreamPatternMode) == classify.GroupModeWhite
		for _, id := range ids {
			if explicit[id] || excluded[id] {
				continue
			}
			tl := tallies[id]
			if tl == nil {
				tl = &tally{}
				tallies[id] = tl
			}
			if passes {
				tl.white = append(tl.white, pat)
			} else {
				tl.vetoed = true
			}
		}
	}
	out := map[string][]string{}
	for id, tl := range tallies {
		if tl.vetoed || len(tl.white) == 0 {
			continue
		}
		g := bypassIPGroupByID(id)
		if g == nil || g.PrefixCount() == 0 {
			continue
		}
		sort.Strings(tl.white)
		out[id] = tl.white
	}
	return out
}

// SetSnapshotDataAtForTests overrides the snapshot vintage the derivation
// reads and returns a restore func.  Test packages pin this so no test's
// outcome rides on the real embed's age -- which otherwise grows until the
// next release and flips the derivation (and every render it feeds) in CI
// months after the code last changed.
func SetSnapshotDataAtForTests(fn func() time.Time) (restore func()) {
	prev := snapshotDataAtFn
	snapshotDataAtFn = fn
	return func() { snapshotDataAtFn = prev }
}

// AutoBypassCandidateIDs: the presets the derivation could ever touch (= the
// ones some UA pattern is backed by).  The settings save uses it to scope
// opt-out bookkeeping to rows where an opt-out means something.
func AutoBypassCandidateIDs() map[string]bool {
	out := map[string]bool{}
	for _, ids := range UARangePresets {
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

// EffectiveBypassIPPresets is the preset list whose addresses pass, the one
// every consumer of the address list enforces: the operator's explicit list
// plus the auto-derived ones.  Explicit order is preserved (it is the saved
// order); derived IDs follow, sorted, so renders stay byte-stable across
// runs.  It is also the list a name is held to (RangePresetsActive).
func EffectiveBypassIPPresets(n settings.Nginx) []string {
	auto := AutoBypassPresetIDs(n)
	if len(auto) == 0 {
		return n.BypassIPEnabledPresets
	}
	out := make([]string, 0, len(n.BypassIPEnabledPresets)+len(auto))
	out = append(out, n.BypassIPEnabledPresets...)
	ids := make([]string, 0, len(auto))
	for id := range auto {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return append(out, ids...)
}
