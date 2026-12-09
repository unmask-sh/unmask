package handlers

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestBypassMatchersCacheHits pins the snapshot-pointer cache: the same
// published snapshot must NOT rebuild the matcher set, while a new snapshot
// pointer or a different site must rebuild.
func TestBypassMatchersCacheHits(t *testing.T) {
	h := newTestHandler(t)

	snap := &settings.Settings{}
	snap.Nginx.Geo.ExemptPaths = []settings.BypassPath{{Path: "^/feed"}}

	a := h.bypassMatchers(snap, "site-a")
	b := h.bypassMatchers(snap, "site-a")
	// A cache hit returns the identical pathMatchers value: the same address
	// matcher, and slice headers over the same backing array.
	if a.ipBypass == nil || len(a.geoExempt) == 0 {
		t.Fatal("expected an address matcher and the geo exempt path")
	}
	if a.ipBypass != b.ipBypass || &a.geoExempt[0] != &b.geoExempt[0] {
		t.Error("same snapshot pointer + site must hit the cache (matchers were rebuilt)")
	}

	// Different site with the same snapshot: rebuild.
	if c := h.bypassMatchers(snap, "site-b"); c.ipBypass == a.ipBypass {
		t.Error("different site must not reuse the cached matchers")
	}

	// New snapshot pointer (a settings save republishes): rebuild.
	snap2 := &settings.Settings{}
	snap2.Nginx = snap.Nginx
	if d := h.bypassMatchers(snap2, "site-a"); d.ipBypass == a.ipBypass {
		t.Error("a new snapshot pointer must rebuild the matchers")
	}
}
