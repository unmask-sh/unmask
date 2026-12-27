package communitybans

import (
	"context"
	"time"
)

// PullInterval is the fixed cadence of the community-bans feed pull loop.  It is
// the single source of truth shared by the daemon's Run() call site (main.go)
// and the admin UI's "next fetch" estimate (= LastPulledAt + PullInterval).
const PullInterval = time.Hour

// Run: blocking loop that 1) registers + does the initial pull at startup,
// 2) re-pulls every interval, 3) exits on ctx.Done().  Intended to be called in
// a goroutine.
//
// interval <= 0 falls back to 1h (= 3600s).  No back-off on failure (= retried
// at the next interval).
func (c *Client) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = PullInterval
	}
	c.start(ctx)

	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Late register if settings flipped to ON, and a handle name
			// the hub could not be told when it was saved.
			cur := c.SettingsGetter()
			if cur.CommunityBans.SpeaksToHub() {
				if err := c.Register(ctx); err != nil {
					c.logf("communitybans: register (later): %v", err)
				}
				if err := c.TellHN(ctx); err != nil {
					c.logf("communitybans: handle name: %v", err)
				}
			}
			if _, err := c.Pull(ctx); err != nil {
				c.logf("communitybans: pull: %v", err)
			}
		}
	}
}

// start is what Run does once, before its first tick: the map files and the
// matcher from what is on disk, then the hub -- register, the handle names,
// the first pull -- where the settings ask for it.
func (c *Client) start(ctx context.Context) {
	cur := c.SettingsGetter()
	// Lay down empty community-bans map placeholders up front -- before the
	// network-bound register/pull -- so a fresh install's `nginx -t` never aborts
	// on a dangling community-bans-*.map include while the first fetch is slow or
	// failing (hub unreachable / offline).  http.inc includes the maps only when
	// subscribe is active; placeholders are skipped when the maps already exist.
	mapDir := c.resolveMapDir(cur)
	if cur.CommunityBans.SubscribeActive() {
		ensureMapPlaceholders(mapDir)
	}
	// Seed the matcher from the map files already on disk, BEFORE the first
	// pull.  Those files are the last successful pull's enforcement state and
	// nginx is already serving from them; without this the serve would not
	// know a listed client between daemon start and the first reachable hub
	// -- an hour-long gap on every restart, and permanent while the hub is
	// down.  The pull below overwrites this the moment it succeeds.
	c.reloadMatcher(mapDir)
	// The hub is spoken to only when either submit or subscribe is ON.
	if cur.CommunityBans.SpeaksToHub() {
		if err := c.Register(ctx); err != nil {
			c.logf("communitybans: register: %v", err)
		}
		// Backfill HN for pre-v2 tokens (= HN was empty before phase 1
		// derived it).  No-op once cached.  Single POST per cold start --
		// which it also was with both switches off, for an install that
		// had registered once and left: the one request to the hub a
		// switched-off Community Bans still made.
		if err := c.BackfillHN(ctx); err != nil {
			c.logf("communitybans: hn backfill: %v", err)
		}
		if err := c.TellHN(ctx); err != nil {
			c.logf("communitybans: handle name: %v", err)
		}
	}
	// Initial pull (= only runs in earnest when subscribe is ON)
	if _, err := c.Pull(ctx); err != nil {
		c.logf("communitybans: initial pull: %v", err)
	}
}
