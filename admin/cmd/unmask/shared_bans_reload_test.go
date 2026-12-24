package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/communitybans"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// nginx reads the lists of shared bans as it loads its configuration, and the
// daemon fetches them every hour, outside a render: render-nginx said that no
// change waited, and doctor that the running configuration was current, with
// rows in them that nginx had not read.  Both say so now -- and no more than
// that: a reload asked for here would be asked for after every upgrade.
func TestSharedBansSinceTheReloadAreTold(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := settings.Settings{}
	s.Nginx.OutputDir, s.Nginx.ConfPath = dir, conf
	s.CommunityBans.SubscribeMode = "fetch_apply" // the shipped default
	s.CommunityBans.MapDir = t.TempDir()
	if err := nginxconf.Render(s, dir, "test"); err != nil {
		t.Fatal(err)
	}
	_, written := nginxconf.RenderIDOnDisk(dir)
	loaded := written.Add(10 * time.Minute)
	// pull (below) tells a write by the files' time.  The render has just made
	// them, and two writes a moment apart can carry one time: theirs is set
	// back, so that the first pull's differs.
	for _, name := range []string{communitybans.MapFileIPJA4, communitybans.MapFileJA4, communitybans.MapFileIP} {
		if err := os.Chtimes(filepath.Join(s.CommunityBans.MapDir, name), written.Add(-time.Hour), written.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	fakeProcWorkers(t, written.Add(-time.Hour).Unix(), []time.Time{loaded})
	said := func() (render, doctor string) {
		t.Helper()
		var b bytes.Buffer
		afterRender(&b, s, dir, false, false, 0)
		warn := func(_, m string) { t.Errorf("a warning: %s", m) }
		checkNginxReloadLag(s, func(_, m string) { doctor += m }, warn, warn)
		return b.String(), doctor
	}
	const inRender, inDoctor = "Shared bans are read at a reload as well", "shared bans fetched since nginx last loaded its config"
	told := func(state string, want bool) {
		t.Helper()
		render, doctor := said()
		if !strings.Contains(render, "Nothing to apply: this render changed nothing nginx has to load, and no earlier render waits for a reload.") ||
			strings.Contains(render, "To apply:") {
			t.Errorf("%s: render-nginx: %s", state, render)
		}
		if strings.Contains(render, inRender) != want || strings.Contains(doctor, inDoctor) != want {
			t.Errorf("%s: shared bans told of: want %v\nrender-nginx: %s\ndoctor: %s", state, want, render, doctor)
		}
	}
	told("nginx has read the lists", false)

	// The hourly pull brings a row: the file is written after the reload.
	doc := communitybans.FeedDocument{Version: 2, GeneratedAt: loaded.Unix(),
		Entries: []communitybans.FeedEntry{{IP: "8.8.4.4", Match: communitybans.MatchIPOnly, Promoted: true}}}
	pull := func(at time.Time) {
		t.Helper()
		before := communitybans.MapsChangedAt(s.CommunityBans.MapDir)
		if err := communitybans.WriteMapFiles(doc, s.CommunityBans.MapDir); err != nil {
			t.Fatal(err)
		}
		if now := communitybans.MapsChangedAt(s.CommunityBans.MapDir); !now.Equal(before) { // it was written
			if err := os.Chtimes(filepath.Join(s.CommunityBans.MapDir, communitybans.MapFileIP), at, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	pull(loaded.Add(time.Hour))
	told("a row fetched since the reload", true)

	// nginx reloads, and the next pull brings the same list again.
	loaded = loaded.Add(90 * time.Minute)
	fakeProcWorkers(t, written.Add(-time.Hour).Unix(), []time.Time{loaded})
	pull(loaded.Add(time.Hour))
	told("the same list fetched again", false)

	// Rows that are fetched and not applied are not nginx's to read.
	doc.Entries = append(doc.Entries, communitybans.FeedEntry{IP: "8.8.8.8", Match: communitybans.MatchIPOnly, Promoted: true})
	pull(loaded.Add(2 * time.Hour))
	told("another row", true)
	s.CommunityBans.SubscribeMode = "fetch"
	told("not applied here", false)
}
