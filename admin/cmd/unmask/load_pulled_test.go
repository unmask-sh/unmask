package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/relay"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// forgetPulled is a process that has just started: nothing pulled is loaded.
func forgetPulled() {
	nginxconf.SetOverrideDir("")
	relay.SetOff(nil)
	relay.Set(nil)
	cdn.Set(nil)
}

// A command that renders takes in what the daemon's pulls left behind.  So an
// install whose load-balancer preset follows CloudFront's published ranges
// (they are in the rendered http.inc) is not called out of date for having a
// newer list than the binary was built with.
func TestLoadPulled(t *testing.T) {
	forgetPulled()
	t.Cleanup(forgetPulled)
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(cdn.FileName, `{"schemaVersion":1,"generatedAt":"2099-01-01T00:00:00Z","cdns":{
		"cloudfront":{"name":"CloudFront","source":"test","ranges":["192.0.2.0/24","198.51.100.0/24"]}}}`)
	write(relay.FileName, `{"schemaVersion":1,"generatedAt":"2099-01-01T00:00:00Z","relays":{
		"zscaler":{"name":"Zscaler","source":"test","bind":"relay","ranges":["203.0.113.0/24"]}}}`)
	majors := filepath.Join(dir, "browser-majors.json") // never pulled

	var s settings.Settings
	s.Nginx.TrustedLBPresets = []string{"cloudfront"}
	var failed []string
	load := func() {
		failed = nil
		loadPulledFrom(s, dir, majors, func(what string, err error, _ string) {
			failed = append(failed, what+": "+err.Error())
		})
	}
	render := func() string {
		out := t.TempDir()
		s.Nginx.OutputDir = out
		s.Nginx.ConfPath = filepath.Join(out, "nginx.conf")
		if err := os.WriteFile(s.Nginx.ConfPath, []byte("http {\n}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := nginxconf.Render(s, out, "test"); err != nil {
			t.Fatal(err)
		}
		return out
	}
	outOfDate := func(fresh, live string) []string {
		c, ok, warn, _ := newCaptures()
		checkRenderFreshness(fresh, live, warn, ok)
		return c.warn
	}

	load()
	live := render()
	if len(failed) != 0 {
		t.Errorf("files that are fine, or were never pulled: %q", failed)
	}
	if b, _ := os.ReadFile(filepath.Join(live, "http.inc")); !strings.Contains(string(b), "192.0.2.0/24") {
		t.Error("the rendered http.inc lacks the pulled CloudFront range")
	}
	if tb := relay.Active(); tb == nil {
		t.Error("the relay list is not in use")
	} else if h, ok := tb.Lookup(netip.MustParseAddr("203.0.113.9")); !ok || h.Relay != "zscaler" {
		t.Errorf("the relay list in use is not the pulled one: %+v %v", h, ok)
	}

	// doctor, some time later: a process of its own.
	forgetPulled()
	if len(outOfDate(render(), live)) == 0 {
		t.Fatal("the pulled list renders like the built-in one: this test shows nothing")
	}
	load()
	if warns := outOfDate(render(), live); len(warns) != 0 {
		t.Errorf("a current configuration is called out of date: %q", warns)
	}

	// The operator's switch holds for the command as it does for the daemon.
	s.IPGeo.RelayListOff = true
	load()
	if relay.Active() != nil {
		t.Error("the relay list is in use though it is switched off")
	}

	// A file that cannot be used is named, and does not stop the others.
	write(cdn.FileName, `{`)
	write(relay.FileName, `{`)
	write(filepath.Base(majors), `{`)
	load()
	for i, want := range []string{"relay list: ", "CDN list: ", "browser baselines: "} {
		if i >= len(failed) || !strings.HasPrefix(failed[i], want) {
			t.Fatalf("broken files: %q", failed)
		}
	}
}

// The commands that render load what was pulled in one place: a list added
// for one of them alone made doctor and render-nginx disagree, twice.
func TestRenderingCommandsLoadPulledTogether(t *testing.T) {
	for _, file := range []string{"render_nginx.go", "doctor.go"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		if !strings.Contains(src, "\tloadPulled(s, func(") {
			t.Errorf("%s does not call loadPulled", file)
		}
		if _, body, ok := strings.Cut(src, "\nfunc loadPulledFrom("); ok { // render_nginx.go
			_, src, _ = strings.Cut(body, "\n}\n")
		}
		if strings.Contains(src, ".LoadDir(") || strings.Contains(src, ".LoadState(") {
			t.Errorf("%s loads a pulled file by itself: loadPulledFrom is the place", file)
		}
	}
}
