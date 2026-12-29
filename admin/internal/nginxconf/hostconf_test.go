package nginxconf

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// hostTree writes a host's nginx configuration into a fresh directory: files by
// their path below it, and conf.d/00-unmask.conf as the link the packages make
// when linked.  "DIR" in a file is the directory.  It returns settings whose
// nginx.conf is <dir>/nginx.conf and whose output directory is <dir>/out.
func hostTree(t *testing.T, linked bool, files map[string]string) (settings.Settings, string) {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"out", "out/nginx-accepted", "conf.d", "sites"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.ReplaceAll(body, "DIR", dir)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// What http.inc holds is not the host's: a map of unmask's own in there
	// must not count as one that comes ahead of it.
	if err := os.WriteFile(filepath.Join(dir, "out", "http.inc"), []byte("map_hash_bucket_size 256;\nmap $uri $unmask_x { default 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if linked {
		if err := os.Symlink(filepath.Join(dir, "out", "http.inc"), filepath.Join(dir, "conf.d", "00-unmask.conf")); err != nil {
			t.Fatal(err)
		}
	}
	var s settings.Settings
	s.Nginx.ConfPath = filepath.Join(dir, "nginx.conf")
	s.Nginx.OutputDir = filepath.Join(dir, "out")
	return s, dir
}

// nginx settles the map hash at the first map it reads and takes each of the
// two directives once, before that map.  Whether http.inc may set them depends
// on what the host's own files say and on when nginx reads them: a file of
// conf.d counts by its name, before or after the link to http.inc.  Only
// nginx.conf itself was read, from top to bottom and whatever was in it: a map
// in conf.d/00-maps.conf had http.inc set the size after it, a size in
// conf.d/00-hash.conf had it set twice, and nginx refused both.
func TestMapHashFollowsWhatNginxReadsBeforeHTTPInc(t *testing.T) {
	const (
		hostMap = "map $http_upgrade $connection_upgrade { default upgrade; '' close; }\n"
		confD   = "events {}\nhttp {\n    include DIR/conf.d/*.conf;\n}\n"
	)
	for _, c := range []struct {
		name        string
		unlinked    bool // the render of a first install: no link to http.inc yet
		files       map[string]string
		bans        bool // the community-bans maps are on
		bucket, max bool // what http.inc sets
		hash        hostMapHash
		warn        string
	}{
		{name: "nothing of the host's", files: map[string]string{"nginx.conf": confD},
			bucket: true, hash: hostMapHash{readable: true}},
		{name: "nothing of the host's, community bans", bans: true, files: map[string]string{"nginx.conf": confD},
			bucket: true, max: true, hash: hostMapHash{readable: true}},
		{name: "a map in a file read before http.inc", files: map[string]string{"nginx.conf": confD, "conf.d/00-maps.conf": hostMap},
			hash: hostMapHash{readable: true, mapIn: "conf.d/00-maps.conf"}},
		{name: "a map in a file read before http.inc, community bans", bans: true, files: map[string]string{"nginx.conf": confD, "conf.d/00-maps.conf": hostMap},
			hash: hostMapHash{readable: true, mapIn: "conf.d/00-maps.conf"}, warn: "conf.d/00-maps.conf opens a map block"},
		{name: "a file somebody is still writing", files: map[string]string{"nginx.conf": confD, "conf.d/99-half.conf": "server {\n    return 301 https://${host"},
			bucket: true, hash: hostMapHash{readable: true}},
		{name: "a map in a file read after http.inc", files: map[string]string{"nginx.conf": confD, "conf.d/upgrade.conf": hostMap},
			bucket: true, hash: hostMapHash{readable: true}},
		{name: "a size in a file read before http.inc", files: map[string]string{"nginx.conf": confD, "conf.d/00-hash.conf": "map_hash_bucket_size 128;\n"},
			hash: hostMapHash{readable: true, bucket: 128}},
		{name: "a size in a file read before http.inc, community bans", bans: true, files: map[string]string{"nginx.conf": confD, "conf.d/00-hash.conf": "map_hash_bucket_size 256;\n"},
			max: true, hash: hostMapHash{readable: true, bucket: 256}},
		// A map after the size settles both, the one left out as well.
		{name: "a bucket and a map before http.inc, community bans", bans: true,
			files: map[string]string{"nginx.conf": "events {}\nhttp {\n    map_hash_bucket_size 256;\n    " + hostMap + "    include DIR/conf.d/*.conf;\n}\n"},
			hash:  hostMapHash{readable: true, bucket: 256, mapIn: "nginx.conf"}},
		{name: "a size in a file read after http.inc", files: map[string]string{"nginx.conf": confD, "conf.d/tuning.conf": "\nmap_hash_max_size 4096;\n"},
			hash: hostMapHash{readable: true, late: "map_hash_max_size", lateAt: "conf.d/tuning.conf:2"}, warn: "conf.d/tuning.conf:2 sets map_hash_max_size"},
		{name: "a size in nginx.conf below the include", files: map[string]string{"nginx.conf": "events {}\nhttp {\n    include DIR/conf.d/*.conf;\n    map_hash_bucket_size 128;\n}\n"},
			hash: hostMapHash{readable: true, late: "map_hash_bucket_size", lateAt: "nginx.conf:4"}, warn: "nginx.conf:4 sets map_hash_bucket_size"},
		{name: "a map in nginx.conf below the include", files: map[string]string{"nginx.conf": "events {}\nhttp {\n    include DIR/conf.d/*.conf;\n    " + hostMap + "}\n"},
			bucket: true, hash: hostMapHash{readable: true}},
		// Two include directories, as Debian has them.
		{name: "a map in the sites' directory", files: map[string]string{"nginx.conf": "events {}\nhttp {\n    include DIR/conf.d/*.conf;\n    include DIR/sites/*;\n}\n", "sites/00-first": hostMap},
			bucket: true, hash: hostMapHash{readable: true}},
		// The first render of an install runs before the link is there: the
		// place it will take among the names decides.
		{name: "no link yet, a map before its place", unlinked: true, files: map[string]string{"nginx.conf": confD, "conf.d/00-maps.conf": hostMap},
			hash: hostMapHash{readable: true, mapIn: "conf.d/00-maps.conf"}},
		{name: "no link yet, a map after its place", unlinked: true, files: map[string]string{"nginx.conf": confD, "conf.d/upgrade.conf": hostMap},
			bucket: true, hash: hostMapHash{readable: true}},
		{name: "no link yet, a size after its place", unlinked: true, files: map[string]string{"nginx.conf": confD, "conf.d/tuning.conf": "map_hash_bucket_size 128;\n"},
			hash: hostMapHash{readable: true, late: "map_hash_bucket_size", lateAt: "conf.d/tuning.conf:1"}, warn: "conf.d/tuning.conf:1 sets map_hash_bucket_size"},
		// An nginx built from source includes http.inc by its own name.
		{name: "http.inc included by name", unlinked: true, files: map[string]string{"nginx.conf": "events {}\nhttp {\n    include DIR/out/http.inc;\n    include DIR/conf.d/*.conf;\n}\n", "conf.d/00-maps.conf": hostMap},
			bucket: true, hash: hostMapHash{readable: true}},
		// The container gateway while it starts with the configuration nginx
		// accepted last: the copy of http.inc is no more the host's than
		// http.inc is.
		{name: "the copy of http.inc nginx starts with", unlinked: true, files: map[string]string{"nginx.conf": confD,
			"conf.d/unmask-gateway.conf": "include DIR/out/nginx-accepted/http.inc;\n" + hostMap, "out/nginx-accepted/http.inc": "map_hash_bucket_size 256;\nmap $uri $unmask_x { default 0; }\n"},
			bucket: true, hash: hostMapHash{readable: true}},
		// What stands elsewhere is not http's: the stream module has a map of
		// its own, a comment and a server block have none.
		{name: "outside http, in a comment, in a block", files: map[string]string{
			"nginx.conf":          "events {}\nstream {\n    map_hash_bucket_size 128;\n    map $remote_addr $s { default 0; }\n}\nhttp {\n    # map $a $b {\n    include DIR/conf.d/*.conf;\n}\n",
			"conf.d/00-site.conf": "server {\n    listen 80;\n    location / { return 200 'map_hash_bucket_size 1;'; }\n}\ngeo $remote_addr $near { default 0; }\n"},
			bucket: true, hash: hostMapHash{readable: true}},
		// A file included by an included one, and one that includes itself.
		{name: "an include inside an included file", files: map[string]string{"nginx.conf": confD, "conf.d/00-all.conf": "include sites/*;\n", "sites/maps": hostMap},
			hash: hostMapHash{readable: true, mapIn: "sites/maps"}},
		{name: "an include that leads back to itself", files: map[string]string{"nginx.conf": confD, "conf.d/loop.conf": "include DIR/conf.d/loop.conf;\n"},
			bucket: true, hash: hostMapHash{readable: true}},
		{name: "no nginx.conf", files: nil, bans: true, bucket: true, max: true, warn: "could not read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, dir := hostTree(t, !c.unlinked, c.files)
			if c.bans {
				s.CommunityBans.SubscribeMode = settings.SubscribeFetchApply
			}
			got := readHostMapHash(s)
			got.mapIn = strings.TrimPrefix(got.mapIn, dir+"/")
			got.lateAt = strings.TrimPrefix(got.lateAt, dir+"/")
			if got != c.hash {
				t.Errorf("read %+v, want %+v", got, c.hash)
			}
			d, err := buildRenderData(s, s.Nginx.OutputDir, "test")
			if err != nil {
				t.Fatal(err)
			}
			if d.CommunityBansMapHashBucket != c.bucket || d.CommunityBansMapHashMax != c.max {
				t.Errorf("http.inc sets bucket=%v max=%v, want %v %v", d.CommunityBansMapHashBucket, d.CommunityBansMapHashMax, c.bucket, c.max)
			}
			if d.mapHashWarning != MapHashAdvice(s) {
				t.Errorf("the render says %q, the doctor %q", d.mapHashWarning, MapHashAdvice(s))
			}
			if c.warn == "" && d.mapHashWarning != "" {
				t.Errorf("unexpected warning: %s", d.mapHashWarning)
			}
			if c.warn != "" && !strings.Contains(d.mapHashWarning, c.warn) {
				t.Errorf("the warning does not say %q: %q", c.warn, d.mapHashWarning)
			}
		})
	}
}

// The last step of the fail-safe is for an nginx that refuses unmask's files
// with the module out as well.  Whatever it refuses, http.inc must not hold it
// any more: a map_hash_bucket_size of the host's own in a file nginx reads
// later is refused after ANY map, and http.inc had a hundred of them in that
// step too.  What a site's configuration may name stays defined.
func TestInertHTTPIncHoldsNoMap(t *testing.T) {
	variants := map[string]func(*settings.Settings){
		"install": withLogAndBans,
		"everything": func(s *settings.Settings) {
			withLogAndBans(s)
			everyPresetOn(s)
			s.Nginx.AdvancedEnabled = true
			s.Nginx.WebBotAuth.Enabled = true
			s.Nginx.PrivacyPass.Enabled = true
			s.Nginx.TrustedLBPresets = []string{"gcp"}
			s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
			s.CommunityBans.SubscribeMode = settings.SubscribeFetchApply
		},
	}
	for name, mutate := range variants {
		t.Run(name, func(t *testing.T) {
			render := func(marker string) map[string]string {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, FailsafeMarker), []byte(marker), 0o644); err != nil {
					t.Fatal(err)
				}
				renderInto(t, dir, "test", mutate)
				out := map[string]string{}
				for _, f := range []string{"http.inc", "server.inc", "protect.inc", "forward-auth-lbtrust.conf"} {
					b, err := os.ReadFile(filepath.Join(dir, f))
					if err != nil {
						t.Fatal(err)
					}
					out[f] = string(b)
				}
				return out
			}
			inert := render("reason: a test\ninert: x\n")
			degraded := render("reason: a test\n")

			allowed := map[string]bool{"geo": true, "log_format": true, "set_real_ip_from": true, "real_ip_header": true, "real_ip_recursive": true}
			kept := map[string]bool{}
			for _, f := range []string{"http.inc", "forward-auth-lbtrust.conf"} {
				for _, n := range ParseConf(inert[f]) {
					if !allowed[n.Words[0]] {
						t.Errorf("inert %s:%d still says %q", f, n.Line, strings.Join(n.Words, " "))
					}
					if n.Words[0] == "geo" {
						if len(n.Words) != 2 || len(n.Children) != 1 || strings.Join(n.Children[0].Words, " ") != "default " {
							t.Errorf("inert %s:%d is no empty constant: %v %v", f, n.Line, n.Words, n.Children)
						}
						kept[n.Words[1]] = true
					}
				}
			}
			defined := 0
			for _, f := range []string{"http.inc", "forward-auth-lbtrust.conf"} {
				for _, n := range ParseConf(degraded[f]) {
					if n.Words[0] != "map" && n.Words[0] != "geo" {
						continue
					}
					defined++
					if v := n.Words[len(n.Words)-1]; !kept[v] {
						t.Errorf("%s defines %s, the inert files do not: a site that names it could not start", f, v)
					}
				}
			}
			if defined < 50 {
				t.Fatalf("only %d variables read from the degraded files; the comparison proves nothing", defined)
			}

			// The log formats are the same words, and read no variable that is
			// not defined here.  But for the render's id, which no inert file
			// has, and the time beside it that says when a line's id counts.
			formats := func(src string) map[string]string {
				out := map[string]string{}
				for _, n := range ParseConf(src) {
					if n.Words[0] == "log_format" {
						out[n.Words[1]] = strings.Join(n.Words[2:], "")
					}
				}
				return out
			}
			rv := regexp.MustCompile(` rv=[0-9a-f]+ rt=\$request_time`)
			want, got := formats(degraded["http.inc"]), formats(inert["http.inc"])
			if len(want) != 2 || len(got) != len(want) {
				t.Fatalf("log formats: %d in the inert http.inc, %d in the degraded one, want 2", len(got), len(want))
			}
			for f, text := range want {
				if rv.ReplaceAllString(got[f], "") != rv.ReplaceAllString(text, "") {
					t.Errorf("log_format %s differs:\n got %s\nwant %s", f, got[f], text)
				}
			}
			for _, v := range regexp.MustCompile(`\$(?:unmask_[a-z0-9_]+|client_ja4|effective_ja4|ja4_[a-z]+|bv_[a-z]+|is_[a-z_]+)`).FindAllString(strings.Join([]string{got["unmask"], got["unmask_minimal"]}, " "), -1) {
				if !kept[v] {
					t.Errorf("a log format reads %s, which nothing defines", v)
				}
			}

			// The visitor's address stays what it was: a site's own allow and
			// deny lines go by it.
			if name == "everything" && directives(inert["http.inc"], "set_real_ip_from") != directives(degraded["http.inc"], "set_real_ip_from") {
				t.Errorf("the inert http.inc has %d set_real_ip_from lines, the degraded one %d", directives(inert["http.inc"], "set_real_ip_from"), directives(degraded["http.inc"], "set_real_ip_from"))
			}
		})
	}
}
