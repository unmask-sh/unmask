package nginxconf

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// bypassRenderSettings: a configuration whose ban file sits in a directory of
// its own (the module looks for bypass-ip.txt beside it), with the access log
// reaching the daemon so a render that changes something leaves the reload
// marker.
func bypassRenderSettings(t *testing.T) (settings.Settings, string, string) {
	t.Helper()
	root := t.TempDir()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\n" +
		"nginx_log:\n  enabled: true\n  socket_path: " + filepath.Join(root, "log.sock") + "\n" +
		"community_bans:\n  subscribe_mode: \"off\"\n")
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(root, "out")
	banDir := filepath.Join(root, "ban")
	s.Nginx.OutputDir = outDir
	s.Nginx.Honeypot.BanFilePath = filepath.Join(banDir, "banned.txt")
	s.Nginx.BypassIPs = []string{"203.0.113.0/24", "198.51.100.7"}
	s.Nginx.StatsExcludeIPs = []string{"192.0.2.9"}
	return s, outDir, banDir
}

// The render writes the bypass list beside the ban file -- the rendered geo's
// own entries, operator rows and statistics exclusions included -- readable by
// nginx's workers, and leaves it alone when nothing in it changed.
func TestRenderWritesBypassRuntimeFile(t *testing.T) {
	s, outDir, banDir := bypassRenderSettings(t)
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(banDir, BypassRuntimeFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no bypass list beside the ban file: %v", err)
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		lines[l] = true
	}
	for _, want := range []string{"203.0.113.0/24", "198.51.100.7", "192.0.2.9"} {
		if !lines[want] {
			t.Errorf("bypass-ip.txt lacks %s:\n%.400s", want, b)
		}
	}
	if !strings.HasPrefix(string(b), "# Written by unmask") {
		t.Errorf("bypass-ip.txt has no header: %.120q", b)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("bypass-ip.txt mode %v, want 0644 (nginx's workers read it)", fi.Mode().Perm())
	}
	// Every rendered range is also in the static geo, for an older module.
	conf, err := os.ReadFile(filepath.Join(outDir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"geo $unmask_bypass_ip_static {", "    203.0.113.0/24 1;", "map \"\" $unmask_bypass_ip_rt {",
		`map "$unmask_bypass_ip_rt:$unmask_bypass_ip_static" $is_bypass_ip {`} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("http.inc lacks %q", want)
		}
	}

	// A second render of the same configuration does not rewrite the file.
	before, _ := os.Stat(path)
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Errorf("an unchanged list was written again (each worker would read it again)")
	}
}

// A ban file that names no directory gives the module no place to look, and
// the render writes no list.
func TestBypassRuntimePathNeedsADirectory(t *testing.T) {
	if got := BypassRuntimePath("banned.txt"); got != "" {
		t.Errorf("BypassRuntimePath(banned.txt) = %q, want \"\"", got)
	}
	if got := BypassRuntimePath("/var/lib/unmask/nginx/banned.txt"); got != "/var/lib/unmask/nginx/bypass-ip.txt" {
		t.Errorf("BypassRuntimePath = %q", got)
	}
	if err := writeBypassRuntimeFile(BypassRuntimePath("banned.txt"), bypassRuntimeText(nil, nil, []string{"192.0.2.1"})); err != nil {
		t.Errorf("no directory is not an error: %v", err)
	}
}

// A render into a directory other than the configuration's own is a look at
// what the configuration would produce, and it writes that directory only.
// The module takes the run-time bypass list from beside the ban file with no
// reload, so a preview that wrote it changed what the site bypassed there and
// then: `render-nginx -out-dir` with an edited copy of config.yml did, on a
// production host.  The preview's list is left beside its other files.
func TestPreviewRenderLeavesTheLiveBypassListAlone(t *testing.T) {
	s, outDir, banDir := bypassRenderSettings(t)
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(banDir, BypassRuntimeFile)
	before, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	stat0, _ := os.Stat(live)

	// The copy an operator edits to see the difference: one row dropped, one
	// added.
	edited := s
	edited.Nginx.BypassIPs = []string{"203.0.113.0/24", "192.0.2.50"}
	for name, dir := range map[string]string{
		"-out-dir elsewhere":    filepath.Join(t.TempDir(), "preview"),
		"a dry run's temp dir":  t.TempDir(),
		"a directory inside it": filepath.Join(outDir, "preview"),
	} {
		if err := Render(edited, dir, "test"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		after, _ := os.ReadFile(live)
		stat1, _ := os.Stat(live)
		if string(after) != string(before) || !os.SameFile(stat0, stat1) || !stat0.ModTime().Equal(stat1.ModTime()) {
			t.Fatalf("%s: the preview rewrote the list the running nginx reads:\n%s", name, after)
		}
		own, err := os.ReadFile(filepath.Join(dir, BypassRuntimeFile))
		if err != nil {
			t.Fatalf("%s: the preview left no list of its own: %v", name, err)
		}
		if !strings.Contains(string(own), "\n192.0.2.50\n") || strings.Contains(string(own), "198.51.100.7") {
			t.Errorf("%s: the preview's list is not the edited configuration's:\n%s", name, own)
		}
		// The rest of the preview is the edited configuration's too.
		conf, _ := os.ReadFile(filepath.Join(dir, "http.inc"))
		if !strings.Contains(string(conf), "    192.0.2.50 1;") {
			t.Errorf("%s: the preview's http.inc lacks the added row", name)
		}
	}

	// A preview pointed at the directory that holds the ban file: the file
	// of the list's name there is the one in use, so the preview writes its
	// other files and no list.
	if err := Render(edited, banDir, "test"); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(live)
	stat1, _ := os.Stat(live)
	if string(after) != string(before) || !stat0.ModTime().Equal(stat1.ModTime()) {
		t.Fatalf("a preview into the ban file's directory rewrote the list the running nginx reads:\n%s", after)
	}
	if _, err := os.Stat(filepath.Join(banDir, "http.inc")); err != nil {
		t.Errorf("the preview into the ban file's directory rendered nothing: %v", err)
	}
	if got := PreviewBypassPath(edited, banDir); got != "" {
		t.Errorf("PreviewBypassPath for the ban file's directory = %q, want none", got)
	}
	if got, want := PreviewBypassPath(edited, "/tmp/elsewhere"), "/tmp/elsewhere/"+BypassRuntimeFile; got != want {
		t.Errorf("PreviewBypassPath = %q, want %q", got, want)
	}

	// Rendered into its own directory, the same configuration is applied --
	// by the directory's name, by "" (the configuration's own), with a
	// trailing slash, or through a symlink to it.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(outDir, link); err != nil {
		t.Fatal(err)
	}
	for i, dir := range []string{outDir, "", outDir + string(filepath.Separator), link} {
		row := "192.0.2." + strconv.Itoa(60+i)
		edited.Nginx.BypassIPs = []string{"203.0.113.0/24", row}
		if err := Render(edited, dir, "test"); err != nil {
			t.Fatalf("render into %q: %v", dir, err)
		}
		if b, _ := os.ReadFile(live); !strings.Contains(string(b), "\n"+row+"\n") || strings.Contains(string(b), "198.51.100.7") {
			t.Errorf("render into %q (the configuration's own directory) did not write the list nginx reads:\n%s", dir, b)
		}
	}
}

// IsLiveOutputDir: the configuration's own directory, however it is written.
func TestIsLiveOutputDir(t *testing.T) {
	var s settings.Settings
	for dir, want := range map[string]bool{
		"":                                      true,
		settings.DefaultOutputDir:               true,
		settings.DefaultOutputDir + "/":         true,
		settings.DefaultOutputDir + "/../nginx": true,
		settings.DefaultOutputDir + "/preview":  false,
		"/tmp/unmask-render-123":                false,
		"/etc/unmask":                           false,
	} {
		if got := IsLiveOutputDir(s, dir); got != want {
			t.Errorf("no output_dir set: IsLiveOutputDir(%q) = %v, want %v", dir, got, want)
		}
	}
	// Written with space around it, as a quoted value can be: the daemon
	// drops the space before it passes the directory on, and that render is
	// the live one.
	for _, written := range []string{"/srv/unmask/out", " /srv/unmask/out ", "/srv/unmask/out/"} {
		s.Nginx.OutputDir = written
		for dir, want := range map[string]bool{
			"":                        true,
			"/srv/unmask/out":         true,
			"/srv/unmask/out/":        true,
			settings.DefaultOutputDir: false,
		} {
			if got := IsLiveOutputDir(s, dir); got != want {
				t.Errorf("output_dir %q: IsLiveOutputDir(%q) = %v, want %v", written, dir, got, want)
			}
		}
	}
	s.Nginx.OutputDir = "   "
	if got := LiveOutputDir(s); got != settings.DefaultOutputDir {
		t.Errorf("an output_dir of spaces renders into %q, want the default", got)
	}
}

// RenderForChange says what the reload notice goes by: whether this render
// moved anything nginx has to load.  A caller that tells the operator to
// reload asks it, so that a change of bypass rows alone -- read by the module
// as nginx runs -- does not send anyone to reload for nothing.
func TestRenderForChange(t *testing.T) {
	s, outDir, _ := bypassRenderSettings(t)
	render := func(what string) bool {
		t.Helper()
		changed, err := RenderForChange(s, outDir, "test", RenderCause{Kind: RenderByConfigFile})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return changed
	}
	if !render("the first render") {
		t.Error("the first render reported nothing for nginx to load")
	}
	// In another second, so the render stamps differ (see
	// TestBypassOnlyChangeNeedsNoReload).
	time.Sleep(1100 * time.Millisecond)
	if render("the same settings again") {
		t.Error("a render of the same settings reported a change")
	}
	s.Nginx.BypassIPs = append(s.Nginx.BypassIPs, "198.51.100.64/26")
	if render("a bypass row added") {
		t.Error("a change of bypass rows alone reported something for nginx to load")
	}
	s.Nginx.StatsExcludeIPs = append(s.Nginx.StatsExcludeIPs, "192.0.2.10")
	if !render("a statistics exclusion added") {
		t.Error("a change nginx has to load was not reported")
	}
}

// A change to the bypass ranges alone keeps the render id and raises neither
// the reload marker nor the substantive-change marker: the module reads them
// at run time.  A change nginx does have to load -- the statistics
// exclusions, which also feed $unmask_stats_excluded -- still does.
func TestBypassOnlyChangeNeedsNoReload(t *testing.T) {
	s, outDir, banDir := bypassRenderSettings(t)
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	id0, _ := RenderIDOnDisk(outDir)
	if id0 == "" {
		t.Fatal("no render id on disk")
	}
	_ = os.Remove(filepath.Join(outDir, ReloadNeededMarker))
	_ = os.Remove(filepath.Join(outDir, SubstantiveRenderMarker))

	// In another second than the first render, so http.inc is rewritten with
	// another render stamp too -- what a hub pull hours later meets.  (CI ran
	// the two renders in different seconds and failed where a fast machine
	// passed: the comparison used to see the stamp.)
	time.Sleep(1100 * time.Millisecond)
	s.Nginx.BypassIPs = append(s.Nginx.BypassIPs, "198.51.100.64/26")
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	if id, _ := RenderIDOnDisk(outDir); id != id0 {
		t.Errorf("a bypass-only change moved the render id %s -> %s", id0, id)
	}
	for _, m := range []string{ReloadNeededMarker, SubstantiveRenderMarker} {
		if _, err := os.Stat(filepath.Join(outDir, m)); err == nil {
			t.Errorf("a bypass-only change left %s", m)
		}
	}
	conf, _ := os.ReadFile(filepath.Join(outDir, "http.inc"))
	if !strings.Contains(string(conf), "    198.51.100.64/26 1;") {
		t.Errorf("the static geo was not brought up to date for an older module")
	}
	if b, _ := os.ReadFile(filepath.Join(banDir, BypassRuntimeFile)); !strings.Contains(string(b), "\n198.51.100.64/26\n") {
		t.Errorf("the run-time list lacks the new range")
	}

	s.Nginx.StatsExcludeIPs = append(s.Nginx.StatsExcludeIPs, "192.0.2.10")
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	if id, _ := RenderIDOnDisk(outDir); id == id0 {
		t.Errorf("a statistics-exclusion change kept the render id")
	}
	if _, err := os.Stat(filepath.Join(outDir, ReloadNeededMarker)); err != nil {
		t.Errorf("a change nginx has to load left no reload marker")
	}
	// The notice names what has to be loaded -- the statistics exclusions --
	// and not the static bypass geo, which changed with them.
	rec, ok := ReadRenderRecord(outDir)
	if !ok {
		t.Fatal("no render record")
	}
	stats := false
	for _, c := range rec.Changes {
		if strings.Contains(c.Block, "$unmask_bypass_ip_static") {
			t.Errorf("the reload notice names the static bypass geo: %+v", c)
		}
		stats = stats || strings.Contains(c.Block, "unmask_stats_excluded")
	}
	if !stats {
		t.Errorf("the reload notice does not name the statistics exclusions: %+v", rec.Changes)
	}
}

func TestMaskBypassStatic(t *testing.T) {
	a := "x\ngeo $unmask_bypass_ip_static {\n    default 0;\n    192.0.2.1 1;\n}\nmap y\n"
	b := "x\ngeo $unmask_bypass_ip_static {\n    default 0;\n    198.51.100.0/24 1;\n    192.0.2.1 1;\n}\nmap y\n"
	if maskBypassStatic(a) != maskBypassStatic(b) {
		t.Errorf("two renders that differ only in the static geo's entries mask differently")
	}
	c := strings.Replace(b, "map y", "map z", 1)
	if maskBypassStatic(a) == maskBypassStatic(c) {
		t.Errorf("a change outside the static geo was masked away")
	}
}
