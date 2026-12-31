package nginxconf

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FailsafeMarker is the breadcrumb the plugin's place-module.sh leaves in the
// render dir when its fail-safe strips the native wiring -- no bundled module
// matches the host nginx, or `nginx -t` failed on something of unmask's.
// While it exists the module is not loaded, so the render must not name the
// module's directives or variables: Render reads it and writes the degraded
// configuration (renderData.Degraded).  place-module clears it on the next
// `nginx -t` that passes with the module wired, and renders again.
const FailsafeMarker = ".native-failsafe"

// FailsafeOtherOpenSSL begins the reason in a marker that is there because
// nginx runs on an OpenSSL the plugin has no module for.
const FailsafeOtherOpenSSL = "no module for this nginx's OpenSSL"

// FailsafePackageDir is where place-module.sh writes the marker: the
// package's render dir.  place-module reads no config.yml, so an install
// rendering elsewhere (nginx.output_dir) is still told through this path --
// the marker counts from either dir.  A variable so a test can point it at a
// scratch dir (the TestMains of the packages that render do, so a marker
// left on the test host cannot turn every render degraded).
var FailsafePackageDir = "/var/lib/unmask/nginx"

// failsafeMarkerPath is the marker that applies to a render into dir: the
// one in dir, else the one in FailsafePackageDir.
func failsafeMarkerPath(dir string) (string, bool) {
	for _, d := range []string{dir, FailsafePackageDir} {
		if d == "" {
			continue
		}
		p := filepath.Join(d, FailsafeMarker)
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

// FailsafeActive reports whether a render into dir is under the fail-safe:
// the marker is in dir, or in the package dir place-module writes to.
func FailsafeActive(dir string) bool {
	_, ok := failsafeMarkerPath(dir)
	return ok
}

// FailsafeState reads the marker that applies to dir (see FailsafeActive):
// whether there is one, the reason place-module wrote ("" when it gave
// none), and when it was written.
func FailsafeState(dir string) (active bool, reason string, since time.Time) {
	p, ok := failsafeMarkerPath(dir)
	if !ok {
		return false, "", time.Time{}
	}
	fi, err := os.Stat(p)
	if err != nil {
		return false, "", time.Time{}
	}
	reason, _ = failsafeMarkerLine(p, "reason:")
	return true, reason, fi.ModTime()
}

// failsafeMarkerLine returns what the marker at path says after key, on the
// first line that begins with it, and whether there is one.
func failsafeMarkerLine(path, key string) (value string, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(ln, key); ok {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// FailsafeInert reports whether the marker that applies to dir says more
// than "the module is not loaded": an `inert:` line, written when nginx does
// not read unmask's http scope either -- the log format, the maps and the
// upstream that server.inc names are defined there -- or refuses it with the
// module out.  The first happens to an nginx built from source, whose
// nginx.conf carries the two include lines by the operator's hand: a panel
// that installs another build writes that file anew, or brings an older copy
// back, and tests the result before it starts nginx.  The second happens when
// something in http.inc is what nginx will not take, or will not take together
// with a directive of the host's own.  A server.inc with a single directive in
// it would stop the first nginx, a map in http.inc the second; rendered inert
// (renderData.Inert) the files carry neither, and the sites start as they
// would without unmask.  place-module writes the line and takes it away with
// the marker.
func FailsafeInert(dir string) bool {
	p, ok := failsafeMarkerPath(dir)
	if !ok {
		return false
	}
	_, inert := failsafeMarkerLine(p, "inert:")
	return inert
}

// FailsafeInertWhy is what the marker's `inert:` line gives as the cause, up to
// the semicolon behind which it says what follows from it; "" without the line.
func FailsafeInertWhy(dir string) string {
	p, ok := failsafeMarkerPath(dir)
	if !ok {
		return ""
	}
	line, _ := failsafeMarkerLine(p, "inert:")
	why, _, _ := strings.Cut(line, ";")
	return strings.TrimSpace(why)
}

// failsafeBuildingMax is how long a marker's `building:` line is taken at
// its word.  place-module waits an hour at the most for a build to end and
// places the module again; a line older than this was left by a run that was
// cut short, and what it hides -- the module is out -- has to be said.
const failsafeBuildingMax = 90 * time.Minute

// FailsafeBuilding reports whether the marker that applies to dir is there
// for a build of nginx that is still going on, and the directory it runs in.
//
// A hosting panel that updates nginx compiles the new version beside the one
// in use and tests it with the configuration in use before it replaces the
// binary.  For that test place-module takes the module out of the
// configuration on disk, and puts it back when the build is over (its
// build_watch).  The nginx that runs has the module and the configuration
// loaded all the while: protection is on, and a reload is the one thing that
// would end it.  So while this holds, the marker is no alarm, and the render
// nginx "has not loaded yet" is not one to load.  When nginx was reloaded in
// that time after all, place-module takes the line out of the marker, and
// the marker is the alarm it always is.
func FailsafeBuilding(dir string) (src string, building bool) {
	p, ok := failsafeMarkerPath(dir)
	if !ok {
		return "", false
	}
	fi, err := os.Stat(p)
	if err != nil || time.Since(fi.ModTime()) > failsafeBuildingMax {
		return "", false
	}
	src, ok = failsafeMarkerLine(p, "building:")
	return src, ok && src != ""
}

// ReloadNeededMarker is written beside the rendered files by every render
// that changed one of them, with the render id the files now carry -- but not
// while the plugin's fail-safe has the module out: that render is not one to
// load into an nginx that still has the module (see Render).  It says
// "nginx has not loaded this render yet" to whatever applies reloads -- the
// container gateway, an operator's tooling, the metrics -- and is removed
// once the access log shows nginx running that id (renderwatch.Settle).
// Written only where that log reaches the daemon (the native install and
// the container gateway); an install that sends none gets no marker.  Config only: the module file changing is a restart matter, not
// this one.
const ReloadNeededMarker = ".reload-needed"

// writeReloadNeeded records that the render with id waits for a reload.
// Best effort, like the other markers: a marker that could not be written
// leaves the admin's own reload notice, which reads the log, as the signal.
func writeReloadNeeded(dir, id string) {
	_ = os.WriteFile(filepath.Join(dir, ReloadNeededMarker), []byte(id+"\n"), 0o644)
}

// ReloadNeeded reports whether a render in dir waits for a reload, and which
// (the id the marker names; "" from a marker without one).
func ReloadNeeded(dir string) (id string, waiting bool) {
	if dir == "" {
		return "", false
	}
	b, err := os.ReadFile(filepath.Join(dir, ReloadNeededMarker))
	if err != nil {
		return "", false
	}
	id, _, _ = strings.Cut(string(b), "\n")
	return strings.TrimSpace(id), true
}

// ClearReloadNeeded removes the marker in dir when it names id (or when id
// is "": whatever it names).  A marker naming another id is a newer render's,
// written after the verdict that led here, and stays.  Reports whether a
// marker was removed.
func ClearReloadNeeded(dir, id string) bool {
	if dir == "" {
		return false
	}
	cur, waiting := ReloadNeeded(dir)
	if !waiting || (id != "" && cur != id) {
		return false
	}
	return os.Remove(filepath.Join(dir, ReloadNeededMarker)) == nil
}
