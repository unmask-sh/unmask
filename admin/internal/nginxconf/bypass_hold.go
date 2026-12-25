// bypass_hold.go: a published list that is turned off stays in the run-time
// bypass list until nginx runs the configuration without it.
//
// What a list does reaches nginx on two roads.  The module reads bypass-ip.txt
// as it runs, within a second of a render.  The names -- which crawlers pass by
// their User-Agent, and which only from their vendor's addresses -- are in
// http.inc, and nginx has them with its next reload, which is the operator's to
// make.  A list that is on takes its crawlers' names out of http.inc: their
// addresses pass them.  Turned off, the addresses used to go at once and the
// names came back with the reload, and from the one to the other, a minute or
// some days, the vendor's own crawler had neither.  Googlebot got the check
// page.
//
// So a list leaves the file once nginx is known to run the configuration that
// was rendered without it, and until then its addresses pass as before.  The
// file says which lists it was written with, in one line of its header, and
// that is all there is to remember: the next render -- a save, the daemon's
// start, a package's -- keeps every list that line names and the settings no
// longer turn on.  It keeps none when nginx runs the very configuration it is
// about to write (SetLoadedRender), and the daemon renders again once that is
// so (HeldBypassLists; handlers' list release).  Where nothing says what nginx
// runs, the list stays: to err on that side lets a vendor's addresses through
// a while longer, and on the other it refuses a search engine.
//
// Only lists that some crawler's name leans on are kept.  Chrome's prefetch
// addresses, or a monitoring service's, take no name out of http.inc, and go
// at once, as a row the operator wrote does.
package nginxconf

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// bypassListsLine starts the header line that names the published lists the
// file was written with, the kept ones included.
const bypassListsLine = "# Published lists in this file:"

// loadedRender: SetLoadedRender's function.
var loadedRender atomic.Pointer[func() string]

// SetLoadedRender gives this process's renders a way to ask which
// configuration nginx runs: f returns the render id of the http.inc on disk
// when nginx is known to run that one and no other, and "" when that is not
// known.  The daemon sets it (renderwatch.Watch.Loaded).  A process without it
// -- `unmask render-nginx` -- keeps every list that is turned off, and the
// daemon lets it go.
func SetLoadedRender(f func() string) {
	if f == nil {
		loadedRender.Store(nil)
		return
	}
	loadedRender.Store(&f)
}

// nginxRuns reports whether nginx is known to run the configuration id names.
func nginxRuns(id string) bool {
	f := loadedRender.Load()
	return f != nil && id != "" && (*f)() == id
}

// keptLists: the published lists a render keeps in the file although the
// settings do not turn them on: the ones cur, the file as it is, was written
// with.  httpInc is the http.inc on disk before this render; its own ranges are
// what passes where there is no file (nil when there is none either).
func keptLists(cur, httpInc []byte, on []string) []string {
	ids, known := listsInFile(cur)
	if !known {
		entries := cur
		if cur == nil {
			entries = staticBypassEntries(httpInc)
		}
		ids = listsAmong(entries)
	}
	names := AutoBypassCandidateIDs()
	var out []string
	for _, id := range ids {
		if g := bypassIPGroupByID(id); g != nil && names[id] && !slices.Contains(on, id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// listsInFile reads the header line of a run-time bypass list.  known is false
// for a file without one: from 0.1.63 or before, or no file at all.
func listsInFile(text []byte) (ids []string, known bool) {
	sc := bufio.NewScanner(bytes.NewReader(text))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "#") {
			break
		}
		if rest, ok := strings.CutPrefix(line, bypassListsLine); ok {
			return strings.Fields(rest), true
		}
	}
	return nil, false
}

// listsAmong: the published lists a file without the header line was written
// with, by its entries: the lists more than half of whose prefixes it has.  Not
// all of them -- the file may be from before the vendor's last change -- and
// more than some: two vendors' lists, or two of one vendor's, can share a few.
func listsAmong(entries []byte) []string {
	have := map[string]bool{}
	for _, line := range strings.Split(string(entries), "\n") {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
			have[line] = true
		}
	}
	if len(have) == 0 {
		return nil
	}
	var out []string
	for i := range BypassIPGroups {
		prefixes, n := BypassIPGroups[i].Prefixes(), 0
		for _, p := range prefixes {
			if have[p] {
				n++
			}
		}
		if 2*n > len(prefixes) {
			out = append(out, BypassIPGroups[i].ID)
		}
	}
	return out
}

// staticBypassEntries: the entries of the bypass geo of a rendered http.inc,
// one a line.
func staticBypassEntries(conf []byte) []byte {
	m := bypassStaticRE.FindSubmatch(conf)
	if m == nil {
		return nil
	}
	return bytes.ReplaceAll(m[2], []byte(" 1;"), nil)
}

// HeldBypassLists: the published lists the run-time bypass list in use still
// has, and the settings no longer turn on: turned off, or resting for a stopped
// crawler, and kept until nginx is reloaded.  It reads the file's header.
func HeldBypassLists(s settings.Settings) []string {
	path := BypassRuntimePathOf(s)
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	head, _ := io.ReadAll(io.LimitReader(f, 8192)) // the header; the lists' ids are some 400 bytes
	if _, known := listsInFile(head); !known {
		return nil
	}
	return keptLists(head, nil, EffectiveBypassIPPresets(s.Nginx))
}

// BypassListInUse: what the run-time bypass list of a host that runs s should
// say, given what it says now -- cur, the file's text -- and the lists among it
// that are kept until nginx is reloaded.  For `unmask doctor`, which cannot
// tell whether nginx has been.
func BypassListInUse(s settings.Settings, cur []byte) (want []byte, held []string) {
	on := EffectiveBypassIPPresets(s.Nginx)
	if _, known := listsInFile(cur); known {
		held = keptLists(cur, nil, on)
	}
	return bypassRuntimeText(on, held, mergeBypassIPs(s), sanitizeIPs(statsExcludeList(s.Nginx))), held
}
