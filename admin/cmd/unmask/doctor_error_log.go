package main

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxpath"
)

// nginxErrorLogReport is what checkNginxErrorLog found in the log's tail.
type nginxErrorLogReport struct {
	Uninit  map[string]int // variable name -> lines
	Fatal   int            // [emerg] / [crit] / [alert] lines
	FatalAt string         // the time the last of them carries
	// NoJA4: the module's "no JA4 for a TLS connection" lines -- its
	// ClientHello callback was replaced on the SSL_CTX (checkNginxErrorLog).
	NoJA4  int
	Benign int // fatal-severity lines that report no failure (benignAlert)
	Lines  int
}

// errorLogLine: a line as nginx writes it -- the time, the severity, pid#tid,
// for a request its connection -- and then the message.
//
// A line quotes what the visitor sent, and a path decoded from %0a starts a
// line of its own, which can be made to look like any other.  So a severity
// counts in its own place alone, and doctor prints no line: only counts, a
// time and the command that shows them.
var errorLogLine = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(\w+)\] \d+#\d+: (?:\*\d+ )?(.*)`)

// uninitVar: one of unmask's variables read before the rewrite phase set it.
// Those of the site's own configuration are the operator's to know.
var uninitVar = regexp.MustCompile(`^using uninitialized "(unmask_\w+)" variable`)

// benignAlert: a fatal-severity line that reports no failure.  The Lua
// module, built against a LuaJIT other than OpenResty's, says so at [alert]
// every time nginx reads its configuration -- a test, a reload, a start -- so
// on such a host the tail always holds one, and it says nothing about unmask.
const benignAlert = "detected a LuaJIT version which is not OpenResty's"

// scanNginxErrorLog picks out of nginx error-log lines what a functional test
// cannot see: a variable read before it is set, and the fatal-severity lines
// (a reload that failed, a module that did not load, a worker that died).
// [error] and below are nginx's ordinary chatter.
func scanNginxErrorLog(r io.Reader) nginxErrorLogReport {
	rep := nginxErrorLogReport{Uninit: map[string]int{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		rep.Lines++
		m := errorLogLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		at, severity, msg := m[1], m[2], m[3]
		switch severity {
		case "emerg", "crit", "alert":
			if strings.HasPrefix(msg, benignAlert) {
				rep.Benign++
				continue
			}
			rep.Fatal++
			rep.FatalAt = at
		case "warn":
			if v := uninitVar.FindStringSubmatch(msg); v != nil {
				rep.Uninit[v[1]]++
			} else if strings.HasPrefix(msg, "unmask: no JA4 for a TLS connection") {
				rep.NoJA4++
			}
		}
	}
	return rep
}

// nginxErrorLogPath: the file the first error_log of the configuration names,
// or the one nginx was built with.  "" when there is nothing to read here --
// no nginx on this host, or a log that goes to stderr or syslog.
func nginxErrorLogPath(conf nginxConfig) string {
	if _, err := exec.LookPath("nginx"); err != nil {
		return ""
	}
	named := ""
	for ln := range strings.Lines(conf.text) {
		if f := strings.Fields(ln); len(f) > 1 && f[0] == "error_log" {
			named = strings.Trim(strings.TrimSuffix(f[1], ";"), `"'`)
			break
		}
	}
	return nginxpath.ErrorLogFile(named)
}

// errorLogCommand shows the lines checkNginxErrorLog counts: the ones that
// start with nginx's time -- a %0a in a path makes a line of its own -- and
// not the Lua module's notice (benignAlert), of which every load of the
// configuration writes one: three of them are all that tail would show.
func errorLogCommand(path string) string {
	return "sudo grep -E '^[0-9/]+ [0-9:]+ \\[(emerg|crit|alert)\\]|using uninitialized \"unmask_' " + path + " | grep -v 'detected a LuaJIT version' | tail -3"
}

// checkNginxErrorLog reads the tail of nginx's error log for what the
// functional checks above cannot see.  "using uninitialized ... variable"
// means a directive in the rendered config reads a variable before
// server.inc sets it -- the gateway's health checks logged one per probe
// for a week in 0.1.38 while every test passed.  [emerg] / [crit] / [alert]
// is a reload that failed, a module that did not load, a worker that died.
//
// A log that is not there, and one that is no file (a container's error.log
// is a link to /dev/stderr: reading that waits for as long as somebody
// writes), is silent.
func checkNginxErrorLog(path string, addOK, addSkip, addWarn func(t, m string)) {
	if path == "" {
		return
	}
	st, err := os.Stat(path)
	if err == nil && !st.Mode().IsRegular() {
		return
	}
	var f *os.File
	if err == nil {
		f, err = os.Open(path)
	}
	if err != nil {
		if os.IsPermission(err) {
			// 0640 and not ours to read is the packaged default on both
			// families.  Doctor runs as the daemon user on purpose, and
			// `sudo unmask doctor` arrives here just the same.
			addSkip("nginx error log", fmt.Sprintf("not read: %s is not open to %s, the user these checks run as.  `%s` shows what they look for; nothing printed is good.", path, runsAs(), errorLogCommand(path)))
		}
		return
	}
	defer f.Close()
	const tail = 4 << 20 // the last 4 MB: a busy site's day, a quiet one's month
	var r io.Reader = f
	if st.Size() > tail {
		if _, err := f.Seek(st.Size()-tail, io.SeekStart); err == nil {
			br := bufio.NewReader(f)
			_, _ = br.ReadString('\n') // drop the partial first line
			r = br
		}
	}
	rep := scanNginxErrorLog(r)
	if rep.NoJA4 > 0 {
		// The module says it once a minute while it lasts, so the count is
		// the minutes of the tail it covers, not the requests.
		addWarn("nginx TLS callback", fmt.Sprintf("%s: %d line(s) say the module's ClientHello callback never ran on a TLS connection -- SSL_CTX_set_msg_callback holds one function per server context, so another module (or an nginx debug build) that sets it after unmask replaces it, and JA4-based decisions do not apply while it does. `nginx -T` lists the loaded modules; load one of the two, or report which module it is.", path, rep.NoJA4))
	}
	if len(rep.Uninit) == 0 && rep.Fatal == 0 {
		benign := ""
		if rep.Benign > 0 {
			benign = fmt.Sprintf(" (%d [alert] line(s) of the Lua module's LuaJIT notice, written at every configuration load, are not failures and are left out)", rep.Benign)
		}
		addOK("nginx error log", fmt.Sprintf("no uninitialized-variable warning and no [emerg]/[crit]/[alert] line in the last %d line(s) of %s%s", rep.Lines, path, benign))
		return
	}
	if len(rep.Uninit) > 0 {
		var parts []string
		for _, n := range slices.Sorted(maps.Keys(rep.Uninit)) {
			parts = append(parts, fmt.Sprintf("$%s x%d", n, rep.Uninit[n]))
		}
		const show = 5
		if len(parts) > show {
			parts = append(parts[:show], "...")
		}
		addWarn("nginx error log", fmt.Sprintf("%s: a variable is read before it is set (%s) -- a directive in the rendered config runs ahead of server.inc's initialisation. After an upgrade, `unmask render-nginx` then reload nginx; if it persists on the current version, please report it with a line that `%s` shows.", path, strings.Join(parts, ", "), errorLogCommand(path)))
	}
	if rep.Fatal > 0 {
		addWarn("nginx error log", fmt.Sprintf("%s: %d [emerg]/[crit]/[alert] line(s) in its tail, the last at %s.  `%s` shows them, and `sudo nginx -t` says whether the configuration still has the fault.", path, rep.Fatal, rep.FatalAt, errorLogCommand(path)))
	}
}
