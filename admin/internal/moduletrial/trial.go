package moduletrial

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/selabel"
)

// Options of a trial.
type Options struct {
	Nginx  string // the nginx binary
	Module string // the module file, with that nginx's version number in it
	// As is who nginx runs as, for a caller that is root: a trial needs
	// nothing of root's, and an nginx started as root would give the
	// temporary directories of its build to its own user, with another nginx
	// using them.  nil: the caller's user.
	As *syscall.Credential
}

// Report is what there is to say of a trial that passed.
type Report struct {
	Nginx  Version
	Checks int
	Took   time.Duration
}

// errNotTried: something stood in the way of a trial, which says nothing of the
// module and may be gone the next time.
var errNotTried = errors.New("not tried")

// limit is how long a trial may take, whatever it has found by then.  It runs
// before nginx starts (unmask-place-module.service), and nginx waits for it.
const limit = 30 * time.Second

// Run starts the nginx with the module, asks it for what the module reads
// (questions.go), and stops it.  The error says what was wrong: what nginx
// refused, which answer was not the right one, or what the log holds of a
// worker that died.  Before that the nginx is run without the module (alone).
func Run(ctx context.Context, o Options) (Report, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	b, err := Probe(ctx, o.Nginx)
	if err != nil {
		return Report{}, err
	}
	if !b.with("http_realip_module") {
		return Report{}, fmt.Errorf("%w: this nginx is built without --with-http_realip_module, which a trial needs", errNotTried)
	}
	t, err := newTrial(b, o)
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = os.RemoveAll(t.dir) }()
	if err := t.alone(ctx); err != nil {
		return Report{}, fmt.Errorf("%w: this nginx, without the module, does not run on the configuration of a trial: %w", errNotTried, err)
	}
	srv, err := t.start(ctx, "nginx.conf")
	if err != nil {
		return Report{}, err
	}
	defer srv.kill()
	asking, giveUp := context.WithCancel(ctx)
	defer giveUp()
	go t.watch(asking, giveUp)
	if err = t.ask(asking, srv); err == nil {
		err = srv.quit()
	}
	if err != nil && ctx.Err() != nil {
		err = fmt.Errorf("not over within %s: %w", limit, err)
	} else if err != nil && srv.wasStopped() {
		return Report{}, fmt.Errorf("%w to the end: nginx was stopped from outside (%w)", errNotTried, err)
	}
	// A worker that died is the reason for whatever went unanswered.  The
	// master says so once it has seen to it, and has when it is gone itself.
	// By then it may also say that it killed one itself, which did not go when
	// it was told to: that is no reason.
	line := t.complaint()
	if strings.HasSuffix(line, killed) { // and this is not the module's doing
		return Report{}, fmt.Errorf("%w to the end: %s", errNotTried, line)
	}
	srv.kill()
	if line == "" {
		if line = t.complaint(); strings.HasSuffix(line, killed) {
			line = ""
		}
	}
	if line != "" {
		if err != nil {
			line += " (" + err.Error() + ")"
		}
		err = errors.New(line)
	}
	if err != nil {
		return Report{}, err
	}
	return Report{Nginx: b.Version, Checks: t.checks, Took: time.Since(start)}, nil
}

// Build is what an nginx says of itself (nginx -V).
type Build struct {
	Version Version
	options string // its configure line
}

var (
	versionLine = regexp.MustCompile(`(?m)^(\S+) version: (\S+)`)
	nginxValue  = regexp.MustCompile(`^nginx/([0-9]+\.[0-9]+\.[0-9]+)$`)
)

// Probe asks an nginx for its version and build options.  A fork that names
// an nginx version beside its own is refused: its structures are its own.
func Probe(ctx context.Context, nginx string) (Build, error) {
	out, err := exec.CommandContext(ctx, nginx, "-V").CombinedOutput()
	if err != nil {
		return Build{}, fmt.Errorf("%s -V: %w", nginx, err)
	}
	return parseBuild(string(out))
}

func parseBuild(out string) (Build, error) {
	var b Build
	for _, m := range versionLine.FindAllStringSubmatch(out, -1) {
		v := nginxValue.FindStringSubmatch(m[2])
		if m[1] != "nginx" || v == nil {
			return Build{}, fmt.Errorf("a fork of nginx (%s %s)", m[1], m[2])
		}
		b.Version, _ = ParseVersion(v[1])
	}
	if b.Version == (Version{}) {
		return Build{}, errors.New("nginx -V names no version")
	}
	_, b.options, _ = strings.Cut(out, "configure arguments:")
	return b, nil
}

func (b Build) with(module string) bool    { return strings.Contains(b.options, "--with-"+module) }
func (b Build) without(module string) bool { return strings.Contains(b.options, "--without-"+module) }

// luaPath is where an nginx with the Lua module built in, as a hosting panel
// builds it, finds that module's own library.  It loads resty.core at every
// start, whatever the configuration, and does not start without.  Where that
// is says the operator's nginx.conf (lua_package_path), which is not the
// trial's: here it is the prefix of nginx, as the module's documentation and
// the panels have it, or the library's own default, or where LuaJIT looks.
func (b Build) luaPath() string {
	prefix := "/usr/local/nginx"
	for _, f := range strings.Fields(b.options) {
		if p, ok := strings.CutPrefix(f, "--prefix="); ok {
			prefix = p
		}
	}
	return prefix + "/lib/lua/?.lua;/usr/local/lib/lua/?.lua;;"
}

// trial is one run: the directory it has to itself, and what it counts.
type trial struct {
	Options
	build Build
	// What nginx reads is in dir, and what it writes in own, a directory
	// inside that is its user's.  dir is not: root writes there while nginx
	// runs, and in a directory of that user's would follow any link that was
	// put in its way.
	dir, own string
	secret   string // unmask_bv_secret
	moduleID string // what $unmask_module_id has to say of Module
	visitors []*visitor
	usual    []string // what this nginx complains of without the module (alone)
	checks   int
}

// newTrial makes the directory and writes everything nginx reads into it.
func newTrial(b Build, o Options) (*trial, error) {
	t := &trial{Options: o, build: b}
	// What a trial that was killed left there; one takes seconds.
	left, _ := filepath.Glob("/run/unmask-trial-*")
	for _, d := range left {
		if fi, err := os.Lstat(d); err == nil && time.Since(fi.ModTime()) > time.Hour {
			_ = os.RemoveAll(d)
		}
	}
	// /run first: a short name (a unix socket's is limited to 107 bytes), in
	// memory, and there whatever TMPDIR says.
	dir, err := os.MkdirTemp("/run", "unmask-trial-")
	if err != nil {
		if dir, err = os.MkdirTemp("", "unmask-trial-"); err != nil {
			return nil, err
		}
	}
	t.dir, t.own = dir, dir+"/nginx"
	if err = t.open(); err == nil {
		err = t.prepare()
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return t, nil
}

// open lets nginx into the directory, and to the one it has inside.
func (t *trial) open() error {
	selabel.FileForWebServer(t.dir)
	if t.As != nil {
		if err := os.Chmod(t.dir, 0o711); err != nil { //nolint:gosec // to pass through; what is inside is nginx's alone
			return err
		}
	}
	if err := os.Mkdir(t.own, 0o700); err != nil {
		return err
	}
	return t.give(t.own)
}

// write makes a file for nginx to read.
func (t *trial) write(name string, b []byte) error {
	path := t.dir + "/" + name
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	return t.give(path)
}

// give hands what the trial made to the user nginx runs as, under the label
// that lets a confined nginx have it.
func (t *trial) give(path string) error {
	selabel.FileForWebServer(path)
	if t.As == nil {
		return nil
	}
	return os.Lchown(path, int(t.As.Uid), int(t.As.Gid))
}

// server is the nginx of a trial.
type server struct {
	cmd  *exec.Cmd
	done chan struct{} // closed when it has ended
	err  error         // how, once done is closed
}

// upWait is how long nginx is given to listen, and stopWait to end.
const (
	upWait   = 15 * time.Second
	stopWait = 5 * time.Second
)

// alone runs nginx without the module, on the same configuration less what is
// the module's, and has it answer every visitor once.  What it complains of
// then is not the module's doing when it says so again: another module that is
// built into it and finds a library too old, a host with no AIO contexts left.
// Nor is the version of HTTP it answers in.  And an nginx that does not get as
// far as an answer says nothing of the module.
func (t *trial) alone(ctx context.Context) error {
	srv, err := t.start(ctx, "alone.conf")
	if err != nil {
		return err
	}
	for _, v := range t.visitors {
		var a answer
		if a, err = t.get(ctx, v, "/", clean); err != nil {
			break
		}
		v.proto = a.proto
	}
	srv.kill()
	if err != nil {
		if line := t.complaint(); line != "" {
			err = fmt.Errorf("%s (%w)", line, err)
		}
		return err
	}
	for _, v := range t.visitors {
		v.http.CloseIdleConnections()
	}
	t.usual = t.complaints()
	// nginx takes its sockets with it, unless it had to be killed.
	for _, s := range []string{t.plainSocket(), t.tlsSocket()} {
		_ = os.Remove(s)
	}
	return nil
}

// start runs nginx on conf, a file of the trial's, and waits until it listens.
func (t *trial) start(ctx context.Context, conf string) (*server, error) {
	args := []string{"-p", t.dir + "/", "-c", t.dir + "/" + conf}
	if t.build.Version.AtLeast(Version{1, 19, 5}) {
		// Or it opens the log it was built with, and a module it refuses
		// leaves its line in the operator's error log.
		args = append(args, "-e", t.errorLog())
	}
	out, err := os.OpenFile(t.output(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = out.Close() }()

	cmd := exec.Command(t.Nginx, args...)
	cmd.Dir = t.dir
	cmd.Stdout, cmd.Stderr = out, out
	for _, e := range os.Environ() {
		// The sockets of a running nginx, when one is being upgraded.
		if !strings.HasPrefix(e, "NGINX=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "LUA_PATH="+t.build.luaPath())
	// A process group of its own, to reach its worker by.  The signal is
	// for this process being killed before it could stop nginx; the kernel
	// sends it when the thread that started the child ends, which is why the
	// thread is held (and drops it where SELinux gives nginx a domain of its
	// own -- there a service's control group is what is left).
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM, Credential: t.As}
	noCoreDumps()
	runtime.LockOSThread()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("could not start nginx: %w", err)
	}
	s := &server{cmd: cmd, done: make(chan struct{})}
	go func() {
		s.err = cmd.Wait()
		close(s.done)
	}()

	up := time.NewTimer(upWait)
	defer up.Stop()
	for {
		if err := t.listening(); err == nil {
			return s, nil
		}
		select {
		case <-s.done:
			// What it stopped at comes last.
			if c := t.complaints(); len(c) > 0 {
				return nil, errors.New(c[len(c)-1])
			}
			if s.wasStopped() {
				return nil, fmt.Errorf("%w: nginx was stopped from outside", errNotTried)
			}
			return nil, fmt.Errorf("nginx ended at once: %w", s.err)
		case <-up.C:
			s.kill()
			return nil, fmt.Errorf("nginx did not listen within %s", upWait)
		case <-ctx.Done():
			s.kill()
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// noCoreDumps: a module that takes nginx down is an answer here, not something
// for the host's crash reports.  Linux hands a core to its handler
// (systemd-coredump, abrt) at any limit but one byte, by which it tells a
// handler that crashed itself (fs/coredump.c).  The limit is this process's,
// and nginx is started with it.
func noCoreDumps() {
	var l syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_CORE, &l) == nil && l.Max >= 1 {
		l.Cur = 1
		_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &l)
	}
}

// quit has nginx finish what it is at and end, and says so when it does not
// end as it should.
func (s *server) quit() error {
	_ = s.cmd.Process.Signal(syscall.SIGQUIT)
	select {
	case <-s.done:
		if s.err != nil {
			return fmt.Errorf("nginx did not end as it should: %w", s.err)
		}
		return nil
	case <-time.After(stopWait):
		return fmt.Errorf("nginx did not end within %s of being asked to", stopWait)
	}
}

// wasStopped reports whether nginx is gone and somebody else is behind it:
// `pkill nginx`, a panel that clears away every nginx of its own before it
// starts one, the kernel when there is no memory left.  None of its own faults
// ends it in good order or with SIGKILL.
func (s *server) wasStopped() bool {
	select {
	case <-s.done:
	case <-time.After(300 * time.Millisecond): // its connections end before it does
		return false
	}
	var e *exec.ExitError
	if !errors.As(s.err, &e) {
		return s.err == nil
	}
	w, ok := e.Sys().(syscall.WaitStatus)
	return ok && w.Signaled() && w.Signal() == syscall.SIGKILL
}

// killed is how nginx says that a worker had to be, or was.
const killed = " exited on signal 9"

// kill ends nginx and its worker, unless it has ended.
func (s *server) kill() {
	group := -s.cmd.Process.Pid
	select {
	case <-s.done:
		// The master is gone; a worker it left behind goes with the group.
		_ = syscall.Kill(group, syscall.SIGKILL)
		return
	default:
	}
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-s.done:
	case <-time.After(stopWait):
	}
	_ = syscall.Kill(group, syscall.SIGKILL)
	<-s.done
}

// watch gives up on a trial as soon as nginx has something to complain about:
// a module that takes the worker down does so again in the next one, for as
// long as nginx is asked.
func (t *trial) watch(ctx context.Context, giveUp func()) {
	for ctx.Err() == nil {
		if t.complaint() != "" {
			giveUp()
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// logLine is an error_log line, and what nginx writes to its terminal: what
// matters of either is behind the level.  A complaint about the configuration
// ends with the place in the file, which is gone by the time it is read.
var logLine = regexp.MustCompile(`\[(emerg|alert|crit|error|warn)\] (?:[0-9]+#[0-9]+: )?(?:\*[0-9]+ )?(.*?)(?: in \S+/(?:nginx|alone)\.conf:[0-9]+)?$`)

// Where nginx writes: its terminal, and its log.
func (t *trial) output() string   { return t.dir + "/output" }
func (t *trial) errorLog() string { return t.own + "/error.log" }

// logLines is what nginx has written to one of the two.
func (t *trial) logLines(path string) []string {
	b, err := readUpTo(path, 8<<20) // a trial leaves a hundredth of that
	if err != nil {
		return nil
	}
	lines := strings.Split(string(b), "\n")
	return lines[:len(lines)-1] // what is behind the last end of a line is still being written
}

// complaint is the first of nginx's lines that say something is wrong, "" when
// there is none.
func (t *trial) complaint() string {
	if c := t.complaints(); len(c) > 0 {
		return c[0]
	}
	return ""
}

// complaints are those lines, less what this nginx says without the module as
// well: a worker that died, a connection that was left open, the module's own
// complaints.
func (t *trial) complaints() []string {
	var found []string
	for _, l := range append(t.logLines(t.output()), t.logLines(t.errorLog())...) {
		m := logLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		level, text := m[1], m[2]
		switch {
		case level == "warn" && !strings.HasPrefix(text, "unmask:"),
			slices.Contains(t.usual, text),
			strings.Contains(text, "could not open error log file"),
			// An older nginx with a later OpenSSL: about its own configuration
			// (before 1.11), and about a client that hung up, as Go's does with a
			// connection it finds it does not need.
			strings.Contains(text, "dh key too small"),
			strings.Contains(text, "unexpected eof while reading"),
			strings.HasPrefix(text, t.unread()): // the trial's own doing
		default:
			found = append(found, text)
		}
	}
	return found
}
