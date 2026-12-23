package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// entrypointConfig runs docker/entrypoint.sh the way the image does on its
// first start (entrypointRun) and returns the config.yml it wrote as the
// daemon loads it.
func entrypointConfig(t *testing.T, env ...string) (settings.Settings, error) {
	t.Helper()
	return settings.Load(filepath.Join(entrypointRun(t, nil, env...), "etc", "unmask", "config.yml"))
}

// entrypointRun runs docker/entrypoint.sh the way the image does on its
// first start -- no config.yml yet -- under a throwaway root (its absolute
// paths pointed into a temporary directory, `unmask` and `id` stood in for,
// and whatever stubs names beside them), and returns that root.
func entrypointRun(t *testing.T, stubs map[string]string, env ...string) string {
	t.Helper()
	root, path := entrypointRoot(t, stubs)
	if out, err := entrypointExec(root, path, env...); err != nil {
		t.Fatalf("entrypoint: %v\n%s", err, out)
	}
	return root
}

// entrypointExec runs the script entrypointRoot prepared, with env, and
// returns what it printed.
func entrypointExec(root, path string, env ...string) ([]byte, error) {
	cmd := exec.Command("sh", path, "version")
	cmd.Env = append([]string{"PATH=" + filepath.Join(root, "bin") + ":" + os.Getenv("PATH")}, env...)
	return cmd.CombinedOutput()
}

// entrypointRoot prepares the throwaway root entrypointRun describes and the
// script pointed into it, and runs nothing: a test that wants a config.yml
// to be there already writes it first.
func entrypointRoot(t *testing.T, stubs map[string]string) (root, path string) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "docker", "entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	root = t.TempDir()
	for _, d := range []string{"etc/unmask", "var/lib/unmask", "run/unmask", "bin"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.NewReplacer(
		"/usr/local/bin/unmask", filepath.Join(root, "bin", "unmask"),
		"/etc/unmask", filepath.Join(root, "etc", "unmask"),
		"/var/lib/unmask", filepath.Join(root, "var", "lib", "unmask"),
		"/run/unmask", filepath.Join(root, "run", "unmask"),
	).Replace(string(src))
	path = filepath.Join(root, "entrypoint.sh")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// The daemon the script execs at its end, and an `id` that is not root
	// (so the chown of the volumes is skipped).
	all := map[string]string{"unmask": "#!/bin/sh\nexit 0\n", "id": "#!/bin/sh\necho 1000\n"}
	for name, body := range stubs {
		all[name] = body
	}
	for name, body := range all {
		if err := os.WriteFile(filepath.Join(root, "bin", name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root, path
}

// The first start bound the daemon to every interface of the container,
// while the image's own nginx reaches it on the loopback.  What the wider
// bind served was a neighbour on the same Docker network -- and the daemon
// believes whoever connects to it about the visitor's address, the way it
// believes nginx.  The skeleton binds the loopback; UNMASK_BIND names
// another address for a daemon that is meant to be reached from outside the
// container; and a volume written before says so in the log on every start,
// since an existing config.yml is never rewritten.
func TestDockerEntrypointBindsTheDaemonToTheLoopback(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	s, err := entrypointConfig(t, "UNMASK_GATEWAY=1")
	if err != nil {
		t.Fatal(err)
	}
	if s.Server.Bind != "127.0.0.1" {
		t.Errorf("a first start binds the daemon to %q, want the loopback", s.Server.Bind)
	}
	s, err = entrypointConfig(t, "UNMASK_GATEWAY=1", "UNMASK_BIND=0.0.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if s.Server.Bind != "0.0.0.0" {
		t.Errorf("UNMASK_BIND=0.0.0.0 gave server.bind %q", s.Server.Bind)
	}
	// nginx said to be elsewhere (a sidecar that reaches this container by
	// name): the daemon has to be reachable from it, as it always was.
	s, err = entrypointConfig(t, "UNMASK_DAEMON_ADDR=unmask:9477")
	if err != nil {
		t.Fatal(err)
	}
	if s.Server.Bind != "0.0.0.0" {
		t.Errorf("UNMASK_DAEMON_ADDR=unmask:9477 gave server.bind %q: a sidecar nginx could not reach the daemon", s.Server.Bind)
	}

	const notice = "binds the daemon to every interface"
	for _, tc := range []struct {
		name, bind string
		env        []string
		want       bool
	}{
		{"a volume from before", "0.0.0.0", nil, true},
		{"the same, quoted", `"0.0.0.0"`, nil, true},
		{"the same, declared", "0.0.0.0", []string{"UNMASK_BIND=0.0.0.0"}, false},
		{"the loopback", "127.0.0.1", nil, false},
		{"a volume from before, nginx elsewhere", "0.0.0.0", []string{"UNMASK_DAEMON_ADDR=unmask:9477"}, false},
	} {
		root, path := entrypointRoot(t, nil)
		cfg := "server:\n    bind: " + tc.bind + "\n    port: 9477\n"
		if err := os.WriteFile(filepath.Join(root, "etc", "unmask", "config.yml"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := entrypointExec(root, path, tc.env...)
		if err != nil {
			t.Fatalf("%s: entrypoint: %v\n%s", tc.name, err, out)
		}
		if got := strings.Contains(string(out), notice); got != tc.want {
			t.Errorf("%s: the start says the bind is wide = %v, want %v\n%s", tc.name, got, tc.want, out)
		}
		after, err := os.ReadFile(filepath.Join(root, "etc", "unmask", "config.yml"))
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != cfg {
			t.Errorf("%s: the start rewrote an existing config.yml:\n%s", tc.name, after)
		}
	}
}

// Where config.yml names no host, events are recorded under the hostname, and
// a container has a new one each time it is made anew: every update of the
// image began another host, and the history was split over them.  The first
// start writes down the name it has, and what comes after goes on under it.
func TestDockerEntrypointKeepsTheFirstContainersName(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	root, path := entrypointRoot(t, map[string]string{"uname": "#!/bin/sh\necho \"$CONTAINER\"\n"})
	for _, container := range []string{"3f2ac9d1e0b7", "77aa10b2c3d4"} {
		if out, err := entrypointExec(root, path, "UNMASK_GATEWAY=1", "CONTAINER="+container); err != nil {
			t.Fatalf("container %s: %v\n%s", container, err, out)
		}
		s, err := settings.Load(filepath.Join(root, "etc", "unmask", "config.yml"))
		if err != nil {
			t.Fatal(err)
		}
		if got := resolveHostID(s.Server.HostID); got != "3f2ac9d1e0b7" {
			t.Errorf("container %s records its events under %q, want the first container's name", container, got)
		}
	}
}

// The config.yml the first start writes holds bv_secret, captcha_secret_base
// and admin_secret, and a bind mount puts it on the host's file system.  It
// was written under the default umask and made private by a chmod at the end
// of the block: readable by every user of the host in between, and for good
// if the script stopped there.  It is private from its first byte -- shown
// here by taking the chmod away.
func TestDockerEntrypointWritesConfigPrivate(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	root := entrypointRun(t, map[string]string{"chmod": "#!/bin/sh\nexit 0\n"}, "UNMASK_GATEWAY=1", "UNMASK_SERVER_NAME=shop.example.com")
	cfg := filepath.Join(root, "etc", "unmask", "config.yml")
	st, err := os.Stat(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if mode := st.Mode().Perm(); mode != 0o600 {
		t.Errorf("config.yml was created %04o, want 0600 without the chmod's help", mode)
	}
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "admin_secret:") || !strings.Contains(string(b), "gateway:") {
		t.Errorf("the file is not the whole config.yml (the gateway section is appended after the secrets):\n%s", b)
	}
	// The umask is the script's again afterwards: what the daemon it execs
	// creates is not made 0600 by a leftover of this block.
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "docker", "entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `umask "$cfg_umask"`) {
		t.Error("the entrypoint does not put the umask back after writing config.yml")
	}
}

// A first start that did not get to the end of config.yml -- the container
// stopped, the disk full -- left the part it had written, and every later
// start took that for the operator's own file: a daemon without the gateway
// section, or without its secrets.  The file is there when it is complete.
func TestDockerEntrypointWritesConfigInOnePiece(t *testing.T) {
	realCat, err := exec.LookPath("cat")
	if err != nil {
		t.Skip("no cat")
	}
	root, path := entrypointRoot(t, nil)
	cfg := filepath.Join(root, "etc", "unmask", "config.yml")
	// The disk is full from the second write on: the gateway section.
	full := filepath.Join(root, "bin", "cat")
	stub := "#!/bin/sh\n[ ! -e " + root + "/second ] || { echo 'cat: write error: No space left on device' >&2; exit 1; }\n: > " + root + "/second\nexec " + realCat + " \"$@\"\n"
	if err := os.WriteFile(full, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := entrypointExec(root, path, "UNMASK_GATEWAY=1"); err == nil {
		t.Fatalf("a start on a full disk ended well:\n%s", out)
	}
	if b, err := os.ReadFile(cfg); err == nil {
		t.Errorf("the start that failed left a config.yml:\n%s", b)
	}
	// There is room again.
	if err := os.Remove(full); err != nil {
		t.Fatal(err)
	}
	if out, err := entrypointExec(root, path, "UNMASK_GATEWAY=1"); err != nil {
		t.Fatalf("the next start: %v\n%s", err, out)
	}
	s, err := settings.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.Secret.BVSecret == "" || len(s.Gateway.Certificates) != 1 {
		t.Errorf("the next start wrote bv_secret = %v, certificates = %+v: not the whole file", s.Secret.BVSecret != "", s.Gateway.Certificates)
	}
	if left, _ := filepath.Glob(cfg + ".*"); len(left) > 0 {
		t.Errorf("left beside config.yml: %v", left)
	}
}

// Docker makes a directory for a bind mount whose file does not exist on the
// host.  The start says so, rather than what the shell says about writing to
// a directory, and puts nothing into it.
func TestDockerEntrypointNamesADirectoryMountedAsConfig(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	root, path := entrypointRoot(t, nil)
	cfg := filepath.Join(root, "etc", "unmask", "config.yml")
	if err := os.Mkdir(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := entrypointExec(root, path, "UNMASK_GATEWAY=1")
	if err == nil || !strings.Contains(string(out), "config.yml is a directory") {
		t.Errorf("the start ended with %v and said:\n%s", err, out)
	}
	if in, _ := os.ReadDir(cfg); len(in) > 0 {
		t.Errorf("the start wrote %v into the directory", in)
	}
}

// The container's first start writes config.yml from its environment.  The
// values went in bare, and YAML read them: a wildcard host name is an alias,
// a bracketed IPv6 address a list.  The daemon then refused the file the
// script had just written and the container restarted in a loop.  Each value
// is written as a quoted string and arrives as it was given.
func TestDockerEntrypointQuotesWhatTheEnvironmentGives(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	s, err := entrypointConfig(t,
		"UNMASK_GATEWAY=1",
		"UNMASK_SERVER_NAME=*.example.com shop.example.com",
		"UNMASK_UPSTREAM=http://[2001:db8::10]:8080",
		"UNMASK_DAEMON_ADDR=[::1]:9477",
		"UNMASK_ACME_EMAIL=ops@example.com",
		`UNMASK_ACME_DIRECTORY=https://acme.example.com/dir?a="b": c\d`,
	)
	if err != nil {
		t.Fatalf("the daemon does not load the config.yml the entrypoint wrote: %v", err)
	}
	if got := s.Gateway.Hostnames.Names; got != "*.example.com shop.example.com" {
		t.Errorf("gateway.hostnames.names = %q", got)
	}
	if got := s.Gateway.Upstream; got != "http://[2001:db8::10]:8080" {
		t.Errorf("gateway.upstream = %q", got)
	}
	if got := s.Nginx.UpstreamAddr; got != "[::1]:9477" {
		t.Errorf("nginx.upstream_addr = %q", got)
	}
	if got := s.Gateway.ACMEEmail; got != "ops@example.com" {
		t.Errorf("gateway.acme_email = %q", got)
	}
	if got := s.Gateway.ACMEDirectory; got != `https://acme.example.com/dir?a="b": c\d` {
		t.Errorf("gateway.acme_directory = %q", got)
	}
	if len(s.Gateway.Certificates) != 1 || s.Gateway.Certificates[0].Domains != "*.example.com shop.example.com" {
		t.Errorf("gateway.certificates = %+v", s.Gateway.Certificates)
	}

	// With nothing given: the defaults, as before.
	s, err = entrypointConfig(t)
	if err != nil {
		t.Fatalf("the plain first start: %v", err)
	}
	if got := s.Nginx.UpstreamAddr; got != "127.0.0.1:9477" {
		t.Errorf("default nginx.upstream_addr = %q", got)
	}
	if s.Secret.BVSecret == "" || s.Secret.AdminSecret == "" {
		t.Error("the first start wrote no secrets")
	}
	// A new container signs its passes in the 128-bit form: the image's own
	// nginx module verifies it, and there is no older one to wait for
	// (config-init does the same for a new host install).
	if s.Secret.SigHash != "sha256-128" {
		t.Errorf("the first start wrote secret.sig_hash %q, want sha256-128", s.Secret.SigHash)
	}
}
