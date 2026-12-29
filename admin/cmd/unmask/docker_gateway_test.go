package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A gateway whose upstream cannot be looked up is refused by nginx.  The one
// that runs stays on what it has, and a container started then had nothing: it
// ended, over and over, with the site and with the admin where the setting is
// put right.  It starts with the configuration nginx accepted last, says so,
// and the setting put right is loaded without another start.
func TestDockerGatewayStartsWithWhatNginxAcceptedLast(t *testing.T) {
	g := newGatewayTree(t)
	g.upstream("app")
	g.start()
	if got := g.read("loaded"); !strings.Contains(got, "proxy_pass http://app;") || !strings.Contains(got, "key one") {
		t.Fatalf("the first start loaded:\n%s\nthe log:\n%s", got, g.read("log"))
	}
	for name, mode := range map[string]os.FileMode{"": 0o700, "/http.inc": 0o600, "/unmask-gateway.conf": 0o600} {
		if fi, err := os.Stat(g.at("etc/unmask/nginx-accepted" + name)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("nginx-accepted%s: %v %v, want mode %v (http.inc holds the cookies' key)", name, fi, err, mode)
		}
	}

	g.write("refuse", "elsewhere\n")
	g.write("etc/unmask/http.inc", "key two\n")
	g.upstream("elsewhere")
	g.write("slow", "") // the watcher is at work before nginx has read anything
	g.start()
	if got := g.read("loaded"); !strings.Contains(got, "proxy_pass http://app;") || !strings.Contains(got, "key one") {
		t.Fatalf("started with:\n%s\nthe log:\n%s", got, g.read("log"))
	}
	const why = `[emerg] host not found in upstream "elsewhere" in `
	if log := g.read("log"); !strings.Contains(log, "starts with the one it accepted last (20") || !strings.Contains(log, "is not in effect: "+why) {
		t.Errorf("the log does not say what is not in effect, and why:\n%s", log)
	}
	if got := g.read("run/unmask/gateway-nginx.status"); !strings.Contains(got, "\nrefused="+why) {
		t.Errorf("the admin is not told:\n%s", got)
	}
	// A reload is to read the rendered files again, whoever asks for it.
	g.until("the gateway's file names the rendered files again", func() bool {
		return strings.Contains(g.read("etc/nginx/conf.d/unmask-gateway.conf"), "include "+g.at("etc/unmask/http.inc")+";")
	})

	g.write("refuse", "")
	g.until("the rendered configuration is loaded once nginx takes it", func() bool {
		return strings.Contains(g.read("loaded"), "proxy_pass http://elsewhere;")
	})
	g.until("nothing is said to be refused any more", func() bool {
		return !strings.Contains(g.read("run/unmask/gateway-nginx.status"), "refused=") && g.read("etc/nginx/unmask-refused") == ""
	})
	g.until("it is the one to start with from now on", func() bool {
		return strings.Contains(g.read("etc/unmask/nginx-accepted/gateway-location.inc"), "http://elsewhere;")
	})
}

// What a start does where there is nothing to go back to, or nobody who would
// go on trying.
func TestDockerGatewayStartsWithARefusedConfiguration(t *testing.T) {
	const back = "starts with the one it accepted last"
	refused := func(g *gatewayTree) { g.write("refuse", "elsewhere\n"); g.upstream("elsewhere") }

	t.Run("no start before", func(t *testing.T) {
		g := newGatewayTree(t)
		refused(g)
		g.start()
		if log := g.read("log"); g.read("loaded") != "" || strings.Contains(log, "accepted last") || !strings.Contains(log, `host not found in upstream "elsewhere"`) {
			t.Errorf("loaded %q, and said:\n%s", g.read("loaded"), log)
		}
	})
	t.Run("the one from before is refused too", func(t *testing.T) {
		g := newGatewayTree(t)
		g.upstream("app")
		g.start()
		g.write("loaded", "")
		refused(g)
		g.write("refuse", "elsewhere\napp\n")
		g.start()
		if log := g.read("log"); g.read("loaded") != "" || strings.Contains(log, back) || !strings.Contains(log, "and the one it accepted last as well") {
			t.Errorf("loaded %q, and said:\n%s", g.read("loaded"), log)
		}
		if got := g.read("etc/nginx/conf.d/unmask-gateway.conf"); strings.Contains(got, "nginx-accepted") {
			t.Errorf("the gateway's file is not the one for the rendered files:\n%s", got)
		}
	})
	// Nobody would take the reason back then, and the admin would name it for
	// a change it is not about.
	t.Run("no watcher", func(t *testing.T) {
		g := newGatewayTree(t)
		g.env = append(g.env, "UNMASK_AUTORELOAD=0")
		g.upstream("app")
		g.start()
		refused(g)
		g.start()
		if log := g.read("log"); !strings.Contains(g.read("loaded"), "http://app;") || !strings.Contains(log, back) {
			t.Errorf("loaded %q, and said:\n%s", g.read("loaded"), log)
		}
		if got := g.read("run/unmask/gateway-nginx.status"); strings.Contains(got, "refused=") {
			t.Errorf("a reason nobody takes back:\n%s", got)
		}
	})
	// A certificate file that is not mounted any more, and a rendered file that
	// is not there: each ended the start before nginx was asked.
	for what, gone := range map[string]string{"a certificate file is gone": "etc/unmask/gateway.crt", "a rendered file is gone": "etc/unmask/protect.inc"} {
		t.Run(what, func(t *testing.T) {
			g := newGatewayTree(t)
			g.write("etc/unmask/first.crt", "")
			g.write("etc/unmask/gateway-vhosts.inc", strings.Replace(g.read("etc/unmask/gateway-vhosts.inc"), "gateway.crt", "first.crt", 1))
			g.upstream("app")
			g.start()
			g.write("etc/unmask/gateway-vhosts.inc", strings.Replace(g.read("etc/unmask/gateway-vhosts.inc"), "first.crt", "gateway.crt", 1))
			if err := os.Remove(g.at(gone)); err != nil {
				t.Fatal(err)
			}
			g.write("loaded", "")
			g.start()
			if log := g.read("log"); !strings.Contains(g.read("loaded"), "http://app;") || !strings.Contains(log, back) || !strings.Contains(log, filepath.Base(gone)) {
				t.Errorf("loaded %q, and said:\n%s", g.read("loaded"), log)
			}
		})
	}
}

// The daemon may write the files while nginx reads them.  Which of them nginx
// took is not known then: it is asked again, and what is kept is what it took.
func TestDockerGatewayKeepsWhatNginxTook(t *testing.T) {
	g := newGatewayTree(t)
	g.env = append(g.env, "UNMASK_AUTORELOAD=0")
	g.upstream("app")
	g.write("meanwhile", "echo 'key two' > "+g.at("etc/unmask/http.inc")+"; rm "+g.at("meanwhile")+"\n")
	g.start()
	if n := strings.Count(g.read("asked"), "t"); n != 2 {
		t.Errorf("nginx was asked %d times, want 2", n)
	}
	if got := g.read("etc/unmask/nginx-accepted/http.inc"); got != "key two\n" {
		t.Errorf("kept %q", got)
	}

	// Written after nginx took the ones from before, while they are copied.
	g.write("bin/mkdir", "#!/bin/sh\n[ \"$1\" != -m ] || [ -f ROOT/copied ] || echo 'key three' | tee ROOT/etc/unmask/http.inc > ROOT/copied\nexec env PATH=/usr/bin:/bin mkdir \"$@\"\n")
	g.write("asked", "")
	g.start()
	if n := strings.Count(g.read("asked"), "t"); n != 2 {
		t.Errorf("nginx was asked %d times, want 2", n)
	}
	if got := g.read("etc/unmask/nginx-accepted/http.inc"); got != "key three\n" {
		t.Errorf("kept %q", got)
	}
}

// gatewayTree is the nginx half of the container gateway under a throwaway
// root: the image's scripts and template with their absolute paths pointed
// into it, files as the daemon renders them, and a stand-in for nginx.
type gatewayTree struct {
	t    *testing.T
	root string
	env  []string
	runs int // the process group of the last start
}

func newGatewayTree(t *testing.T) *gatewayTree {
	t.Helper()
	g := &gatewayTree{t: t, root: t.TempDir()}
	t.Cleanup(g.stop)
	g.env = []string{"UNMASK_GATEWAY=1", "UNMASK_AUTORELOAD_INTERVAL=0.1", "UNMASK_AUTORELOAD_RETRY=1"}
	for _, d := range []string{"bin", "etc/unmask", "etc/nginx/conf.d", "run/unmask", "usr/share/unmask", "docker-entrypoint.d"} {
		if err := os.MkdirAll(g.at(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for from, to := range map[string]string{
		"10-unmask-gateway.envsh": "docker-entrypoint.d", "25-unmask-accepted.sh": "docker-entrypoint.d", "30-unmask-autoreload.sh": "docker-entrypoint.d",
		"gateway-includes.sh": "usr/share/unmask", "gateway.conf.template": "usr/share/unmask",
	} {
		src, err := os.ReadFile(filepath.Join("..", "..", "..", "docker", "nginx", from))
		if err != nil {
			t.Fatal(err)
		}
		g.write(filepath.Join(to, from), strings.NewReplacer("/etc/unmask", g.at("etc/unmask"), "/etc/nginx", g.at("etc/nginx"),
			"/run/unmask", g.at("run/unmask"), "/usr/share/unmask", g.at("usr/share/unmask"), "/docker-entrypoint.d", g.at("docker-entrypoint.d"),
			"sleep 1\n", "sleep 0.05\n", "sleep 2\n", "sleep 0.05\n", "sleep 5\n", "sleep 0\n").Replace(string(src)))
	}
	g.write("docker-entrypoint.d/20-envsubst-on-templates.sh", "#!/bin/sh\ncp ROOT/etc/nginx/templates/unmask-gateway.conf.template ROOT/etc/nginx/conf.d/unmask-gateway.conf\n")
	g.write("etc/nginx/nginx.conf", "user nginx;\npid        ROOT/run/nginx.pid;\n")
	for _, f := range []string{"upstream.conf", "server.inc", "protect.inc", "forward-auth-lbtrust.conf", "gateway-server.inc", "gateway-tls.inc", "gateway-acme.inc", "gateway.crt"} {
		g.write("etc/unmask/"+f, "# "+f+"\n")
	}
	g.write("etc/unmask/http.inc", "key one\n")
	g.write("etc/unmask/gateway-vhosts.inc", "server {\n    ssl_certificate     ROOT/etc/unmask/gateway.crt;\n    include ROOT/etc/unmask/server.inc;\n    include ROOT/etc/nginx/unmask-gateway-location.inc;\n}\n")
	// nginx reads the gateway's file and what that includes, and refuses a
	// file or a certificate that is not there and the names in "refuse".
	g.write("refuse", "")
	g.write("bin/nginx", `#!/bin/sh
refused() {
    echo "2026/12/29 14:00:00 [emerg] $$#$$: $1" >&2
    echo "nginx: [emerg] $1" >&2
    echo "nginx: configuration file ROOT/etc/nginx/nginx.conf test failed" >&2
    exit 1
}
conf() {
    [ -f "$1" ] || refused "open() \"$1\" failed (2: No such file or directory)"
    name=$(grep -owFf ROOT/refuse "$1" | head -n 1)
    [ -z "$name" ] || refused "host not found in upstream \"$name\" in $1:1"
    cat "$1"
    for f in $(sed -n 's/^ *include \(.*\);$/\1/p; s/^ *ssl_certificate  *\(.*\);$/\1/p' "$1"); do conf "$f"; done
}
[ "$1" != -v ] || { echo "nginx version: nginx/1.30.9" >&2; exit 0; }
[ "$1" != -t ] || { echo t >> ROOT/asked; [ ! -f ROOT/meanwhile ] || . ROOT/meanwhile; }
[ -n "$1" ] || [ ! -f ROOT/slow ] || sleep 1
conf ROOT/etc/nginx/conf.d/unmask-gateway.conf > ROOT/read.$$
[ "$1" != -t ] || exit 0
mv ROOT/read.$$ ROOT/loaded; echo $$ > ROOT/run/nginx.pid
`)
	return g
}

func (g *gatewayTree) at(name string) string { return filepath.Join(g.root, name) }

func (g *gatewayTree) read(name string) string { b, _ := os.ReadFile(g.at(name)); return string(b) }

// write puts body into the file, ROOT in it being the root.
func (g *gatewayTree) write(name, body string) {
	g.t.Helper()
	if err := os.WriteFile(g.at(name), []byte(strings.ReplaceAll(body, "ROOT", g.root)), 0o755); err != nil {
		g.t.Fatal(err)
	}
}

// upstream is what the daemon renders for the upstream of settings > Gateway.
func (g *gatewayTree) upstream(host string) {
	g.write("etc/unmask/gateway-location.inc", "location / {\n    include ROOT/etc/unmask/protect.inc;\n    proxy_pass http://"+host+";\n}\n")
}

// start is a start of the container, which ends what the last one left
// running: the steps of the stock entrypoint that concern the gateway, in its
// order, and nginx.  What they say is in "log".
func (g *gatewayTree) start() {
	g.t.Helper()
	g.stop()
	out, err := os.Create(g.at("log"))
	if err != nil {
		g.t.Fatal(err)
	}
	defer out.Close()
	cmd := exec.Command("sh", "-ec", strings.ReplaceAll(`cd ROOT/docker-entrypoint.d
. ./10-unmask-gateway.envsh
./20-envsubst-on-templates.sh
./25-unmask-accepted.sh
./30-unmask-autoreload.sh
nginx || true`, "ROOT", g.root))
	cmd.Env = append([]string{"PATH=" + g.at("bin") + ":" + os.Getenv("PATH")}, g.env...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	err = cmd.Run() // the watcher goes on behind it
	g.runs = cmd.Process.Pid
	if err != nil {
		g.t.Fatalf("the start ended: %v\n%s", err, g.read("log"))
	}
}

func (g *gatewayTree) stop() {
	if g.runs > 0 {
		_ = syscall.Kill(-g.runs, syscall.SIGKILL)
	}
	g.runs = 0
}

func (g *gatewayTree) until(what string, ok func() bool) {
	g.t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			g.t.Fatalf("%s: not in 20 seconds; the log:\n%s", what, g.read("log"))
		}
	}
}
