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

// The gateway's watcher tries a change that did not go in again: what nginx
// refused it for -- an application's container down as the settings were saved,
// so that its name was not known -- is gone later, and the file is not written
// again for that.  It was tried once, and nginx stayed on the settings from
// before until something else was rendered.
func TestDockerAutoreloadTriesAgain(t *testing.T) {
	write, read, until := autoreload(t, "1")
	until("the watcher starts", func() bool { return strings.Contains(read("log"), "watching") })
	time.Sleep(300 * time.Millisecond)

	write("broken", "")
	write("unmask/http.inc", "two")
	until("three tries", func() bool { return strings.Count(read("tests"), "t") >= 3 })
	if n := strings.Count(read("log"), "host not found in upstream"); n != 1 {
		t.Errorf("one reason, said %d times:\n%s", n, read("log"))
	}
	if read("reloads") != "" {
		t.Error("nginx was told to load a configuration that its test refuses")
	}
	write("broken", "gone")
	until("the change is loaded once the reason is gone", func() bool { return strings.Contains(read("reloads"), "r") })
	time.Sleep(1500 * time.Millisecond)
	if n := strings.Count(read("reloads"), "r"); n != 1 {
		t.Errorf("one change, loaded %d times", n)
	}
}

// A time written with its unit is no number to the shell, and one that begins
// with 0 an octal one ("08" is none): either ended the watcher at the first
// change that did not go in.
func TestDockerAutoreloadTakesATimeWithAUnitForTheDefault(t *testing.T) {
	for _, retry := range []string{"20s", "08"} {
		write, read, until := autoreload(t, retry)
		until("the watcher starts", func() bool { return strings.Contains(read("log"), "watching") })
		time.Sleep(300 * time.Millisecond)
		write("broken", "")
		write("unmask/http.inc", "two")
		until("the change is refused", func() bool { return strings.Contains(read("log"), "next try in 30s") })
		write("broken", "gone")
		write("unmask/http.inc", "three")
		until("the next change is loaded", func() bool { return strings.Contains(read("reloads"), "r") })
	}
}

// autoreload runs the watcher over a directory of the test's, with a stand-in
// for nginx that refuses a configuration while the file "broken" is there and
// empty.
func autoreload(t *testing.T, retry string) (write func(name, body string), read func(name string) string, until func(what string, ok func() bool)) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "docker", "nginx", "30-unmask-autoreload.sh"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	at := func(name string) string { return filepath.Join(root, name) }
	write = func(name, body string) {
		t.Helper()
		if err := os.WriteFile(at(name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read = func(name string) string { b, _ := os.ReadFile(at(name)); return string(b) }
	for _, d := range []string{"unmask", "bin"} {
		if err := os.Mkdir(at(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("unmask/http.inc", "one")
	write("bin/nginx", `#!/bin/sh
case "$1" in
-t) echo t >> `+at("tests")+`; [ -f `+at("broken")+` ] && [ ! -s `+at("broken")+` ] || exit 0
    echo "2026/12/23 14:00:00 [emerg] $$#$$: host not found in upstream \"app\"" >&2; exit 1 ;;
-s) echo r >> `+at("reloads")+` ;;
esac
`)
	write("watch.sh", strings.NewReplacer("/etc/unmask", at("unmask"), "sleep 5", "sleep 0", "sleep 2", "sleep 0.1").Replace(string(src)))
	out, err := os.Create(at("log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	cmd := exec.Command("sh", at("watch.sh"))
	cmd.Env = []string{"PATH=" + at("bin") + ":" + os.Getenv("PATH"), "UNMASK_AUTORELOAD_INTERVAL=0.1", "UNMASK_AUTORELOAD_RETRY=" + retry}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Run(); err != nil { // the watcher goes on behind it
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	until = func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: not in 20 seconds; the log:\n%s", what, read("log"))
			}
		}
	}
	return write, read, until
}
