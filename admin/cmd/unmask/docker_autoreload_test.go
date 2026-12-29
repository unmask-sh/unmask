package main

import (
	"strings"
	"testing"
	"time"
)

// The gateway's watcher tries a change that did not go in again: what nginx
// refused it for -- an application's container down as the settings were saved,
// so that its name was not known -- is gone later, and the file is not written
// again for that.  It was tried once, and nginx stayed on the settings from
// before until something else was rendered.
func TestDockerAutoreloadTriesAgain(t *testing.T) {
	g := newGatewayTree(t)
	g.upstream("app")
	g.start()
	g.until("the watcher starts", func() bool { return strings.Contains(g.read("log"), "watching") })

	g.write("asked", "")
	g.write("refuse", "elsewhere\n")
	g.upstream("elsewhere")
	g.until("three tries", func() bool { return strings.Count(g.read("asked"), "t") >= 3 })
	if n := strings.Count(g.read("log"), "host not found in upstream"); n != 1 {
		t.Errorf("one reason, said %d times:\n%s", n, g.read("log"))
	}
	if !strings.Contains(g.read("loaded"), "http://app;") {
		t.Error("nginx was told to load a configuration that its test refuses")
	}
	g.write("refuse", "")
	g.until("the change is loaded once the reason is gone", func() bool { return strings.Contains(g.read("loaded"), "http://elsewhere;") })
	time.Sleep(1500 * time.Millisecond)
	if n := strings.Count(g.read("log"), "nginx reloaded"); n != 1 {
		t.Errorf("one change, loaded %d times", n)
	}
}

// A time written with its unit is no number to the shell, and one that begins
// with 0 an octal one ("08" is none): either ended the watcher at the first
// change that did not go in.
func TestDockerAutoreloadTakesATimeWithAUnitForTheDefault(t *testing.T) {
	for _, retry := range []string{"20s", "08"} {
		g := newGatewayTree(t)
		g.env = append(g.env, "UNMASK_AUTORELOAD_RETRY="+retry)
		g.upstream("app")
		g.start()
		g.until("the watcher starts", func() bool { return strings.Contains(g.read("log"), "watching") })
		g.write("refuse", "elsewhere\n")
		g.upstream("elsewhere")
		g.until("the change is refused", func() bool { return strings.Contains(g.read("log"), "next try in 30s") })
		g.write("refuse", "")
		g.upstream("another")
		g.until("the next change is loaded", func() bool { return strings.Contains(g.read("loaded"), "http://another;") })
	}
}
