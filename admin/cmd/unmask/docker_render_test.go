package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A step of the container's start that fails does not keep the daemon from
// starting: the schema and the rendered files it has are what it runs on, as
// on a host, and the admin is where a value nginx cannot take is put right.
// A render that was refused ended the script, and the gateway went down with
// it, for as long as config.yml held the value.
func TestDockerEntrypointStartsTheDaemonAfterAFailedStep(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	for _, failing := range []string{"migrate", "render-nginx"} {
		root, path := entrypointRoot(t, map[string]string{"unmask": "#!/bin/sh\n" +
			"[ \"$1\" = " + failing + " ] && exit 1\n" +
			"[ \"$1\" = serve ] && echo the-daemon-runs\nexit 0\n"})
		cmd := exec.Command("sh", path, "serve")
		cmd.Env = []string{"PATH=" + filepath.Join(root, "bin") + ":" + os.Getenv("PATH"), "UNMASK_GATEWAY=1"}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "the-daemon-runs") {
			t.Errorf("%s fails: the daemon was not started (%v)", failing, err)
		}
		if !strings.Contains(string(out), failing+" did not complete") {
			t.Errorf("%s fails, and the container's log does not say so:\n%s", failing, out)
		}
	}
}
