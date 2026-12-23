// Package initsys names the command that starts, stops or restarts a service
// under the init system this host runs.  The same binary ships to every
// distribution, so that is known only when it runs.
package initsys

import (
	"os"
	"path/filepath"
)

// root is "/" in production; tests point it at a fixture tree.
var root = "/"

// Command returns the bare shell command (no sudo) that does action -- "start",
// "stop", "restart" -- to service on this host: what place-module.sh's
// service_restart_cmd answers for the packages.  It returns "" where there is
// none to name -- a container whose PID 1 is the service itself, a service
// without an init script -- and the caller then says it in words: a command
// the host does not have is worse than none.
func Command(service, action string) string {
	switch {
	case isDir("run/systemd/system"): // the host booted under systemd, sd_booted(3)
		return "systemctl " + action + " " + service
	case isDir("run/openrc"), exists("sbin/openrc"): // the directory comes with the boot
		return "rc-service " + service + " " + action
	case exists("etc/init.d/"+service) && (exists("sbin/service") || exists("usr/sbin/service")):
		return "service " + service + " " + action
	}
	return ""
}

func isDir(name string) bool {
	fi, err := os.Stat(filepath.Join(root, name))
	return err == nil && fi.IsDir()
}

func exists(name string) bool {
	_, err := os.Stat(filepath.Join(root, name))
	return err == nil
}
