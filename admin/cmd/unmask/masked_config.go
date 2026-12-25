package main

import (
	"log"
	"slices"
	"strings"
	"sync"

	"github.com/unmask-sh/unmask/admin/internal/handlers"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// config.yml can be an exported settings file: the audit page offers the
// download, for another host or for git.  Its secrets are masked, and the load
// puts this host's own in their place (settings/kept_secrets.go).  A daemon
// that runs has them (handlers/config_watch.go); a process that starts reads
// the copy the daemon keeps.  For one of them there is a better source, the
// configuration nginx runs on: the key of the pass cookies must not change by
// itself.  With another one the daemon signs what nginx refuses, and every
// visitor is challenged over and over until nginx is reloaded.

// keepRenderedKey is s with the pass cookies' key of the last render, where
// config.yml holds a mask in its place (masked: settings.MaskedSecrets).  A
// render whose key is the mask itself -- by a version that read it as a value
// -- has none to keep.
func keepRenderedKey(s settings.Settings, masked []string) settings.Settings {
	if !slices.Contains(masked, "secret.bv_secret") {
		return s
	}
	if key := nginxconf.RenderedBVSecret(nginxconf.LiveOutputDir(s)); key != "" && !settings.IsSecretMask(key) {
		s.Secret.BVSecret = key
	}
	return s
}

// updateConfig is settings.Update for a command: where config.yml is such a
// file, the key nginx has goes into it with the rest.
func updateConfig(path string, fn func(*settings.Settings) error) error {
	return settings.Update(path, func(s *settings.Settings) error {
		*s = keepRenderedKey(*s, settings.MaskedSecrets(path))
		return fn(s)
	})
}

// fillMaskedConfig is what the daemon starts on where config.yml, at path, is
// such a file: s, as it was read from it, with the key nginx has, written into
// the file, so that the next start, a save and `unmask render-nginx` read the
// same.  What this host has no value for stays masked in the file, and is said
// with what it turns off, at each start.
func fillMaskedConfig(path string, s settings.Settings) settings.Settings {
	masked := settings.MaskedSecrets(path)
	if masked == nil {
		return s
	}
	s = keepRenderedKey(s, masked)
	if back := maskedBack(masked, s.MaskedLeft()); len(back) > 0 {
		// Read again for it, under the file's lock: a command may have written
		// there since this start read it.
		saved, err := settings.Mutate(path, func(now *settings.Settings) error {
			*now = keepRenderedKey(*now, settings.MaskedSecrets(path))
			return nil
		})
		if err != nil {
			log.Printf("unmask: config %s is an exported settings file, with ***REDACTED*** in place of %s.  unmask runs on this host's own, but they could not be written into the file (%v): each start takes them from %s", path, strings.Join(back, ", "), err, settings.KeptSecretsPath(path))
		} else {
			s = saved
			log.Printf("unmask: config %s was an exported settings file, with ***REDACTED*** in place of its passwords and keys: this host's own are in it now (%s)", path, strings.Join(back, ", "))
		}
	}
	off, idle := handlers.MaskedSecretsOff(s.MaskedLeft())
	if len(off) > 0 {
		log.Printf("unmask: WARNING: config %s has ***REDACTED*** in place of values this host does not have, and what needs them is off until they are entered again, in the admin or in the file: %s", path, strings.Join(off, ", "))
	}
	if len(idle) > 0 {
		log.Printf("unmask: config %s has ***REDACTED*** in place of values this host does not have and does not need now: %s", path, strings.Join(idle, ", "))
	}
	return s
}

// maskedBack is what of the secrets config.yml holds masked this host has a
// value for: all but those left.
func maskedBack(masked []string, left []settings.MaskedSecret) (back []string) {
	for _, path := range masked {
		if !slices.ContainsFunc(left, func(m settings.MaskedSecret) bool { return m.Path == path }) {
			back = append(back, path)
		}
	}
	return back
}

// keepSecrets writes the host's own copy of the secrets of the config at path
// (settings.KeepSecrets): for the daemon, at its start and after every change
// of the settings.  A copy that cannot be written is said once, not with every
// save.  nil without a config file.
func keepSecrets(path string) func(settings.Settings) {
	if path == "" {
		return nil
	}
	var mu sync.Mutex
	said := false
	return func(s settings.Settings) {
		mu.Lock()
		defer mu.Unlock()
		err := settings.KeepSecrets(path, s)
		failing := said
		if said = err != nil; said && !failing {
			log.Printf("unmask: this host's own copy of its passwords and keys, %s, could not be written (%v): with an exported settings file, whose own are masked, put in place of %s while unmask is stopped, they would have to be entered again", settings.KeptSecretsPath(path), err, path)
		}
	}
}
