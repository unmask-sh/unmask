package main

import (
	"log"
	"slices"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// config.yml can be an exported settings file: the audit page offers the
// download, for another host or for git.  Its secrets are masked, and the load
// took them as not set (settings.LoadOver).  A daemon that runs puts its own
// back (handlers/config_watch.go); a process that starts on such a file has
// none, except for the one that must not change by itself -- the key of the
// pass cookies is in the configuration nginx runs on.  With another one the
// daemon signs what nginx refuses, and every visitor is challenged over and
// over until nginx is reloaded.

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

// fillMaskedConfig is what the daemon starts on where config.yml, at path, is
// such a file: s with the key nginx has, written into the file, so that the
// next start, a save and `unmask render-nginx` read the same.
func fillMaskedConfig(path string, s settings.Settings) settings.Settings {
	masked := settings.MaskedSecrets(path)
	if masked == nil {
		return s
	}
	s = keepRenderedKey(s, masked)
	if err := settings.Save(s, path); err != nil {
		log.Printf("unmask: config %s: the secrets in use could not be written in place of its masks (%v): enter them there, or they change with every restart", path, err)
	}
	return s
}
