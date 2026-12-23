package handlers

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// heldFiles are the files a save brings along: a logo, a pasted certificate
// and its key.  They are written beside their place and take it once
// config.yml holds the save.  Put there as the form was read, they were in use
// although the save was refused after that (another one got ahead of it, the
// disk was full), and a logo to be cleared was gone.
type heldFiles struct {
	put  [][2]string // the name it is written under, its place
	drop []string
}

// write keeps b for path, whose directory has to be there.
func (f *heldFiles) write(path string, b []byte, perm os.FileMode) error {
	t, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	f.put = append(f.put, [2]string{t.Name(), path})
	if _, err = t.Write(b); err == nil {
		err = t.Chmod(perm)
	}
	return errors.Join(err, t.Close())
}

// remove keeps path to be removed.
func (f *heldFiles) remove(path string) { f.drop = append(f.drop, path) }

// fitTo fits the files to what a save from an older page comes to, once it is
// merged with the one that got ahead of it.  The page's form was read against
// the settings as they are now: a certificate the other save added is one the
// form does not have, and its key was removed although the merge keeps the
// certificate.  A file the page brings that the merged settings do not name --
// the other save chose another logo -- is a conflict: it would be stored, and
// the page say "saved", with the other one in use.  So is a certificate whose
// row (mine: the page's rows) the other save gave another source or a
// certificate for other names: the file would not be the one config.yml has.
func (f *heldFiles) fitTo(s *settings.Settings, mine []settings.GatewayCertificate) error {
	outDir := nginxOutDir(*s)
	named := map[string]string{s.Branding.Default.LogoPath: "branding.default.logo_path"}
	for site, b := range s.Branding.Sites {
		named[b.LogoPath] = "branding.sites." + site + ".logo_path"
	}
	for _, c := range s.Gateway.Certificates {
		for _, p := range []string{settings.UploadedCertPath(outDir, c.ID), settings.UploadedKeyPath(outDir, c.ID), c.CertPathResolved(outDir), c.KeyPathResolved(outDir)} {
			named[p] = "gateway.certificates"
		}
	}
	f.drop = slices.DeleteFunc(f.drop, func(p string) bool { return named[p] != "" })
	for _, p := range f.put {
		if named[p[1]] == "" {
			return &staleConflictError{paths: []string{filepath.Base(p[1])}}
		}
		if names, pasted := pastedNames(mine, outDir, p[1]); pasted {
			if now, still := pastedNames(s.Gateway.Certificates, outDir, p[1]); !still || now != names {
				return &staleConflictError{paths: []string{strings.TrimSpace("gateway.certificates " + names)}}
			}
		}
	}
	return nil
}

// pastedNames: what the pasted certificate is for whose pair has a file at
// path; pasted is false for any other file.
func pastedNames(rows []settings.GatewayCertificate, outDir, path string) (names string, pasted bool) {
	for _, c := range rows {
		if c.ModeResolved() == settings.GatewayTLSUpload && (path == settings.UploadedCertPath(outDir, c.ID) || path == settings.UploadedKeyPath(outDir, c.ID)) {
			return c.Domains, true
		}
	}
	return "", false
}

// place puts the files where they belong: the save is made.  nginx never
// reads a half-written one, each being renamed.
func (f *heldFiles) place() error {
	var errs []error
	for _, p := range f.put {
		if err := os.Rename(p[0], p[1]); err != nil {
			_ = os.Remove(p[0])
			errs = append(errs, err)
		}
	}
	for _, p := range f.drop {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	f.put, f.drop = nil, nil
	return errors.Join(errs...)
}

// discard takes away what was written and not placed: the save was refused.
func (f *heldFiles) discard() {
	for _, p := range f.put {
		_ = os.Remove(p[0])
	}
	f.put, f.drop = nil, nil
}
