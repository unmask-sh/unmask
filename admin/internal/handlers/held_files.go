package handlers

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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
