// Package moduletrial finds out whether an nginx works with the unmask module
// built for an earlier patch release of its branch: it gives a copy of that
// module this nginx's version number and runs the two together.
//
// nginx loads a dynamic module on two conditions (ngx_add_module, in
// src/core/ngx_module.c).  The version number in the module has to be nginx's
// own, down to the patch release, and so has a signature made of the build
// options that shape nginx's structures.  The signature speaks for the
// options; the number stands in for every other change between two releases,
// and most patch releases have none that a given module can see: for all
// sixteen releases from 1.26.2 to 1.30.9 the unmask module compiles to the
// same bytes but for that number.  A host that takes a new nginx before the
// package has a module for it was left without the module all the same.
//
// "Most" is not "all": a patch release may move a member of a structure, and
// did in five of the fifteen steps from 1.10.3 to 1.30.9 that stayed within a
// branch -- never one the module reads.  A module that reads the wrong member
// loads like any other, and then fails its worker or answers wrongly (see the
// note on ngx_http_request_t in ngx_http_unmask_module.c).  So the number is
// not enough to change: Run starts this very nginx with this very file, on a
// configuration, a directory and a user of their own, and asks for everything
// the module reads of a connection and of a request.  Only a file that passed
// is placed for the host's nginx (rpm/scripts/place-module.sh).
//
// The number is written into the file that passed rather than taken from
// nginx when the module loads.  An upgrade of nginx's package goes over to the
// new binary at once, with the module file that is in place: a module that
// took any number would run there untried, and one that keeps its own is
// refused, as every module for another version is.
package moduletrial

import (
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Version is the version of an nginx: 1.30.9.
type Version struct{ Major, Minor, Patch int }

// ParseVersion reads "1.30.9", and nothing else.
func ParseVersion(s string) (Version, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, false
	}
	var n [3]int
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil || v > 999 {
			return Version{}, false
		}
		n[i] = int(v)
	}
	return Version{n[0], n[1], n[2]}, true
}

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// number is v as nginx has it in nginx_version (src/core/nginx.h): 1030009.
func (v Version) number() uint64 {
	return uint64(v.Major)*1000000 + uint64(v.Minor)*1000 + uint64(v.Patch)
}

func versionOfNumber(n uint64) Version {
	return Version{int(n / 1000000), int(n / 1000 % 1000), int(n % 1000)}
}

// AtLeast reports whether v is o or later.
func (v Version) AtLeast(o Version) bool { return v.number() >= o.number() }

// Follows reports whether v is a later patch release of o's branch.
func (v Version) Follows(o Version) bool {
	return v.Major == o.Major && v.Minor == o.Minor && v.Patch > o.Patch
}

// moduleSymbol is the ngx_module_t of the unmask module, the one nginx checks.
const moduleSymbol = "ngx_http_unmask_module"

// The head of an ngx_module_t (src/core/ngx_module.h), as NGX_MODULE_V1 fills
// it in: ctx_index and index unset (all ones), name, spare0 and spare1 zero,
// then the version.  Eight bytes each: every nginx the plugin has a module for
// is a 64-bit one.
const (
	moduleVersionAt = 5 * 8
	moduleHeadLen   = moduleVersionAt + 8
)

// versionField finds the version number in a module file: where it is, and
// what it says.
func versionField(f *elf.File) (at int64, v Version, err error) {
	if f.Class != elf.ELFCLASS64 {
		return 0, Version{}, fmt.Errorf("not a 64-bit file (%s)", f.Class)
	}
	syms, err := f.DynamicSymbols()
	if err != nil {
		return 0, Version{}, err
	}
	for _, s := range syms {
		if s.Name != moduleSymbol || s.Section == elf.SHN_UNDEF {
			continue
		}
		for _, p := range f.Progs {
			if p.Type != elf.PT_LOAD || s.Value < p.Vaddr || s.Value-p.Vaddr+moduleHeadLen > p.Filesz {
				continue
			}
			var head [moduleHeadLen]byte
			if _, err := p.ReadAt(head[:], int64(s.Value-p.Vaddr)); err != nil {
				return 0, Version{}, err
			}
			word := func(i int) uint64 { return f.ByteOrder.Uint64(head[8*i:]) }
			unset := ^uint64(0)
			if word(0) != unset || word(1) != unset || word(2) != 0 || word(3) != 0 || word(4) != 0 {
				return 0, Version{}, fmt.Errorf("%s does not begin as a module's description does", moduleSymbol)
			}
			return int64(p.Off+s.Value-p.Vaddr) + moduleVersionAt, versionOfNumber(word(5)), nil
		}
	}
	return 0, Version{}, fmt.Errorf("no %s in it", moduleSymbol)
}

// ModuleVersion is the nginx version a module file carries: the one nginx
// compares with its own.
func ModuleVersion(path string) (Version, error) {
	_, was, err := Renumbered(path, Version{})
	return was, err
}

// Renumbered is the module file src with to in the place of the nginx version
// it carries, and that version.  Not a byte besides differs.
func Renumbered(src string, to Version) (b []byte, was Version, err error) {
	b, err = os.ReadFile(src)
	if err != nil {
		return nil, Version{}, err
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return nil, Version{}, fmt.Errorf("%s: %w", src, err)
	}
	at, was, err := versionField(f)
	if err != nil {
		return nil, Version{}, fmt.Errorf("%s: %w", src, err)
	}
	if at < 0 || at+8 > int64(len(b)) {
		return nil, Version{}, fmt.Errorf("%s: ends before its version number", src)
	}
	f.ByteOrder.PutUint64(b[at:], to.number())
	return b, was, nil
}

// WriteModule makes the file path, which must not exist yet, readable to all
// as a module file has to be.
func WriteModule(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o644) // whatever the umask
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
