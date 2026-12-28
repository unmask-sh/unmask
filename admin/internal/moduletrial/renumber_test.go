package moduletrial

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]Version{"1.30.9": {1, 30, 9}, "1.30.10": {1, 30, 10}, "0.8.55": {0, 8, 55}} {
		v, ok := ParseVersion(in)
		if !ok || v != want || v.String() != in {
			t.Errorf("ParseVersion(%q) = %v, %v", in, v, ok)
		}
	}
	for _, in := range []string{"", "1.30", "1.30.9.1", "1.30.x", "1.30.-1", "1.30.+1", " 1.30.9", "1.30.9\n", "1..9", "1.30.1000"} {
		if v, ok := ParseVersion(in); ok {
			t.Errorf("ParseVersion(%q) = %v, want none", in, v)
		}
	}
	if n := (Version{1, 30, 9}).number(); n != 1030009 {
		t.Errorf("the number of 1.30.9 is %d", n)
	}
	if v := versionOfNumber(1030010); v != (Version{1, 30, 10}) {
		t.Errorf("1030010 is %s", v)
	}
}

func TestFollowsIsALaterPatchReleaseOfTheSameBranch(t *testing.T) {
	base := Version{1, 30, 9}
	for v, want := range map[Version]bool{
		{1, 30, 10}: true, {1, 30, 9}: false, {1, 30, 8}: false, {1, 31, 10}: false, {1, 28, 10}: false, {2, 30, 10}: false,
	} {
		if got := v.Follows(base); got != want {
			t.Errorf("%s follows %s: %v, want %v", v, base, got, want)
		}
	}
}

// fakeModule is a 64-bit ELF file with one symbol, which begins with the
// words of head: as much of a module as nginx looks at before it calls it.
// The segment is loaded at an address other than its place in the file, as a
// module's data is.
func fakeModule(t *testing.T, order binary.ByteOrder, symbol string, head []uint64) string {
	t.Helper()
	const (
		ehdr, phdr, shdr, sym = 64, 56, 64, 24
		dataAt, vaddr         = 512, 0x200000
	)
	data := new(bytes.Buffer)
	_ = binary.Write(data, order, uint64(0x1111)) // something ahead of the symbol
	_ = binary.Write(data, order, head)
	names := "\x00" + symbol + "\x00"
	sections := "\x00.dynsym\x00.dynstr\x00.data\x00.shstrtab\x00"
	symtab := new(bytes.Buffer)
	_ = binary.Write(symtab, order, elf.Sym64{})
	_ = binary.Write(symtab, order, elf.Sym64{Name: 1, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_OBJECT), Shndx: 3, Value: vaddr + 8, Size: 200})

	symAt := dataAt + data.Len()
	namesAt := symAt + symtab.Len()
	sectionsAt := namesAt + len(names)
	tableAt := (sectionsAt + len(sections) + 7) &^ 7
	at := func(s string) uint32 { return uint32(strings.Index(sections, s)) }

	enc := elf.ELFDATA2LSB
	if order == binary.BigEndian {
		enc = elf.ELFDATA2MSB
	}
	h := elf.Header64{
		Ident: [16]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(enc), byte(elf.EV_CURRENT)},
		Type:  uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: 1,
		Phoff: ehdr, Shoff: uint64(tableAt), Ehsize: ehdr, Phentsize: phdr, Phnum: 1, Shentsize: shdr, Shnum: 5, Shstrndx: 4,
	}
	f := new(bytes.Buffer)
	_ = binary.Write(f, order, h)
	_ = binary.Write(f, order, elf.Prog64{Type: uint32(elf.PT_LOAD), Off: dataAt, Vaddr: vaddr, Filesz: uint64(data.Len()), Memsz: uint64(data.Len()), Align: 8})
	f.Write(make([]byte, dataAt-f.Len()))
	f.Write(data.Bytes())
	f.Write(symtab.Bytes())
	f.WriteString(names + sections)
	f.Write(make([]byte, tableAt-f.Len()))
	for _, s := range []elf.Section64{
		{},
		{Name: at(".dynsym"), Type: uint32(elf.SHT_DYNSYM), Off: uint64(symAt), Size: uint64(symtab.Len()), Link: 2, Info: 1, Addralign: 8, Entsize: sym},
		{Name: at(".dynstr"), Type: uint32(elf.SHT_STRTAB), Off: uint64(namesAt), Size: uint64(len(names)), Addralign: 1},
		{Name: at(".data"), Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_WRITE), Addr: vaddr, Off: dataAt, Size: uint64(data.Len()), Addralign: 8},
		{Name: at(".shstrtab"), Type: uint32(elf.SHT_STRTAB), Off: uint64(sectionsAt), Size: uint64(len(sections)), Addralign: 1},
	} {
		_ = binary.Write(f, order, s)
	}
	path := filepath.Join(t.TempDir(), "module.so")
	if err := os.WriteFile(path, f.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const unset = ^uint64(0)

func moduleHead(version uint64) []uint64 { return []uint64{unset, unset, 0, 0, 0, version, 0x2222} }

// renumber is what the command does: the file and its new bytes.
func renumber(src, dst string, to Version) (Version, error) {
	b, was, err := Renumbered(src, to)
	if err != nil {
		return was, err
	}
	return was, WriteModule(dst, b)
}

// Renumbered changes the version number and not a byte besides, and leaves the
// file it was given as it is.
func TestRenumberedChangesTheNumberAndNothingElse(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		src := fakeModule(t, order, moduleSymbol, moduleHead(1030009))
		before, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), "new.so")
		was, err := renumber(src, dst, Version{1, 30, 10})
		if err != nil || was != (Version{1, 30, 9}) {
			t.Fatalf("%s: Renumbered = %s, %v", order, was, err)
		}
		if v, err := ModuleVersion(dst); err != nil || v != (Version{1, 30, 10}) {
			t.Errorf("%s: the new file is for %s, %v", order, v, err)
		}
		after, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		number := make([]byte, 8)
		order.PutUint64(number, 1030009)
		at := bytes.Index(before, number)
		if len(after) != len(before) || !bytes.Equal(before[:at], after[:at]) || !bytes.Equal(before[at+8:], after[at+8:]) {
			t.Errorf("%s: more than the number changed", order)
		}
		if now, _ := os.ReadFile(src); !bytes.Equal(now, before) {
			t.Errorf("%s: the file it was given changed", order)
		}
		if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: the new file's mode: %v, %v", order, fi.Mode(), err)
		}
		// A name that is taken -- by a link to somewhere else, say -- is not
		// written through.
		if _, err := renumber(src, dst, Version{1, 30, 11}); err == nil {
			t.Errorf("%s: a file that was there was written over", order)
		}
		if v, _ := ModuleVersion(dst); v != (Version{1, 30, 10}) {
			t.Errorf("%s: ... and is for %s now", order, v)
		}
	}
}

// A file that is not what nginx takes for a module is left alone.
func TestRenumberedRefusesWhatIsNoModule(t *testing.T) {
	text := filepath.Join(t.TempDir(), "text.so")
	if err := os.WriteFile(text, []byte("MODULE-1.30.9"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{
		"no such file":        filepath.Join(t.TempDir(), "none.so"),
		"not an ELF file":     text,
		"another module":      fakeModule(t, binary.LittleEndian, "ngx_http_other_module", moduleHead(1030009)),
		"another beginning":   fakeModule(t, binary.LittleEndian, moduleSymbol, []uint64{unset, unset, 0, 1, 0, 1030009, 0}),
		"an index in it":      fakeModule(t, binary.LittleEndian, moduleSymbol, []uint64{unset, 7, 0, 0, 0, 1030009, 0}),
		"ends in its middle ": fakeModule(t, binary.LittleEndian, moduleSymbol, []uint64{unset, unset, 0, 0}),
	} {
		dst := filepath.Join(t.TempDir(), "new.so")
		if was, err := renumber(src, dst, Version{1, 30, 10}); err == nil {
			t.Errorf("%s: taken for a module of %s", name, was)
		}
		if _, err := os.Lstat(dst); !os.IsNotExist(err) {
			t.Errorf("%s: a file was made of it (%v)", name, err)
		}
	}
}

// The module of UNMASK_TEST_NGINX_MODULE: a real one, given another number and
// its own again, is the same file.
func TestRenumberedOfARealModule(t *testing.T) {
	src := os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if src == "" {
		t.Skip("UNMASK_TEST_NGINX_MODULE is not set")
	}
	dir := t.TempDir()
	there, back := filepath.Join(dir, "there.so"), filepath.Join(dir, "back.so")
	was, err := renumber(src, there, Version{1, 99, 98})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := renumber(there, back, was); err != nil || v != (Version{1, 99, 98}) {
		t.Fatalf("Renumbered = %s, %v", v, err)
	}
	a, _ := os.ReadFile(src)
	b, _ := os.ReadFile(back)
	if len(a) == 0 || !bytes.Equal(a, b) {
		t.Error("the module is not what it was")
	}
}
