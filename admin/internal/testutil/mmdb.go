package testutil

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// A MaxMind DB file written by hand, so the tests can open a real reader --
// or have the render walk a real file -- without a fixture from a vendor: an
// IPv4 search tree of 24-bit records, a data section, and the metadata map
// the reader requires.  Only the subset of the format the tests use is
// written (maps, strings, unsigned integers, one array); the reader decodes
// it like any other file.

// MMDBEntry maps an IPv4 prefix to one encoded data record (CountryRecord,
// ASNRecord).
type MMDBEntry struct {
	Prefix netip.Prefix
	Data   []byte
}

func mmdbString(s string) []byte {
	if len(s) < 29 {
		return append([]byte{0x40 | byte(len(s))}, s...)
	}
	return append([]byte{0x40 | 29, byte(len(s) - 29)}, s...)
}

func mmdbUint16(v uint16) []byte { return []byte{0xA0 | 2, byte(v >> 8), byte(v)} }

func mmdbUint32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return append([]byte{0xC0 | 4}, b[:]...)
}

func mmdbUint64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return append([]byte{0x00 | 8, 9 - 7}, b[:]...)
}

// mmdbMap encodes a map from alternating key (string) and encoded value.
func mmdbMap(kv ...any) []byte {
	out := []byte{0xE0 | byte(len(kv)/2)}
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, mmdbString(kv[i].(string))...)
		out = append(out, kv[i+1].([]byte)...)
	}
	return out
}

func mmdbArray(items ...[]byte) []byte {
	out := []byte{0x00 | byte(len(items)), 11 - 7}
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// CountryRecord is what a Country database says for an address.
func CountryRecord(iso, name string) []byte {
	return mmdbMap("country", mmdbMap("iso_code", mmdbString(iso), "names", mmdbMap("en", mmdbString(name))))
}

// ASNRecord is what an ASN database says for an address.
func ASNRecord(asn uint32, org string) []byte {
	return mmdbMap("autonomous_system_number", mmdbUint32(asn), "autonomous_system_organization", mmdbString(org))
}

// WriteMMDB writes an IPv4 database of the entries to a file in t's temporary
// directory and returns its path.  Prefixes must not overlap.
func WriteMMDB(t testing.TB, dbType string, entries []MMDBEntry) string {
	t.Helper()
	type record struct {
		kind int // 0 empty, 1 node, 2 data
		idx  int // node index, or data offset
	}
	nodes := [][2]record{{}}
	var data []byte
	for _, e := range entries {
		off := len(data)
		data = append(data, e.Data...)
		addr := e.Prefix.Addr().As4()
		bits := e.Prefix.Bits()
		node := 0
		for i := 0; i < bits; i++ {
			bit := (addr[i/8] >> (7 - uint(i%8))) & 1
			if i == bits-1 {
				nodes[node][bit] = record{kind: 2, idx: off}
				break
			}
			if nodes[node][bit].kind == 0 {
				nodes = append(nodes, [2]record{})
				nodes[node][bit] = record{kind: 1, idx: len(nodes) - 1}
			}
			node = nodes[node][bit].idx
		}
	}
	count := len(nodes)
	value := func(r record) uint32 {
		switch r.kind {
		case 1:
			return uint32(r.idx)
		case 2:
			return uint32(count + 16 + r.idx)
		}
		return uint32(count)
	}
	var file []byte
	for _, n := range nodes {
		for _, r := range n {
			v := value(r)
			file = append(file, byte(v>>16), byte(v>>8), byte(v))
		}
	}
	file = append(file, make([]byte, 16)...)
	file = append(file, data...)
	file = append(file, "\xAB\xCD\xEFMaxMind.com"...)
	file = append(file, mmdbMap(
		"binary_format_major_version", mmdbUint16(2),
		"binary_format_minor_version", mmdbUint16(0),
		"build_epoch", mmdbUint64(1700000000),
		"database_type", mmdbString(dbType),
		"description", mmdbMap("en", mmdbString("test database")),
		"ip_version", mmdbUint16(4),
		"languages", mmdbArray(mmdbString("en")),
		"node_count", mmdbUint32(uint32(count)),
		"record_size", mmdbUint16(24),
	)...)
	path := filepath.Join(t.TempDir(), dbType+".mmdb")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// CountryDB writes a Country database that places each prefix in a country,
// and returns its path: CountryDB(t, "127.1.0.0/16", "JP", "127.2.0.0/16",
// "US").  The prefixes must not overlap.
func CountryDB(t testing.TB, prefixCountry ...string) string {
	t.Helper()
	var entries []MMDBEntry
	for i := 0; i+1 < len(prefixCountry); i += 2 {
		entries = append(entries, MMDBEntry{Prefix: netip.MustParsePrefix(prefixCountry[i]), Data: CountryRecord(prefixCountry[i+1], prefixCountry[i+1])})
	}
	return WriteMMDB(t, "Test-Country", entries)
}

// ASNet is one network of an ASN database: the prefix, its AS number and the
// name of the organisation the number is registered to.
type ASNet struct {
	Prefix string
	ASN    uint32
	Org    string
}

// ASNDB writes an ASN database of the networks and returns its path.  The
// prefixes must not overlap.
func ASNDB(t testing.TB, nets ...ASNet) string {
	t.Helper()
	var entries []MMDBEntry
	for _, n := range nets {
		entries = append(entries, MMDBEntry{Prefix: netip.MustParsePrefix(n.Prefix), Data: ASNRecord(n.ASN, n.Org)})
	}
	return WriteMMDB(t, "Test-ASN", entries)
}

// BreakMMDB damages a database WriteMMDB wrote: it opens and answers for the
// front of its tree as before, and a walk of the whole breaks off at the end.
// Its last prefix is the one that goes, and must not be the only one.
func BreakMMDB(t testing.TB, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The tree ends at the sixteen zero bytes in front of the data, and its
	// last node now leads back to the first: deeper than an address is long.
	const node = 6
	end := 0
	for end+node <= len(b) && !bytes.Equal(b[end:min(end+16, len(b))], make([]byte, 16)) {
		end += node
	}
	copy(b[end-node:end], make([]byte, node))
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
