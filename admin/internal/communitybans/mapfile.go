package communitybans

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ja4KeyRE is the shape of a JA4 string as the map files may carry it:
// the 10-character "a" part (t/q, TLS version, SNI flag, cipher and
// extension counts, ALPN), then the two 12-hex-digit hashes.
//
// The feed is fetched over TLS from the hub and nothing else vouches for its
// content, and the entries become KEYS of an nginx map that nginx loads as
// root.  Quoting alone does not make a key inert: a quoted "default" is still
// the map's default, "~..." is still a regex, "include ..." still an include.
// A feed that could say those would turn every subscribed install at once --
// everyone challenged, nginx refusing to start, a pathological regex on every
// request.  So an entry is written only when its address parses as one and
// its JA4 has exactly this shape; anything else is dropped and counted.
var ja4KeyRE = regexp.MustCompile(`^[tq][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// mapKeyIP returns the address in its canonical text form, or "" when the
// value is not a single address a visitor can come from.  The map matches
// $remote_addr literally, so a prefix, a port or a zone would never hit
// anyway; canonical text also keeps "1.2.3.4" and "001.2.3.4" from becoming
// two keys.
//
// And $remote_addr is the visitor's only where nginx reads it past the proxy
// in front: on an install with no real-IP set up it is the proxy's inside
// address for every request.  A loopback, private, link-local or carrier-NAT
// address as a key challenged all of that install's visitors at once
// (publicAddr; the guard holds such an entry back with its reason, this is
// the last check before the file).
func mapKeyIP(v string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil || a.Zone() != "" || !publicAddr(a.String()) {
		return ""
	}
	return a.Unmap().String()
}

// mapKeyJA4 returns the JA4 when it has the shape the map may carry, else "".
func mapKeyJA4(v string) string {
	v = strings.TrimSpace(v)
	if !ja4KeyRE.MatchString(v) {
		return ""
	}
	return v
}

// The legacy on-disk WriteDocument/ReadDocument pair (= persisted
// community-bans-doc.json) was retired in favour of Client.cachedDoc /
// Client.GetCachedDoc().  nginx never read the file, and admin restart is
// rare enough that an in-memory cache is sufficient.

// ensureMapPlaceholders lays down empty community-bans map files in dir when
// they do not exist yet, so http.inc's `include community-bans-*.map` directives
// resolve before the very first successful pull.  A later pull overwrites them;
// the existence check means a populated map is never clobbered.  This is what
// keeps `nginx -t` (and nginx startup) from aborting on a fresh install whose
// first fetch fails -- e.g. the hub is unreachable or the box is offline.
func ensureMapPlaceholders(dir string) {
	if dir == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(dir, MapFileIPJA4)); os.IsNotExist(err) {
		_ = WriteMapFiles(FeedDocument{GeneratedAt: time.Now().Unix()}, dir)
	}
}

// WriteMapFiles: split feed entries across 3 nginx map snippets and atomic-write.
//
// Output:
//
//	community-bans-ipja4.map  ← match=ip_ja4  : `"<ip>:<ja4>" 1;`
//	community-bans-ja4.map    ← match=ja4_only: `"<ja4>"      1;`
//	community-bans-ip.map     ← match=ip_only : `"<ip>"       1;`
//
// An IPv4 address gets a second line, as a socket of both families has it
// (mappedKey).
//
// nginx includes them via map ${key} ${var} { default 0; include ...; } to
// drive the hit check, and the daemon's Matcher loads the same files.
//
// Only promoted entries go in: the hub decides what is enforced, and the rest
// of the feed is listed for browsing.  An entry without the flag -- whatever
// the document's version -- is never enforced.
//
// Always generates all 3 files even on empty feed (= avoids nginx startup
// failure on missing include).
func WriteMapFiles(doc FeedDocument, dir string) error {
	return WriteMapFilesLimited(doc, dir, 0)
}

// WriteMapFilesLimited is WriteMapFiles with a cap on the key length: an entry
// whose key is longer than keyMax bytes (0 = no cap) is left out and counted.
// nginx loads a map only when every key fits a map_hash bucket, and a host
// whose nginx.conf opens a map before unmask's include keeps the default
// bucket (64 bytes, keys up to 46): an IPv4 ip:ja4 key is 44-52 bytes, so one
// promoted entry made nginx refuse its whole configuration.
func WriteMapFilesLimited(doc FeedDocument, dir string, keyMax int) error {
	if dir == "" {
		return fmt.Errorf("WriteMapFiles: empty dir")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	now := time.Now().Unix()

	var ipja4, ja4, ip []string
	dropped, tooLong := 0, 0
	fits := func(key string) bool {
		if keyMax > 0 && len(key) > keyMax {
			tooLong++
			return false
		}
		return true
	}
	for _, e := range doc.Entries {
		if e.ExpiresAt > 0 && e.ExpiresAt < now {
			continue
		}
		if !e.Promoted {
			continue
		}
		// Shape-checked before they become map keys (see ja4KeyRE): an
		// entry the hub could not have produced is dropped, not quoted.
		file, k := mapFileKey(e)
		if file != "" && k == "" {
			dropped++
			continue
		}
		if k == "" || !fits(k) {
			continue
		}
		keys := []string{k}
		if m := mappedKey(file, k); m != "" && (keyMax <= 0 || len(m) <= keyMax) {
			keys = append(keys, m)
		}
		for _, k := range keys {
			switch line := fmt.Sprintf("%q 1;", k); file {
			case MapFileIPJA4:
				ipja4 = append(ipja4, line)
			case MapFileJA4:
				ja4 = append(ja4, line)
			case MapFileIP:
				ip = append(ip, line)
			}
		}
	}
	if dropped > 0 {
		log.Printf("communitybans: %d promoted entries dropped from the map files: no public address, or a JA4 not in the expected shape", dropped)
	}
	if tooLong > 0 {
		log.Printf("communitybans: %d promoted entries left out of the map files: their key is longer than the %d bytes nginx's map_hash_bucket_size holds here -- add `map_hash_bucket_size 256;` at the top of nginx.conf's http{} block, before its first map, to apply them", tooLong, keyMax)
	}
	sort.Strings(ipja4)
	sort.Strings(ja4)
	sort.Strings(ip)

	if err := atomicWriteLines(filepath.Join(dir, MapFileIPJA4), ipja4); err != nil {
		return err
	}
	if err := atomicWriteLines(filepath.Join(dir, MapFileJA4), ja4); err != nil {
		return err
	}
	if err := atomicWriteLines(filepath.Join(dir, MapFileIP), ip); err != nil {
		return err
	}
	return nil
}

// v4Mapped starts an IPv4 address on a socket that takes both families
// ("listen [::]:443 ipv6only=off").
const v4Mapped = "::ffff:"

// mappedKey is the key a map file has beside k for the same visitors on such a
// socket; "" for a key without an IPv4 address.  Written out rather than taken
// off in nginx: that needs a pattern, and one that matches takes $1 from the
// site.
func mappedKey(file, k string) string {
	if addr, _, _ := strings.Cut(k, ":"); file == MapFileJA4 || !strings.Contains(addr, ".") {
		return ""
	}
	return v4Mapped + k
}

// mapFileKey: the map file an entry of this match kind belongs in and its
// key there -- "<ip>:<ja4>", "<ja4>" or "<ip>", each part in the shape the
// file may carry (mapKeyIP, mapKeyJA4).  file is "" for a match kind there
// is no file for; key is "" when a part does not have that shape, and the
// entry is then not written.
func mapFileKey(e FeedEntry) (file, key string) {
	ipv := mapKeyIP(e.IP)
	j := mapKeyJA4(e.JA4)
	switch e.Match {
	case MatchIPJA4:
		if ipv == "" || j == "" {
			return MapFileIPJA4, ""
		}
		return MapFileIPJA4, ipv + ":" + j
	case MatchJA4:
		return MapFileJA4, j
	case MatchIPOnly:
		return MapFileIP, ipv
	}
	return "", ""
}

// removeMapKeys rewrites the map file at path without the entries whose keys
// are in drop, both lines of each, and reports how many of them it held.  A
// file that holds none is left as it is, and so is one that is not there.
func removeMapKeys(path string, drop map[string]bool) (int, error) {
	keys, err := readMapKeys(path)
	if err != nil {
		return 0, err
	}
	removed := 0
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		entry := strings.TrimPrefix(k, v4Mapped)
		if !drop[entry] {
			lines = append(lines, fmt.Sprintf("%q 1;", k))
		} else if entry == k {
			removed++
		}
	}
	if removed == 0 {
		return 0, nil
	}
	sort.Strings(lines)
	return removed, atomicWriteLines(path, lines)
}

// MapsChangedAt is when a map file in dir last changed; zero when there is
// none.  nginx reads them only as it loads its configuration, so what changed
// since then is in effect from its next reload.
func MapsChangedAt(dir string) time.Time {
	var last time.Time
	for _, name := range []string{MapFileIPJA4, MapFileJA4, MapFileIP} {
		if fi, err := os.Stat(filepath.Join(dir, name)); err == nil && fi.ModTime().After(last) {
			last = fi.ModTime()
		}
	}
	return last
}

// atomicWriteLines: atomic via tmp file + rename.  Sorted duplicates are uniq'd.
// A file that says the same already is left as it is: its time is when the
// list last changed (MapsChangedAt), not when it was last pulled.
func atomicWriteLines(path string, lines []string) error {
	var b strings.Builder
	b.WriteString("# generated by unmask communitybans. DO NOT EDIT.\n")
	last := ""
	for _, l := range lines {
		if l == last {
			continue
		}
		b.WriteString(l)
		b.WriteByte('\n')
		last = l
	}
	if cur, err := os.ReadFile(path); err == nil && string(cur) == b.String() {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s → %s: %w", tmp, path, err)
	}
	return nil
}
