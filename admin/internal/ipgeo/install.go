// install.go — fetch the DB-IP Lite mmdb (country / ASN) and atomically install it.
//
// DB-IP Lite is CC BY 4.0 (= redistribution allowed with attribution).
// We do NOT bundle the file in the rpm/deb; instead, this helper downloads it
// on demand, trying two sources in order:
//
//  1. the unmask.sh mirror (stable URL, refreshed monthly server-side):
//     https://unmask.sh/dl/ipgeo/dbip-country-lite.mmdb.gz
//  2. db-ip.com's month-stamped snapshot (current month, then previous):
//     https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz
//
// The mirror is tried first because db-ip.com's path 404s for a few days at each
// month boundary; if the mirror is unreachable we fall through to db-ip.com.
// A caller-supplied URLTemplate opts out of the mirror and uses only db-ip.com.
//
// Used by both the `unmask install-ipgeo` CLI and the web UI's 1-click
// install button.
package ipgeo

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/unmask-sh/unmask/admin/internal/outbound"
	"github.com/unmask-sh/unmask/admin/internal/relay"
)

// DefaultMMDBPath: standard install location for the country DB.  Matches
// the `ipgeo.mmdb_path` default in settings.defaults().  Owned by the unmask
// user (= service account); mode 0640 so other tools can't accidentally
// read it.
const DefaultMMDBPath = "/var/lib/unmask/ipgeo/dbip-country.mmdb"

// DefaultASNPath: standard install location for the ASN DB.  Optional add-on
// that powers the dashboard's ASN column / popover.
const DefaultASNPath = "/var/lib/unmask/ipgeo/dbip-asn.mmdb"

// InstallKind: which DB-IP Lite snapshot to fetch.  "" defaults to Country.
type InstallKind string

const (
	InstallKindCountry InstallKind = "country"
	InstallKindASN     InstallKind = "asn"
)

// DefaultPathForKind returns the canonical install path for kind.  Used by
// the CLI / web handler when the caller does not pre-supply a path.
func DefaultPathForKind(k InstallKind) string {
	if k == InstallKindASN {
		return DefaultASNPath
	}
	return DefaultMMDBPath
}

// InstallResult describes a completed install for caller reporting.
type InstallResult struct {
	Path     string // final on-disk path
	Source   string // source URL actually fetched
	Bytes    int64  // bytes written (uncompressed)
	Month    string // YYYY-MM of the snapshot that succeeded
	Fallback bool   // true if we had to fall back to the previous month
}

// InstallOptions controls the installer behavior.  Zero values pick sane
// defaults (country DB, current month, default URL, default path).
type InstallOptions struct {
	// Kind: which DB-IP Lite snapshot to fetch.  Empty -> Country.
	Kind InstallKind
	// Path: where to write the final mmdb.  Empty -> DefaultPathForKind(Kind).
	Path string
	// URLTemplate: printf-style template that takes one %s argument (YYYY-MM).
	// Empty -> the official DB-IP Lite URL for the chosen Kind.  Override
	// for testing.
	URLTemplate string
	// HTTPClient: caller can pass a pre-configured client (= timeouts, proxy
	// settings).  Nil -> a fresh client with 60s timeout.
	HTTPClient *http.Client
	// Now: time anchor for month detection.  Zero -> time.Now().UTC().
	// Pass a fixed time in tests for determinism.
	Now time.Time
	// MaxBytes: hard cap on the uncompressed payload (= protect against a
	// hostile / corrupt server).  Zero -> 50 MiB (= comfortably above the
	// ~3 MiB country-lite / ~6 MiB asn-lite payload).
	MaxBytes int64
}

const (
	defaultCountryURLTemplate = "https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz"
	defaultASNURLTemplate     = "https://download.db-ip.com/free/dbip-asn-lite-%s.mmdb.gz"
	defaultMaxBytes           = 50 * 1024 * 1024

	// unmask re-hosts the unmodified DB-IP Lite snapshot (CC BY 4.0) at a stable
	// URL, refreshed monthly by tools/unmask-dbip-mirror.sh.  We try it first so
	// installs don't depend on db-ip.com's month-stamped path (which 404s for a
	// few days at each month boundary) -- with a transparent fall-back to
	// db-ip.com if the mirror is unreachable.
	mirrorCountryURL = "https://unmask.sh/dl/ipgeo/dbip-country-lite.mmdb.gz"
	mirrorASNURL     = "https://unmask.sh/dl/ipgeo/dbip-asn-lite.mmdb.gz"
)

// mirrorURLForKind returns the unmask.sh mirror URL for kind.
func mirrorURLForKind(k InstallKind) string {
	if k == InstallKindASN {
		return mirrorASNURL
	}
	return mirrorCountryURL
}

// defaultURLTemplateForKind picks the canonical DB-IP Lite URL for kind.
func defaultURLTemplateForKind(k InstallKind) string {
	if k == InstallKindASN {
		return defaultASNURLTemplate
	}
	return defaultCountryURLTemplate
}

// InstallDBIPLite downloads + verifies + atomic-renames the latest DB-IP
// Country Lite mmdb into opts.Path.  Returns an InstallResult describing
// the outcome, or an error if no month-snapshot could be fetched.
//
// Verification steps (= each on the temporary `.next` file before atomic mv):
//  1. Content-Length and stream length agree
//  2. maxminddb.Open succeeds (= valid mmdb structure)
//  3. A lookup on a known public IP returns a country (= sanity smoke test)
func InstallDBIPLite(opts InstallOptions) (*InstallResult, error) {
	kind := opts.Kind
	if kind == "" {
		kind = InstallKindCountry
	}
	path := opts.Path
	if path == "" {
		path = DefaultPathForKind(kind)
	}
	tmpl := opts.URLTemplate
	if tmpl == "" {
		tmpl = defaultURLTemplateForKind(kind)
	}
	// The mmdb is fetched without a checksum/signature, so TLS is the only
	// integrity guarantee -- refuse a plain-http override that a MITM could
	// swap for a malicious (but structurally valid) geo DB driving verdicts.
	if !strings.HasPrefix(tmpl, "https://") {
		return nil, fmt.Errorf("ipgeo URL must be https:// (got %q)", tmpl)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	client := opts.HTTPClient
	if client == nil {
		client = outbound.Client(60 * time.Second)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}

	// Source order: the unmask mirror first (stable URL, refreshed monthly
	// server-side), then db-ip.com's current + previous month (snapshots can
	// publish several days into the month, so a first-of-month run would
	// otherwise fail predictably).  A caller-supplied URLTemplate opts out of
	// the mirror and uses only db-ip.com.
	months := []string{now.Format("2006-01"), now.AddDate(0, -1, 0).Format("2006-01")}
	type source struct {
		url   string
		month string
		soft  bool // soft = fall through to the next source on ANY error
	}
	var sources []source
	if opts.URLTemplate == "" {
		sources = append(sources, source{url: mirrorURLForKind(kind), soft: true})
	}
	for _, month := range months {
		sources = append(sources, source{url: fmt.Sprintf(tmpl, month), month: month})
	}
	var lastErr error
	for i, src := range sources {
		written, err := downloadOne(src.url, path, maxBytes, client)
		if err == nil {
			return &InstallResult{
				Path:     path,
				Source:   src.url,
				Bytes:    written,
				Month:    src.month,
				Fallback: i > 0,
			}, nil
		}
		lastErr = err
		// A mirror failure (soft) or a "not yet published" 404 falls through to
		// the next source; a hard error from a db-ip.com URL is returned.
		if src.soft || errors.Is(err, errNotPublished) {
			continue
		}
		return nil, err
	}
	return nil, fmt.Errorf("dbip-lite: no source succeeded out of %d (%w)", len(sources), lastErr)
}

// AutoFetchMissing fetches the managed DB-IP Lite mmdb(s) in the background when
// they are configured at their default path but not yet on disk -- the daemon's
// first-run path, so geo features come up without a manual `unmask install-ipgeo`
// or 1-click, regardless of how unmask was installed (binary / docker / any
// distro).  Non-blocking: spawns a goroutine and returns immediately.  Fetches
// are bounded-retry (covers a host briefly offline at boot) and non-fatal.  Only
// default managed paths are touched; a custom mmdb_path is the operator's own
// file and is left alone.  gip is reloaded so the geo axis sees the new file
// without a restart, and landed is called: the country and ASN filters rest in
// nginx's configuration until it is rendered with the database there
// (nginxconf.RestingAxes).  needed says whether a filter goes by a database: one
// that could not be fetched is asked for again every hour while it does.  A
// list of countries that keeps everyone else out lets everyone in without its
// database, and a host that was offline for its first minutes stayed so.  ctx
// ending (the daemon's shutdown) ends the retries.
func AutoFetchMissing(ctx context.Context, countryPath, asnPath string, gip *Reader, needed func(InstallKind) bool, landed func()) {
	var jobs []fetchJob
	if countryPath == DefaultMMDBPath && !fileExists(countryPath) {
		jobs = append(jobs, fetchJob{InstallKindCountry, countryPath})
	}
	if asnPath == DefaultASNPath && !fileExists(asnPath) {
		jobs = append(jobs, fetchJob{InstallKindASN, asnPath})
	}
	if len(jobs) == 0 {
		return
	}
	// Pass 0 fires immediately; later passes retry only what's still missing
	// after a backoff (covers "network not up yet at boot").
	plan := fetchPlan{passes: []time.Duration{0, 60 * time.Second, 5 * time.Minute}, later: time.Hour, needed: needed}
	go fetchMissing(ctx, jobs, plan, func(j fetchJob) error {
		res, err := InstallDBIPLite(InstallOptions{Kind: j.kind, Path: j.path})
		if err != nil {
			return err
		}
		log.Printf("ipgeo: auto-fetched %s on first run from %s (%d bytes)", j.kind, res.Source, res.Bytes)
		return nil
	}, func() {
		// Reload so /api/check picks it up without a restart
		// (clear-then-reload forces past the unchanged-path short-circuit).
		if gip != nil {
			gip.Reload("", "")
			gip.Reload(countryPath, asnPath)
			log.Printf("ipgeo: reloaded reader after first-run auto-fetch")
		}
		landed()
	})
}

// fetchJob is a database to fetch, and where it goes.
type fetchJob struct {
	kind InstallKind
	path string
}

// fetchPlan is when fetchMissing tries: the first passes, each after its wait,
// and from then on once every later, for the databases a filter needs.
type fetchPlan struct {
	passes []time.Duration
	later  time.Duration
	needed func(InstallKind) bool
}

// fetchMissing runs AutoFetchMissing's passes: each waits its time, fetches
// what the ones before could not, and calls landed when it brought something
// -- after each, so that a database that came waits for none that does not.
func fetchMissing(ctx context.Context, jobs []fetchJob, plan fetchPlan, fetch func(fetchJob) error, landed func()) {
	for n := 0; len(jobs) > 0; n++ {
		wait, first := plan.later, n < len(plan.passes)
		if first {
			wait = plan.passes[n]
		} else if n == len(plan.passes) {
			log.Printf("ipgeo: first-run auto-fetch could not get %d db(s) (offline?); tried again every %s while a country or ASN filter needs one, or run `unmask install-ipgeo`", len(jobs), plan.later)
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		var missing []fetchJob
		came := false
		for _, j := range jobs {
			if !first {
				if fileExists(j.path) {
					continue // brought by other means, and rendered by those
				}
				if !plan.needed(j.kind) {
					missing = append(missing, j)
					continue
				}
			}
			if err := fetch(j); err != nil {
				log.Printf("ipgeo: auto-fetch of %s failed: %v", j.kind, err)
				missing = append(missing, j)
				continue
			}
			came = true
		}
		if came {
			landed()
		}
		jobs = missing
	}
}

// AutoUpdateStale refreshes the managed DB-IP Lite mmdb(s) when the copy on
// disk is older than maxAge, and reloads gip when at least one was replaced.
// Returns the number of files actually replaced.
//
// Freshness is read from the mmdb's own BuildEpoch, not the file mtime: a
// re-download of the same snapshot would reset an mtime and hide staleness
// forever.  DB-IP publishes monthly and several days into the month, so this
// is meant to be CALLED daily with maxAge around a month -- a monthly timer
// aimed at a fixed day is exactly how the mirror ended up serving a
// three-week-old snapshot (the cron fired before the new month published and
// did not look again).
//
// Only default managed paths are touched; a custom mmdb_path is the
// operator's own file and is never overwritten.  Every download goes through
// InstallDBIPLite, so the replacement is temp-file -> verify (structure +
// sample lookup) -> atomic rename, and a failed or corrupt download leaves the
// existing file in place.
func AutoUpdateStale(countryPath, asnPath string, gip *Reader, maxAge time.Duration, now time.Time) int {
	return AutoUpdateStaleKinds(countryPath, asnPath, true, true, gip, maxAge, now)
}

// AutoUpdateStaleKinds is AutoUpdateStale with the two databases switched
// independently.  They are separate decisions for an operator: one may sit on
// unmask's managed path while the other is a vendor file, or one may be
// deliberately pinned while the other tracks upstream.
func AutoUpdateStaleKinds(countryPath, asnPath string, doCountry, doASN bool, gip *Reader, maxAge time.Duration, now time.Time) int {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	type job struct {
		kind InstallKind
		path string
	}
	var jobs []job
	consider := func(kind InstallKind, path, managed string) {
		if path != managed || !fileExists(path) {
			// Custom path (operator's own file) or nothing installed yet --
			// the latter is AutoFetchMissing's job, not this one.
			return
		}
		info, err := InspectMMDB(path)
		if err != nil {
			// Unreadable: replacing it is an improvement, and the verify step
			// keeps a bad download from making things worse.
			jobs = append(jobs, job{kind, path})
			return
		}
		if info.BuildTime.IsZero() || now.Sub(info.BuildTime) > maxAge {
			jobs = append(jobs, job{kind, path})
		}
	}
	if doCountry {
		consider(InstallKindCountry, countryPath, DefaultMMDBPath)
	}
	if doASN {
		consider(InstallKindASN, asnPath, DefaultASNPath)
	}
	if len(jobs) == 0 {
		return 0
	}
	replaced := 0
	for _, j := range jobs {
		before, _ := InspectMMDB(j.path)
		res, err := InstallDBIPLite(InstallOptions{Kind: j.kind, Path: j.path, Now: now})
		if err != nil {
			log.Printf("ipgeo: auto-update of %s failed (keeping the existing file): %v", j.kind, err)
			continue
		}
		after, _ := InspectMMDB(j.path)
		if !after.BuildTime.IsZero() && after.BuildTime.Equal(before.BuildTime) {
			// The source is still serving the same snapshot.  Not an error --
			// the publisher is late -- and worth one line rather than silence,
			// because "auto-update is on but the age keeps growing" is
			// otherwise indistinguishable from a broken timer.
			log.Printf("ipgeo: auto-update of %s found no newer snapshot (still %s)", j.kind, after.BuildTime.Format("2006-01-02"))
			continue
		}
		replaced++
		log.Printf("ipgeo: auto-updated %s to build %s from %s (%d bytes)",
			j.kind, after.BuildTime.Format("2006-01-02"), res.Source, res.Bytes)
	}
	if replaced > 0 && gip != nil {
		// Clear-then-reload: Reload short-circuits when the paths are
		// unchanged, which is exactly the case here.
		gip.Reload("", "")
		gip.Reload(countryPath, asnPath)
		log.Printf("ipgeo: reloaded reader after auto-update")
	}
	return replaced
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

var errNotPublished = errors.New("db-ip snapshot not yet published")

// downloadOne fetches a single URL into `path` via tmp file + atomic mv.
// Returns the byte count on success or errNotPublished on 404.
func downloadOne(url, path string, maxBytes int64, client *http.Client) (int64, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, fmt.Errorf("request: %w", err)
	}
	req.Header.Set("User-Agent", "unmask/install-mmdb (+https://unmask.sh)")
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, fmt.Errorf("%s: %w", url, errNotPublished)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}

	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return 0, fmt.Errorf("gunzip header: %w", err)
	}
	defer gz.Close()

	// CreateTemp (random name + O_EXCL) so a pre-planted "<path>.next" symlink
	// can't redirect this (possibly root-run) write to an attacker-chosen target.
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".next-*")
	if err != nil {
		return 0, fmt.Errorf("create temp for %s: %w", path, err)
	}
	tmp := f.Name()
	_ = os.Chmod(tmp, 0o640) // CreateTemp makes 0600; restore the intended 0640
	written, copyErr := io.Copy(f, &io.LimitedReader{R: gz, N: maxBytes + 1})
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("write %s: %w", tmp, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("close %s: %w", tmp, closeErr)
	}
	if written > maxBytes {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("%s: payload exceeded %d bytes (= corrupt or hostile server)", url, maxBytes)
	}

	if err := verifyMMDB(tmp); err != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("verify %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("rename %s -> %s: %w", tmp, path, err)
	}
	return written, nil
}

// MMDBInfo: metadata about a candidate mmdb file (= for the UI badge that
// distinguishes MaxMind vs DB-IP vs IP2Location etc.).  All fields are
// best-effort; on file / parse error the zero value is returned with a
// non-nil error so the UI can show "(unknown)" without crashing.
type MMDBInfo struct {
	Path         string    // absolute path
	Exists       bool      // false = file not present
	Size         int64     // bytes
	DatabaseType string    // e.g. "GeoLite2-Country", "DBIP-Country-Lite"
	Vendor       string    // human label derived from DatabaseType: "MaxMind", "DB-IP", "IP2Location", "Unknown"
	BuildTime    time.Time // from mmdb metadata BuildEpoch
	IPVersion    uint      // 4 (= v4 only) or 6 (= v4+v6)
}

// InspectMMDB reads Metadata from a candidate file.  Pure function: opens
// read-only, never modifies.  Returns (info, nil) on success; on any error
// returns (info-with-Exists-flag-set-correctly, err) so callers can decide
// whether to show the row dimmed / hidden.
func InspectMMDB(path string) (MMDBInfo, error) {
	info := MMDBInfo{Path: path}
	st, err := os.Stat(path)
	if err != nil {
		return info, err
	}
	info.Exists = true
	info.Size = st.Size()
	db, err := maxminddb.Open(path)
	if err != nil {
		return info, fmt.Errorf("open mmdb: %w", err)
	}
	defer db.Close()
	meta := db.Metadata
	info.DatabaseType = meta.DatabaseType
	info.IPVersion = meta.IPVersion
	if meta.BuildEpoch > 0 {
		info.BuildTime = time.Unix(int64(meta.BuildEpoch), 0).UTC()
	}
	info.Vendor = vendorFromDatabaseType(meta.DatabaseType)
	return info, nil
}

// vendorFromDatabaseType maps the embedded DatabaseType string into a
// human-readable vendor label.  Patterns observed in the wild:
//
//	"GeoLite2-*" / "GeoIP2-*"           -> MaxMind (free + commercial)
//	"DBIP-*-Lite" / "DBIP-*"            -> DB-IP (free + commercial)
//	"IP2Location-DBxxx"                  -> IP2Location
func vendorFromDatabaseType(t string) string {
	switch {
	case strings.HasPrefix(t, "GeoLite2") || strings.HasPrefix(t, "GeoIP2"):
		return "MaxMind"
	case strings.HasPrefix(t, "DBIP"):
		return "DB-IP"
	case strings.HasPrefix(t, "IP2Location"):
		return "IP2Location"
	case t == "":
		return ""
	default:
		return "Unknown"
	}
}

// GeoCIDRsForCountries walks every network entry in the mmdb at path and
// returns the IPv4 / IPv6 CIDRs that resolve to one of the requested ISO
// country codes.  Used by the native-mode nginx renderer to materialize a
// `geo` block listing only the countries the operator has rules for (= the
// long tail falls through to the default).
//
// `codes` is matched case-insensitively but the ISO codes returned by all
// upstream mmdb vendors (= MaxMind / DB-IP / IP2Location) are uppercase.
//
// Returns (lines, error) where each line is "<cidr> <ISO>;\n", suitable
// for embedding inside a `geo {}` directive.  Caller is expected to write
// the surrounding `geo $binary_remote_addr $var { default ""; ... }`.
//
// On any I/O / parse error, returns the lines accumulated so far and the
// first error.  The mmdb is opened read-only and closed before return.
func GeoCIDRsForCountries(path string, codes []string) (string, error) {
	if path == "" || len(codes) == 0 {
		return "", nil
	}
	wanted := make(map[string]bool, len(codes))
	for _, c := range codes {
		wanted[strings.ToUpper(strings.TrimSpace(c))] = true
	}
	db, err := maxminddb.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer db.Close()

	var b strings.Builder
	// Reuse the same struct across iterations so we don't keep allocating.
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	// The relay egress list (relay_render.go): a network inside a relay
	// prefix carries the relay's country, and the prefixes the walk does not
	// reach get lines of their own after it.
	t := relay.Active()
	written := map[netip.Prefix]bool{}
	innerRuled := map[netip.Prefix]bool{}
	nets := db.Networks(maxminddb.SkipAliasedNetworks)
	for nets.Next() {
		cidr, err := nets.Network(&rec)
		if err != nil {
			continue
		}
		cc := rec.Country.ISOCode
		if sp, h, ok := relayOwner(t, cidr); ok && h.Country != "" {
			if wanted[cc] {
				innerRuled[sp] = true
			}
			if wanted[cc] || wanted[h.Country] {
				b.WriteString("    " + cidr.String() + " " + h.Country + ";\n")
				if p, okp := prefixOf(cidr); okp {
					written[p] = true
				}
			}
			continue
		}
		if cc == "" {
			continue
		}
		if !wanted[cc] {
			continue
		}
		b.WriteString("    ")
		b.WriteString(cidr.String())
		b.WriteString(" ")
		b.WriteString(cc)
		b.WriteString(";\n")
	}
	if err := nets.Err(); err != nil {
		return b.String(), fmt.Errorf("read %s: %w", path, err)
	}
	if t != nil {
		relayCountryLines(&b, db, t, wanted, written, innerRuled)
	}
	return b.String(), nil
}

// ASNTarget: one ASN-rule target for the native render walk.  Either an exact
// AS number (ASN != 0) or a case-insensitive organization-name substring
// (OrgPattern != "").  Value is the nginx map key emitted for a matching CIDR
// -- the AS number for exact rules, or the pattern token for org rules -- so
// the $unmask_asn -> $unmask_asn_action map can route on it.
type ASNTarget struct {
	ASN        uint
	OrgPattern string
	// InOrder: match ASN by number at this target's place among the org
	// targets, not ahead of all of them as an exact rule does.  A catalog
	// provider's own AS numbers match this way, so a custom org rule still
	// outranks the provider in the walk, as it does in AsnConfig.ResolveRule.
	InOrder bool
	Value   string // map key written into the geo block for a matching CIDR
}

// asnMatcher resolves a network to the Value of the target it falls under:
// an exact AS number first, then the ordered targets -- org substrings and
// the InOrder AS numbers -- in the caller's order.
type asnMatcher struct {
	byNum   map[uint]string
	ordered []orderedASNTarget
}

type orderedASNTarget struct {
	num uint   // an InOrder AS number, or 0
	low string // a lower-cased org substring, or ""
	val string
}

func newASNMatcher(targets []ASNTarget) asnMatcher {
	m := asnMatcher{byNum: map[uint]string{}}
	for _, t := range targets {
		switch {
		case t.ASN != 0 && t.InOrder:
			m.ordered = append(m.ordered, orderedASNTarget{num: t.ASN, val: t.Value})
		case t.ASN != 0:
			if _, ok := m.byNum[t.ASN]; !ok {
				m.byNum[t.ASN] = t.Value
			}
		case t.OrgPattern != "":
			m.ordered = append(m.ordered, orderedASNTarget{low: strings.ToLower(t.OrgPattern), val: t.Value})
		}
	}
	return m
}

func (m asnMatcher) empty() bool { return len(m.byNum) == 0 && len(m.ordered) == 0 }

// value is the Value of the first target the network matches, "" for none.
func (m asnMatcher) value(asn uint, org string) string {
	if asn != 0 {
		if v, ok := m.byNum[asn]; ok {
			return v
		}
	}
	low := strings.ToLower(org)
	for _, o := range m.ordered {
		if (o.num != 0 && o.num == asn) || (o.low != "" && low != "" && strings.Contains(low, o.low)) {
			return o.val
		}
	}
	return ""
}

// CIDRsForASNTargets walks the ASN mmdb once and returns the nginx `geo`-block
// body (indented "CIDR VALUE;\n" lines) for the given targets.  Exact-ASN
// targets match by number; org targets match when the network's org name
// contains the (lower-cased) pattern.  Only targeted CIDRs are emitted, so the
// output is bounded by those networks' prefix count, not the whole DB.  A CIDR
// matching several targets is emitted once, keyed by the first target in
// order (callers pass more-specific targets first).
func CIDRsForASNTargets(path string, targets []ASNTarget) (string, error) {
	if path == "" || len(targets) == 0 {
		return "", nil
	}
	m := newASNMatcher(targets)
	if m.empty() {
		return "", nil
	}
	t := relay.Active()
	db, err := maxminddb.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer db.Close()

	var b strings.Builder
	var rec struct {
		ASN uint   `maxminddb:"autonomous_system_number"`
		Org string `maxminddb:"autonomous_system_organization"`
	}
	nets := db.Networks(maxminddb.SkipAliasedNetworks)
	for nets.Next() {
		cidr, err := nets.Network(&rec)
		if err != nil {
			continue
		}
		val := m.value(rec.ASN, rec.Org)
		if val == "" {
			continue
		}
		// A relay's addresses are not the network's to judge (relay package):
		// a network inside a relay prefix is left out, and a relay prefix
		// inside a network that is written gets the empty value after the walk.
		if _, h, ok := relayOwner(t, cidr); ok && h.Country != "" {
			continue
		}
		b.WriteString(geoLine(cidr.String(), val))
	}
	if err := nets.Err(); err != nil {
		return b.String(), fmt.Errorf("read %s: %w", path, err)
	}
	if t != nil {
		relayASNLines(&b, db, t, func(asn uint, org string) bool { return m.value(asn, org) != "" })
	}
	return b.String(), nil
}

// geoLine renders one `<cidr> <value>;` entry for an nginx geo block, with the
// value quoted.  Quoting is not optional: an org rule's map value is
// "org:<pattern>" and the pattern may contain spaces ("china unicom"), which
// nginx's geo parser reads as a third parameter and rejects the whole config
// ("invalid number of the geo parameters").  That failure mode is as bad as it
// gets -- render succeeds, nginx -t fails afterwards, and until someone
// re-renders, a restart would keep nginx down.  Hit live in production
// (2026-08-13) applying org rules against a Chinese residential botnet.
func geoLine(cidr, value string) string {
	return "    " + cidr + " \"" + value + "\";\n"
}

// ASNRateCIDRs is the geo-block body for a native ASN rate-limit zone.  For every
// network matching a target (exact AS number or org substring) it emits
// "<CIDR> <the network's own AS number>;", so a limit_req_zone keyed on that
// variable counts per AS number -- an org target throttles each of its ASNs
// individually.  The target's Value is ignored (the emitted value is always
// the network's ASN).
//
// This is Phase-3 (native) groundwork: the rate zone rendering / limit_req
// wiring is not built yet, so nothing calls this in production.  Kept pure +
// separate from that high-blast-radius nginx render so it can land + be tested
// on its own.
func ASNRateCIDRs(path string, targets []ASNTarget) (string, error) {
	if path == "" || len(targets) == 0 {
		return "", nil
	}
	nums := map[uint]bool{}
	var orgs []string
	for _, t := range targets {
		if t.ASN != 0 {
			nums[t.ASN] = true
		} else if t.OrgPattern != "" {
			orgs = append(orgs, strings.ToLower(t.OrgPattern))
		}
	}
	if len(nums) == 0 && len(orgs) == 0 {
		return "", nil
	}
	db, err := maxminddb.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer db.Close()
	t := relay.Active()

	var b strings.Builder
	var rec struct {
		ASN uint   `maxminddb:"autonomous_system_number"`
		Org string `maxminddb:"autonomous_system_organization"`
	}
	nets := db.Networks(maxminddb.SkipAliasedNetworks)
	for nets.Next() {
		cidr, err := nets.Network(&rec)
		if err != nil || rec.ASN == 0 {
			continue
		}
		match := nums[rec.ASN]
		if !match && rec.Org != "" && len(orgs) > 0 {
			low := strings.ToLower(rec.Org)
			for _, o := range orgs {
				if strings.Contains(low, o) {
					match = true
					break
				}
			}
		}
		if !match {
			continue
		}
		if _, h, ok := relayOwner(t, cidr); ok && h.Country != "" {
			continue // a relay's addresses are not the network's to throttle
		}
		b.WriteString("    ")
		b.WriteString(cidr.String())
		b.WriteString(" ")
		b.WriteString(strconv.FormatUint(uint64(rec.ASN), 10))
		b.WriteString(";\n")
	}
	if err := nets.Err(); err != nil {
		return b.String(), fmt.Errorf("read %s: %w", path, err)
	}
	if t != nil {
		relayASNLines(&b, db, t, func(asn uint, org string) bool {
			if nums[asn] {
				return true
			}
			low := strings.ToLower(org)
			for _, o := range orgs {
				if org != "" && strings.Contains(low, o) {
					return true
				}
			}
			return false
		})
	}
	return b.String(), nil
}

// ASNCounts walks the ASN mmdb once and returns, per input key, the number of
// distinct AS numbers in the database whose org matches one of the key's
// patterns or whose number is one of the key's own (asnsByKey).  Used by the
// settings UI to show "matches N networks" next to a provider without a
// second walk per provider.
func ASNCounts(path string, orgPatternsByKey map[string][]string, asnsByKey map[string][]uint) (map[string]int, error) {
	if path == "" || (len(orgPatternsByKey) == 0 && len(asnsByKey) == 0) {
		return map[string]int{}, nil
	}
	keysByNum := map[uint][]string{}
	for key, ns := range asnsByKey {
		for _, n := range ns {
			keysByNum[n] = append(keysByNum[n], key)
		}
	}
	// Lower-case patterns once.
	type pk struct {
		key string
		low string
	}
	var pats []pk
	for key, ps := range orgPatternsByKey {
		for _, p := range ps {
			if p != "" {
				pats = append(pats, pk{key, strings.ToLower(p)})
			}
		}
	}
	db, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer db.Close()

	seen := map[string]map[uint]bool{} // key -> set of ASNs
	var rec struct {
		ASN uint   `maxminddb:"autonomous_system_number"`
		Org string `maxminddb:"autonomous_system_organization"`
	}
	nets := db.Networks(maxminddb.SkipAliasedNetworks)
	for nets.Next() {
		if _, err := nets.Network(&rec); err != nil {
			continue
		}
		if rec.ASN == 0 {
			continue
		}
		mark := func(key string) {
			if seen[key] == nil {
				seen[key] = map[uint]bool{}
			}
			seen[key][rec.ASN] = true
		}
		for _, key := range keysByNum[rec.ASN] {
			mark(key)
		}
		if rec.Org == "" {
			continue
		}
		low := strings.ToLower(rec.Org)
		for _, p := range pats {
			if strings.Contains(low, p.low) {
				mark(p.key)
			}
		}
	}
	if err := nets.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	out := make(map[string]int, len(seen))
	for k, set := range seen {
		out[k] = len(set)
	}
	return out, nil
}

// verifyMMDB opens the downloaded file with the same library admin uses and
// runs a known-IP lookup.  Catches truncated / corrupt downloads and
// servers returning HTML pages with .mmdb.gz Content-Type.
func verifyMMDB(path string) error {
	db, err := maxminddb.Open(path)
	if err != nil {
		return fmt.Errorf("not a valid mmdb: %w", err)
	}
	defer db.Close()

	// Sanity lookup against Google DNS (= almost certainly in any IP-geo DB
	// that covers US).  Empty result is acceptable (= a future DB-IP Lite
	// trim could drop coverage); we only fail on parse errors.
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := db.Lookup(net.ParseIP("8.8.8.8"), &rec); err != nil {
		return fmt.Errorf("sample lookup failed: %w", err)
	}
	return nil
}
