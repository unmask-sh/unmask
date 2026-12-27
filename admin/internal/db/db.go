// Package db: SQLite / MariaDB layer with a GORM handle for CRUD.
//
// Hybrid by design: aggregation reads stay raw SQL via the embedded *sql.DB
// (the dashboard queries read more clearly that way), while CRUD increasingly
// goes through GORM models on the Gorm handle (parameterized + type-safe).
// Both share one connection pool -- Gorm.DB() is the embedded *sql.DB.
//
// Pure-Go static binary is preserved: the SQLite driver is glebarez/sqlite
// (modernc-based), NOT the CGO gorm.io/driver/sqlite.
//
// Driver differences:
//   - placeholder: SQLite uses ?, MariaDB also takes ? (database/sql standard),
//     so we use ? for both.
//   - "N minutes ago" SQL fragments differ per driver; generate via NowMinusMinutes().
package db

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	glsqlite "github.com/glebarez/sqlite"
	mysql "github.com/go-sql-driver/mysql"
	gormmysql "gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

type Driver string

const (
	DriverSQLite  Driver = "sqlite"
	DriverMariaDB Driver = "mariadb"
)

type DB struct {
	*sql.DB
	Gorm       *gorm.DB
	Driver     Driver
	SQLitePath string // the database file (SQLite); the write-ahead log sits next to it

	// indexes is the set of index names the database had when it was last
	// looked at (RefreshIndexes); nil until then.  See HasIndex.
	indexes atomic.Pointer[map[string]bool]
	// writesHeld: another process holds SQLite's write lock for a long run --
	// a schema update building an index, a compaction -- one bit per kind of
	// run, so that one ending does not lift the other's hold.  See
	// HoldWrites.
	writesHeld atomic.Uint32
	// unwritten: the writers that keep rows in memory before they write
	// them, as KeepsUnwritten registered them.
	unwrittenMu sync.Mutex
	unwritten   []unwrittenKeeper
}

// SQLite memory sizing.
//
// cache_size and mmap_size are PER CONNECTION, and the pool opens one per CPU
// (up to sqliteMaxConnsCeil) -- so a flat "128MB cache" is really up to
// 8 x 128MB of page cache plus 8 x mmap once the dashboard runs a few queries
// in parallel.  Measured on a multi-GB, multi-million-row event DB with production
// query mix (hunt page, 30-day aggregate, funnel counts) at 8 concurrent
// workers: 128MB cache + 256MB mmap peaked at 3.7GB RSS, while 4MB + 8MB
// peaked at 99MB and finished in the same wall-clock time (71.9s vs 71.6s).
// Page cache barely matters once the range queries ride their index, so the
// large values bought nothing and could OOM a small host outright -- unmask is
// meant to run on a 1GB VPS.
//
// So: derive a budget from the memory this process may actually use (cgroup
// limit under a container / systemd slice, else physical RAM) and split it
// across the pool, instead of handing each connection an unbounded-in-
// aggregate allowance.  The pool itself is CPU-sized (sqliteMaxOpen), which
// also concentrates the budget: fewer CPUs means fewer, fatter connections
// rather than eight thin ones that cannot run in parallel anyway.
//
// The budget below is the page cache's (anonymous, not reclaimable -- the
// part that can OOM a box).  On a 1GB VPS that is 64MB across the pool.
// Memory-mapped reads were sized from the same budget until 2026-10-18 and
// are off since (see the DSN below): the map never covered more than the
// first few dozen megabytes of a database, so it sped up next to nothing.
const (
	sqliteMaxConnsCeil = 8
	sqliteMinConns     = 2
	// Profile divisors: the share of usable memory allowed per knob.
	// Standard is the default; the others move the resource dial, not speed.
	sqliteBudgetDivisor             = 16        // ~6%  (standard)
	sqliteBudgetDivisorConservative = 32        // ~3%  (small VPS)
	sqliteBudgetDivisorGenerous     = 8         // ~12% (large box)
	sqliteBudgetFloor               = 16 << 20  // never go below 16MB per knob, however small the box
	sqliteBudgetCeil                = 192 << 20 // standard profile's cap (also the fallback when memory is unknown)
	// Per-profile caps.  Without these, every profile collapses onto the same
	// ceiling on a large host and the picker becomes meaningless -- the three
	// choices have to differ on big boxes as well as small ones.
	sqliteBudgetCeilConservative = 64 << 20
	sqliteBudgetCeilGenerous     = 512 << 20
	// A hand-pinned custom budget may exceed the automatic ceiling (the operator
	// asked for it), but not without bound -- this caps the damage of a typo.
	sqliteBudgetCustomCeil = 2048 << 20
	// Custom pools may exceed the CPU count (an operator may know their I/O
	// profile), but not absurdly: past this the connections only thin the cache.
	sqliteMaxConnsCustomCeil = 32
)

// budgetDivisorFor maps a profile to its share of usable memory.
func budgetDivisorFor(profile string) int64 {
	switch profile {
	case settings.PerfProfileConservative:
		return sqliteBudgetDivisorConservative
	case settings.PerfProfileGenerous:
		return sqliteBudgetDivisorGenerous
	default:
		return sqliteBudgetDivisor
	}
}

// budgetCeilFor is the profile's upper bound.  Distinct per profile so the
// choices stay distinguishable on a large host, where a single shared ceiling
// would flatten all three into the same number.
func budgetCeilFor(profile string) int64 {
	switch profile {
	case settings.PerfProfileConservative:
		return sqliteBudgetCeilConservative
	case settings.PerfProfileGenerous:
		return sqliteBudgetCeilGenerous
	default:
		return sqliteBudgetCeil
	}
}

// sqliteMaxOpen sizes the read pool to the CPUs this process may actually use.
// WAL lets readers run in parallel, but opening 8 of them on a 1-vCPU VPS buys
// no parallelism (the work is CPU-bound once pages are cached) and costs twice:
// the connections sit idle AND each holds its own slice of the memory budget,
// thinning the per-connection page cache by the same factor.  Sizing to the CPU
// count keeps the budget concentrated where it helps -- a 1-vCPU box gets 2 fat
// connections instead of 8 thin ones.  GOMAXPROCS (not NumCPU) so a container
// CPU limit is respected.
func sqliteMaxOpen() int { return sqliteMaxOpenFor(settings.DB{}) }

// MariaDB's pool and its network limits.  The pool is the daemon's share of
// the server's connections (its default max_connections is in the
// hundreds): the event flusher, the hourly rollups and the prune hold one
// each, the dashboard fans a page out over up to six, and the rest is for
// the request path.  The CPU count this process runs on, which sizes the
// SQLite pool, says nothing about a server on another host.
const (
	mariadbMaxOpen           = 16
	mariadbMaxOpenCustomCeil = 64
	mariadbDialTimeout       = 10 * time.Second
	mariadbWriteTimeout      = 30 * time.Second
	mariadbPingTimeout       = 15 * time.Second
)

// maxOpenFor sizes the connection pool for the driver: the CPU-derived
// SQLite pool, or MariaDB's server-sized one, each under the operator's
// custom db.max_conns when the custom profile sets it.
func maxOpenFor(driver Driver, s settings.DB) int {
	if driver != DriverMariaDB {
		return sqliteMaxOpenFor(s)
	}
	if s.ResolvedPerfProfile() == settings.PerfProfileCustom && s.MaxConns > 0 {
		return min(s.MaxConns, mariadbMaxOpenCustomCeil)
	}
	return mariadbMaxOpen
}

// sqliteMaxOpenFor is sqliteMaxOpen with the operator's custom override applied.
func sqliteMaxOpenFor(s settings.DB) int {
	if s.ResolvedPerfProfile() == settings.PerfProfileCustom && s.MaxConns > 0 {
		n := s.MaxConns
		if n < 1 {
			n = 1
		}
		if n > sqliteMaxConnsCustomCeil {
			n = sqliteMaxConnsCustomCeil
		}
		return n
	}
	n := runtime.GOMAXPROCS(0)
	if n < sqliteMinConns {
		n = sqliteMinConns
	}
	if n > sqliteMaxConnsCeil {
		n = sqliteMaxConnsCeil
	}
	return n
}

// memLimitBytes reports how much memory this process may actually use: the
// cgroup limit when running under one (container / k8s / systemd MemoryMax),
// else the machine's physical RAM.  0 when nothing can be determined, which
// makes the caller fall back to the ceiling.
func memLimitBytes() int64 {
	v, _ := memLimitDetail()
	return v
}

// memLimitDetail is memLimitBytes plus whether the value came from a cgroup
// limit (container / systemd slice) rather than the machine's total RAM.
//
// Three sources, in order of specificity.  The last one exists because /proc
// may not be there to read: unmask's own unit ships hardened, and systemd's
// ProcSubset=pid leaves only the PID directories in /proc -- /proc/meminfo
// disappears entirely, which silently turned the detected limit into "unknown".
func memLimitDetail() (int64, bool) {
	if v := cgroupLimit(); v > 0 {
		return v, true
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(line, "MemTotal:") {
				continue
			}
			if f := strings.Fields(line); len(f) >= 2 {
				if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil && kb > 0 {
					return kb * 1024, false
				}
			}
		}
	}
	// sysinfo(2) needs no filesystem at all, so it survives a /proc that has
	// been pared down (and an empty ProtectSystem sandbox).
	var si syscall.Sysinfo_t
	if err := syscall.Sysinfo(&si); err == nil && si.Totalram > 0 {
		unit := int64(si.Unit)
		if unit <= 0 {
			unit = 1 // pre-2.3.23 kernels report bytes with a zero unit
		}
		return int64(si.Totalram) * unit, false
	}
	return 0, false
}

// cgroupLimit returns the memory limit of the cgroup this process belongs to,
// or 0 when there is none.  Both layouts are checked:
//
//   - "/sys/fs/cgroup/memory.max" -- inside a container, the namespace root IS
//     this process's cgroup, so the limit sits right there;
//   - "/sys/fs/cgroup/<own path>/memory.max" -- on a host, the root cgroup has
//     no memory.max at all and the limit (systemd MemoryMax=) lives under the
//     service's own path, e.g. /system.slice/unmask.service.
//
// Reading only the first is why a systemd MemoryMax= went unnoticed.
func cgroupLimit() int64 {
	paths := []string{"/sys/fs/cgroup/memory.max"}
	// /proc/self survives ProcSubset=pid (it is a PID directory), so the own-path
	// lookup keeps working where /proc/meminfo does not.
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			rel, ok := strings.CutPrefix(strings.TrimSpace(line), "0::")
			if !ok || rel == "" || rel == "/" {
				continue
			}
			paths = append(paths, filepath.Join("/sys/fs/cgroup", rel, "memory.max"))
		}
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		// "max" = no limit; fall through to the next source rather than
		// reporting the machine as unbounded-but-known.
		if v := strings.TrimSpace(string(b)); v != "max" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				return n
			}
		}
	}
	// cgroup v1: an "unlimited" limit is a huge sentinel (PAGE_COUNTER_MAX),
	// so ignore anything absurd rather than trusting it as a real limit.
	if b, err := os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && v > 0 && v < (1<<52) {
			return v
		}
	}
	return 0
}

// sqlitePerConnBytes is the per-connection page-cache / mmap allowance: the
// budget split across the CPU-sized pool.  overrideMB (settings
// sqlite_cache_mb, 0 = automatic) pins the pool-wide budget, for operators who
// know their box better than this heuristic does.
func sqlitePerConnBytes(overrideMB int) int64 {
	return sqlitePerConnBytesFor(settings.DB{PerfProfile: settings.PerfProfileCustom, SQLiteCacheMB: overrideMB})
}

// CheckSQLitePath refuses a db.sqlite_path the driver would read as more
// than the name of a file.  The path goes into the connection string ahead
// of the daemon's own parameters (open, below), and the driver takes the
// first '?' as where parameters begin: a path that carried one chose its own
// -- another VFS, pragmas of its choosing -- and pushed the daemon's out of
// the way.  A "file:" URI goes further still (mode, immutable, a shared
// cache).  Neither is a way anybody names a database file; both are what a
// form field that takes a path would be given.  The setup wizard's field is
// such a one, and so is config.yml.
func CheckSQLitePath(p string) error {
	if strings.ContainsRune(p, '?') {
		return fmt.Errorf("db.sqlite_path %q: a '?' in the path is where the driver starts reading connection parameters; name the file alone", p)
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(p)), "file:") {
		return fmt.Errorf("db.sqlite_path %q: write the path of the file, not a file: URI", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("db.sqlite_path %q: the path carries a control character", p)
		}
	}
	return nil
}

// mariaDBConfig is the driver configuration for the MariaDB section.
func mariaDBConfig(s settings.DB) (*mysql.Config, error) {
	cfg := mysql.NewConfig()
	cfg.User = s.MariaDB.User
	cfg.Passwd = s.MariaDB.Password
	cfg.Net = "tcp"
	cfg.Addr = fmt.Sprintf("%s:%d", s.MariaDB.Host, s.MariaDB.Port)
	cfg.DBName = s.MariaDB.Database
	cfg.ParseTime = true
	// Force everything timestamp-related to UTC: the driver-side parse
	// location AND the session time_zone.  With this, NOW() / CURRENT_TIMESTAMP
	// / DATE(col) / DATE_FORMAT(col,…) / DATE_SUB(NOW(),…) all evaluate in
	// UTC, matching SQLite's UTC-by-default behaviour.  The application
	// (= dashboard.Daily*) then converts UTC unix sec to the operator's
	// cookie TZ on read, so the storage is timezone-agnostic.
	cfg.Loc = time.UTC
	cfg.Params = map[string]string{
		"charset":   "utf8mb4",
		"time_zone": "'+00:00'",
	}
	// A server that does not answer the connect is given up on in
	// seconds, not the operating system's minutes: without it the
	// daemon's start hung on an unreachable address until the TCP
	// timeout, and every pool connection after it did the same.  Writes
	// are bounded too (a statement's bytes are small).  Reads are not:
	// an index build in `unmask migrate` can keep the socket silent for
	// longer than any fixed limit, and the daemon's queries carry their
	// own deadlines, which the driver honours and mariadb_ctx.go passes on
	// to the server; a peer that dies mid-query is caught by TCP
	// keep-alive.
	cfg.Timeout = mariadbDialTimeout
	cfg.WriteTimeout = mariadbWriteTimeout
	if err := applyMySQLTLS(cfg, s.MySQLTLS, s.MariaDB.Host); err != nil {
		return nil, err
	}
	return cfg, nil
}

// mysqlCAConfigName is the name the CA-file TLS configuration is registered
// under with the driver (db.mysql_tls naming a file).
const mysqlCAConfigName = "unmask-ca"

// What db.mysql_tls asks for (MySQLTLSKind).  The three driver words are the
// driver's own spellings.
const (
	MySQLTLSNone       = ""            // a plain connection
	MySQLTLSVerified   = "true"        // TLS, the server checked against the system's roots
	MySQLTLSSkipVerify = "skip-verify" // TLS, the server's certificate not checked
	MySQLTLSPreferred  = "preferred"   // TLS when the server offers it
	MySQLTLSCAFile     = "ca-file"     // TLS, the server checked against the CA in the named file
)

// MySQLTLSKind reads db.mysql_tls as the connection does: one reading for
// the open (applyMySQLTLS) and for whoever describes it (unmask doctor).
func MySQLTLSKind(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "false", "off", "no", "0":
		return MySQLTLSNone
	case "true", "on", "yes", "1":
		return MySQLTLSVerified
	case "skip-verify":
		return MySQLTLSSkipVerify
	case "preferred":
		return MySQLTLSPreferred
	}
	return MySQLTLSCAFile
}

// applyMySQLTLS sets the connection's TLS from db.mysql_tls (settings.DB):
// "" for none, the driver's own words -- true, skip-verify, preferred --
// as they are, and a path as the CA bundle the server's certificate is
// verified against, with the server's name checked against host.  A file
// that cannot be read or holds no certificate is an error here, at the
// open, not a plain connection made by mistake.
func applyMySQLTLS(cfg *mysql.Config, mode, host string) error {
	mode = strings.TrimSpace(mode)
	switch kind := MySQLTLSKind(mode); kind {
	case MySQLTLSNone:
		return nil
	case MySQLTLSVerified, MySQLTLSSkipVerify, MySQLTLSPreferred:
		cfg.TLSConfig = kind
		return nil
	}
	pem, err := os.ReadFile(mode)
	if err != nil {
		return fmt.Errorf("db.mysql_tls: %w (write true, skip-verify, preferred, or the path of the CA's PEM file)", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("db.mysql_tls: %s holds no certificate in PEM form", mode)
	}
	tc := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if h := strings.TrimSpace(host); h != "" {
		tc.ServerName = h
	}
	if err := mysql.RegisterTLSConfig(mysqlCAConfigName, tc); err != nil {
		return fmt.Errorf("db.mysql_tls: %w", err)
	}
	cfg.TLSConfig = mysqlCAConfigName
	return nil
}

// sqlitePerConnBytesFor resolves the per-connection allowance for a config.
func sqlitePerConnBytesFor(s settings.DB) int64 {
	profile := s.ResolvedPerfProfile()
	var budget int64
	if profile == settings.PerfProfileCustom && s.SQLiteCacheMB > 0 {
		budget = min(int64(s.SQLiteCacheMB)<<20, sqliteBudgetCustomCeil)
	} else {
		ceil := budgetCeilFor(profile)
		if limit := memLimitBytes(); limit > 0 {
			budget = limit / budgetDivisorFor(profile)
		} else {
			budget = ceil // unknown box: the profile ceiling is already modest
		}
		budget = min(max(budget, sqliteBudgetFloor), ceil)
	}
	per := budget / int64(sqliteMaxOpenFor(s))
	if per < 1<<20 { // keep at least 1MB/conn so tiny boxes still cache something
		per = 1 << 20
	}
	return per
}

// SQLiteMemPlan describes the sizing this process resolved, for the admin UI
// and doctor: operators cannot reason about "is this too much memory" without
// seeing the numbers their own box produced, and the numbers differ per box.
type SQLiteMemPlan struct {
	Conns      int   // pooled connections actually used (custom override or CPU-derived)
	CPUs       int   // CPUs the automatic sizing derives from
	AutoConns  int   // the pool that sizing comes to: Conns without a custom override
	PerConn    int64 // page cache allowance, per connection, in bytes
	TotalCache int64 // PerConn * Conns -- anonymous memory (OOM-relevant)
	TotalMmap  int64 // 0: memory-mapped reads are off since 2026-10-18 (the DSN says why)
	Automatic  bool  // false when pinned via db.sqlite_cache_mb
	// SharePercent is the profile's share of usable memory (the setting's real
	// content -- the byte figures are just what that share works out to here).
	SharePercent int
	// Capped is true when the share hit the profile's ceiling, so the bytes
	// below are the cap rather than the percentage.  Saying so keeps the UI
	// honest on a large host, where every share would otherwise look wrong.
	Capped     bool
	MemLimit   int64 // the memory limit the budget was derived from (0 = unknown)
	FromCgroup bool  // MemLimit came from a cgroup limit rather than total RAM
}

// SQLiteMemPlanFor resolves the plan without opening a database.
func SQLiteMemPlanFor(s settings.DB) SQLiteMemPlan {
	per := sqlitePerConnBytesFor(s)
	conns := sqliteMaxOpenFor(s)
	auto := s
	auto.MaxConns = 0
	limit, fromCgroup := memLimitDetail()
	profile := s.ResolvedPerfProfile()
	share, capped := 0, false
	if profile != settings.PerfProfileCustom {
		div := budgetDivisorFor(profile)
		share = int(100 / div)
		if limit > 0 {
			capped = limit/div > budgetCeilFor(profile)
		}
	}
	return SQLiteMemPlan{
		SharePercent: share,
		Capped:       capped,
		Conns:        conns,
		CPUs:         runtime.GOMAXPROCS(0),
		AutoConns:    sqliteMaxOpenFor(auto),
		PerConn:      per,
		TotalCache:   per * int64(conns),
		TotalMmap:    0,
		Automatic:    s.ResolvedPerfProfile() != settings.PerfProfileCustom,
		MemLimit:     limit,
		FromCgroup:   fromCgroup,
	}
}

// Open returns a configured *DB. SQLite path's parent directory is created if
// missing (so first-run "just works").
func Open(s settings.DB) (*DB, error) { return open(s, false) }

// OpenMaintenance opens the configured database for an offline maintenance
// command (`unmask db-prune`): one connection, and SQLite's temporary storage
// on disk next to the database file instead of in memory.  The daemon keeps
// temp_store=MEMORY -- its sorts are dashboard-sized -- but VACUUM builds its
// whole copy of the database in the temp store, and a CREATE INDEX or an
// ORDER BY over millions of rows sorts there too: in memory that is the size
// of the result (measured 2026-09-09 with this driver: a 300 MB result peaked
// at 760 MB RSS in memory, 267 MB on disk), which on a multi-gigabyte events
// table is an out-of-memory kill.  The directory is the database's own, not
// /tmp: it is the one place known to have room for a copy of the database,
// and a small tmpfs /tmp would not.  A single connection so the per-connection
// pragmas are the connection's for the whole run.
func OpenMaintenance(s settings.DB) (*DB, error) { return open(s, true) }

func open(s settings.DB, maintenance bool) (*DB, error) {
	var (
		dialector gorm.Dialector
		driver    Driver
		maxIdle   = 4
		maxLife   = time.Hour
	)

	switch s.Driver {
	case "", string(DriverSQLite):
		if err := CheckSQLitePath(s.SQLitePath); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(s.SQLitePath), 0o755); err != nil {
			return nil, fmt.Errorf("mkdir sqlite parent: %w", err)
		}
		// _pragma=... = WAL + busy timeout.  Prevents challenge-write vs dashboard-read contention.
		//
		// cache_size / mmap_size are per connection and the pool holds up to
		// sqliteMaxOpenConns, so both are sized from a pool-wide budget (see
		// sqlitePerConnBytes) rather than fixed per-connection constants that
		// multiply into gigabytes on a busy dashboard.
		perConn := sqlitePerConnBytesFor(s)
		tempStore := "&_pragma=temp_store(MEMORY)" // keep temp tables in memory
		if maintenance {
			// The temp store on disk, in the database's directory (a quote
			// in the path is doubled, SQL-string style; the driver runs the
			// pragma as given after URL decoding).  See OpenMaintenance.
			dir := strings.ReplaceAll(filepath.Dir(s.SQLitePath), "'", "''")
			tempStore = "&_pragma=temp_store(FILE)" +
				"&_pragma=" + url.QueryEscape("temp_store_directory('"+dir+"')")
		}
		dsn := s.SQLitePath +
			"?_pragma=journal_mode(WAL)" +
			"&_pragma=synchronous(NORMAL)" +
			fmt.Sprintf("&_pragma=busy_timeout(%d)", sqliteBusyTimeout.Milliseconds()) +
			// negative cache_size = KiB of page cache (positive would be a page count)
			fmt.Sprintf("&_pragma=cache_size(-%d)", perConn/1024) +
			tempStore +
			// No memory-mapped reads.  The map covered only the first
			// perConn bytes of a database that is gigabytes on the installs
			// where reads are slow, so it sped up next to nothing, while
			// every read transaction that found the WAL changed dropped and
			// re-made the mapping; the page cache above is the cache that
			// matters.  A daemon died in the library's memory handling on
			// 2026-10-18, with the mapping's addresses in the wreckage, and
			// the map is the one piece of that machinery nothing needs.
			"&_pragma=mmap_size(0)" +
			// The WAL file is a high-water mark: a checkpoint recycles its
			// pages but never shrinks the file, so one mass delete leaves
			// gigabytes behind for good (10.7 GB measured on 2026-09-08).
			// With a size limit, the checkpoint that resets the WAL also
			// truncates the file to it.
			"&_pragma=journal_size_limit(67108864)"
		// Opened by this package's driver name: the library's driver with
		// every query watched to its last row (sqlite_ctx.go).
		dialector = &glsqlite.Dialector{DriverName: sqliteDriverName, DSN: dsn}
		driver = DriverSQLite

	case string(DriverMariaDB):
		cfg, err := mariaDBConfig(s)
		if err != nil {
			return nil, err
		}
		pool, dsn, err := openMariaDB(cfg)
		if err != nil {
			return nil, err
		}
		dialector = gormmysql.New(gormmysql.Config{Conn: pool, DSN: dsn})
		driver = DriverMariaDB
		maxIdle = 2
		maxLife = 30 * time.Minute

	default:
		return nil, errors.New("unknown db driver: " + s.Driver)
	}

	gdb, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, err
	}
	conn, err := gdb.DB()
	if err != nil {
		return nil, err
	}
	// WAL mode allows multiple parallel readers; writes are serial (SQLite).
	// Parallelising reads keeps the dashboard from contending with event
	// writes and hitting the busy timeout.  MariaDB's pool is sized for a
	// server, not for the CPUs of this process (maxOpenFor).
	conn.SetMaxOpenConns(maxOpenFor(driver, s))
	conn.SetMaxIdleConns(maxIdle)
	conn.SetConnMaxLifetime(maxLife)
	if maintenance {
		conn.SetMaxOpenConns(1)
		conn.SetMaxIdleConns(1)
		conn.SetConnMaxLifetime(0)
	}
	// The first connection.  Bounded for MariaDB (the dial is, above, but a
	// server that accepts and then says nothing is not); not for SQLite,
	// whose open replays a write-ahead log left behind, which takes minutes
	// for every few gigabytes and must not be cut short.
	pingCtx, cancelPing := context.Background(), func() {}
	if driver == DriverMariaDB {
		pingCtx, cancelPing = context.WithTimeout(pingCtx, mariadbPingTimeout)
	}
	err = conn.PingContext(pingCtx)
	cancelPing()
	if err != nil {
		conn.Close()
		return nil, err
	}
	out := &DB{DB: conn, Gorm: gdb, Driver: driver}
	if driver == DriverSQLite {
		out.SQLitePath = s.SQLitePath
		tightenSQLiteModes(s.SQLitePath)
	}
	out.guardWrites()
	// Which indexes exist, for the hints (HasIndex).  Best effort: a failure
	// leaves the set unread, and HasIndex looks again on first use.
	ictx, icancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = out.RefreshIndexes(ictx)
	icancel()
	return out, nil
}

// NowMinusMinutes returns a SQL fragment representing "now - n minutes" for
// the active driver.  Use it inline (= cannot be parameterised client-side).
func (d *DB) NowMinusMinutes(n int) string {
	if d.Driver == DriverSQLite {
		return fmt.Sprintf("datetime('now', '-%d minutes')", n)
	}
	return fmt.Sprintf("DATE_SUB(NOW(), INTERVAL %d MINUTE)", n)
}

// RefreshIndexes re-reads which indexes the database has.  Called when the
// database is opened, after every migration pass, and by the daemon when a
// schema update it did not run itself (`unmask migrate` from a shell) ends.
func (d *DB) RefreshIndexes(ctx context.Context) error {
	if d == nil || d.DB == nil {
		return errors.New("refresh indexes: no connection")
	}
	q := `SELECT name FROM sqlite_master WHERE type = 'index'`
	if d.Driver == DriverMariaDB {
		q = `SELECT DISTINCT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE()`
	}
	rows, err := d.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	set := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		set[name] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	d.indexes.Store(&set)
	return nil
}

// HasIndex reports whether the database had the named index when it was last
// looked at.
//
// It exists for INDEXED BY.  SQLite refuses a statement that names an index
// which is not there, so a hint written unconditionally turns "this read is
// slower without the index" into "this read fails" -- and an index can be
// legitimately absent: a deferrable migration the operator has not applied
// yet (see migrator.go).  Every hint below asks first; a read without its hint
// is planned from whatever indexes exist, slower and just as correct.
//
// Unknown (never looked at, or the look failed) reads as absent: the safe
// direction is the unhinted query.
func (d *DB) HasIndex(name string) bool {
	if d == nil {
		return false
	}
	set := d.indexes.Load()
	if set == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := d.RefreshIndexes(ctx); err != nil {
			return false
		}
		set = d.indexes.Load()
	}
	return set != nil && (*set)[name]
}

// indexHint is the INDEXED BY clause for an index, or "" on a driver that
// takes none or a database that does not have the index.
func (d *DB) indexHint(name string) string {
	if d.Driver != DriverSQLite || !d.HasIndex(name) {
		return ""
	}
	return " INDEXED BY " + name
}

// HoldWrites marks the database as write-locked by another process for a
// long run (true), or releases the mark (false).
//
// SQLite has one writer.  While a schema update builds an index it holds the
// write lock for the whole build -- minutes on a large table -- and every
// other write waits out the busy timeout and then fails.  Readers are not
// affected.  The daemon sets this while such a run is going so that its
// writers can do better than wait and fail: the event and access-log flushers
// keep what they have and write it afterwards, the periodic jobs skip their
// turn, and the admin UI says why a save cannot happen now.
//
// MariaDB builds indexes online and never sets it.
//
// A compaction holds the write lock the same way (vacuum.go), and has its
// own mark: HoldWritesForVacuum.
func (d *DB) HoldWrites(held bool) { d.holdWritesBit(holdSchemaUpdate, held) }

// HoldWritesForVacuum is HoldWrites for a compaction run.
func (d *DB) HoldWritesForVacuum(held bool) { d.holdWritesBit(holdVacuum, held) }

// The kinds of run that hold the writes.
const (
	holdSchemaUpdate uint32 = 1 << iota
	holdVacuum
)

func (d *DB) holdWritesBit(bit uint32, held bool) {
	if d == nil {
		return
	}
	if held {
		d.writesHeld.Or(bit)
	} else {
		d.writesHeld.And(^bit)
	}
}

// WritesHeld reports whether HoldWrites or HoldWritesForVacuum is in effect.
func (d *DB) WritesHeld() bool { return d != nil && d.writesHeld.Load() != 0 }

// WritesHeldForVacuum reports whether the hold is a compaction's -- for the
// words a refused change is answered with.
func (d *DB) WritesHeldForVacuum() bool { return d != nil && d.writesHeld.Load()&holdVacuum != 0 }

// guardWrites makes a write through gorm fail at once with ErrWritesHeld
// while HoldWrites is in effect, instead of waiting out the busy timeout
// against the lock another process holds and failing then.  The writers that
// can keep their rows for later (the events, the audit log, the bans) check
// WritesHeld before they get here; this is for every other write -- a change
// no page expected while the lock was held -- which fails fast and says why.
// Reads are not touched.  Raw statements through database/sql are not
// covered: the daemon's own are behind WritesHeld checks of their own.
// Registered ahead of gorm's transaction, so nothing reaches the database.
//
// A statement made with Set(unguardedKey, true) is let through: the record a
// run keeps about itself (SaveMaintState), which in the daemon the run's own
// process writes, never meeting the flag, and which the daemon's tests write
// on its handle to stand in for that process.
func (d *DB) guardWrites() {
	refuse := func(tx *gorm.DB) {
		if !d.WritesHeld() {
			return
		}
		if v, ok := tx.Get(unguardedKey); ok && v == true {
			return
		}
		_ = tx.AddError(ErrWritesHeld)
	}
	cb := d.Gorm.Callback()
	_ = cb.Create().Before("gorm:begin_transaction").Register("unmask:writes_held", refuse)
	_ = cb.Update().Before("gorm:begin_transaction").Register("unmask:writes_held", refuse)
	_ = cb.Delete().Before("gorm:begin_transaction").Register("unmask:writes_held", refuse)
	_ = cb.Raw().Before("gorm:raw").Register("unmask:writes_held", refuse)
}

// unguardedKey marks a gorm statement guardWrites lets through while writes
// are held (see there).
const unguardedKey = "unmask:unguarded"

// ErrWritesHeld is what a write that checks WritesHeld returns instead of
// waiting for the lock.
var ErrWritesHeld = errors.New("the database's writes are held (a schema update or a compaction holds the write lock); try again when it has finished")

// IsTransientWriteErr: a write that failed only because the lock was someone
// else's -- refused as held (ErrWritesHeld), the SQLite busy timeout run out,
// InnoDB's lock wait given up.  Worth keeping the row for a later try; any
// other error is about the row itself.
func IsTransientWriteErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrWritesHeld) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "database is locked") || strings.Contains(s, "SQLITE_BUSY") ||
		strings.Contains(s, "Lock wait timeout") || strings.Contains(s, "Deadlock found")
}

// IsMissingTable: the schema lacks a table (SQLite "no such table", MariaDB
// error 1146), as opposed to a table that is there and did not answer.
func IsMissingTable(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such table") || strings.Contains(msg, "error 1146") || strings.Contains(msg, "doesn't exist")
}

// ErrNoDatabase is what a write on the visitor's path returns on a daemon
// that runs without its database: the start could not open it and the
// daemon waits for it (cmd/unmask db_wait.go), or the install has not been
// set up yet.  The challenge is served either way; what would have been
// recorded is not.
var ErrNoDatabase = errors.New("no database")

// EventJA4IndexHint pins the fingerprint index for a read keyed on ja4 and a
// phase over a date window (who completed the challenge with this
// fingerprint).  Without it SQLite has no statistics to prefer it over the
// date index, and the date index means walking the whole retention window --
// migration 0032 exists for this read.  "" while that migration is waiting
// for the operator: the read then walks the date index, as it did before.
func (d *DB) EventJA4IndexHint() string { return d.indexHint("idx_unmask_event_ja4_phase") }

// EventIPIndexHint pins the address index for a one-address read of
// unmask_event (ip_address = ? AND date_created > ?): without planner
// statistics SQLite may walk the date index instead.
func (d *DB) EventIPIndexHint() string { return d.indexHint("idx_unmask_event_ip_date") }

// JSONExtract returns a SQL fragment reading one path of a JSON column as
// text for the active driver: SQLite's json_extract yields the bare value,
// MariaDB's JSON_EXTRACT a quoted one that JSON_UNQUOTE strips.  col and
// path are literals from the calling code (such as "$.chmode"), never
// operator input.
func (d *DB) JSONExtract(col, path string) string {
	if d.Driver == DriverSQLite {
		return fmt.Sprintf("json_extract(%s, '%s')", col, path)
	}
	return fmt.Sprintf("JSON_UNQUOTE(JSON_EXTRACT(%s, '%s'))", col, path)
}

// RefreshPlannerStats rebuilds the query planner's index statistics.
//
// SQLite ships NO statistics until ANALYZE runs, and a fresh unmask database
// never runs it.  With no sqlite_stat1 the planner cannot estimate how selective
// `date_created > ?` is, so for a GROUP BY / DISTINCT on a column that has a
// composite (col, date_created) index -- ja4_verdict, site, host, phase -- it
// prefers scanning that whole covering index (avoiding a temp b-tree) over
// seeking the date range.  The query then costs O(all events) rather than
// O(events in the window), which is why the stats and bot-hunt pages get slower
// as events accumulate rather than staying flat.  A sampled ANALYZE flips those
// plans (measured: DISTINCT host 0.22s -> 0.002s, verdict distribution 0.72s ->
// 0.10s on a 1M-row table).
//
// Most reads of the pages name their index since (EventDateIndexHint,
// CardIndexHint).  What the statistics still decide is the way of a view
// narrowed down to one site: without them it goes by phase and date, over the
// events of every site (300 sites, 200,000 events: 56 ms where the site's own
// index takes 1).  PlannerStatsWanted tells when they are to be taken.
//
// THIS IS A MAINTENANCE OPERATION, NOT A BACKGROUND TASK.  ANALYZE holds a write
// transaction for its whole run, and its run is proportional to the size of the
// indexes: `PRAGMA analysis_limit` only lets it skip runs of DUPLICATE keys, and
// every unmask_event index carries date_created, so they are all near-unique and
// nothing gets skipped.  Measured on a multi-GB production database (millions of
// events, ~1GB of event indexes): 60-70s, during which every event insert failed with
// SQLITE_BUSY and the challenge beacon's writes took 5s.  On a freshly installed
// database it is instant.  Call it from `unmask db-analyze` or from migrate (the
// service is stopped there) -- never from serve.
//
// analysis_limit is still worth setting: it bounds the per-key sampling and is a
// per-connection setting, so it must run on the SAME connection as ANALYZE --
// hence the explicit Conn.  `PRAGMA optimize` would be lighter, but it only
// considers tables the current connection has already queried, which on a freshly
// checked-out pool connection is none: it would silently do nothing.
//
// MariaDB is a no-op (InnoDB maintains live index statistics itself, and
// estimates the range correctly).
func (d *DB) RefreshPlannerStats(ctx context.Context) error {
	if d.Driver != DriverSQLite {
		return nil
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA analysis_limit=400`); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `ANALYZE`)
	return err
}

// PlannerStatsFrom is the number of events from which the statistics are worth
// taking.  With fewer, a read that goes the long way is over in less than a
// tenth of a second.  A variable so a test can lower it.
var PlannerStatsFrom int64 = 100_000

// plannerStatsTaken is the number of events the statistics were taken of, 0
// when there are none.  Those of a database with no event yet are none either:
// ANALYZE writes a row for each partial index then, which says that it is
// empty, and nothing of the rest.
func (d *DB) plannerStatsTaken(ctx context.Context) (int64, error) {
	var n int64
	// The first number of a row is how many entries the index has.
	err := d.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(CAST(stat AS INTEGER)), 0) FROM sqlite_stat1 WHERE tbl = 'unmask_event'`).Scan(&n)
	if IsMissingTable(err) {
		return 0, nil // nothing has analysed this database
	}
	return n, err
}

// HasPlannerStats reports whether the query planner has statistics of the
// events.  MariaDB always reports true: InnoDB maintains its own.
func (d *DB) HasPlannerStats(ctx context.Context) (bool, error) {
	if d.Driver != DriverSQLite {
		return true, nil
	}
	n, err := d.plannerStatsTaken(ctx)
	return n > 0, err
}

// PlannerStatsWanted reports whether the statistics are to be taken, or taken
// again: there are PlannerStatsFrom events or more, and no statistics, or some
// that were taken of fewer than a tenth of that.  taken is of how many.
//
// The planner takes old statistics at their word.  Those of a database that
// was analysed on the day it was installed, as doctor used to advise, say that
// there is one site and that reading the whole table is as good as a seek.  The
// list of the latest CAPTCHA passes went through the whole date index from
// then on (0.5 ms became 130 at 200,000 events), and the hourly clean-up goes
// through a whole table for every chunk it deletes, holding the write lock.
func (d *DB) PlannerStatsWanted(ctx context.Context) (wanted bool, taken int64, err error) {
	if d.Driver != DriverSQLite {
		return false, 0, nil
	}
	taken, err = d.plannerStatsTaken(ctx)
	if err != nil || taken >= PlannerStatsFrom/10 {
		return false, taken, err
	}
	few, err := d.FewEvents(ctx)
	return err == nil && !few, taken, err
}

// FewEvents reports whether there are fewer than PlannerStatsFrom events.  They
// are counted, up to that number.  The two ends of the id range are nearer at
// hand, but one old row that the retention left there makes a small table look
// large for good.
func (d *DB) FewEvents(ctx context.Context) (bool, error) {
	var n int64
	err := d.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM (SELECT 1 FROM unmask_event LIMIT ?) e`, PlannerStatsFrom).Scan(&n)
	if IsMissingTable(err) {
		return true, nil // no schema yet
	}
	return n < PlannerStatsFrom, err
}

// EventDateIndexHint returns the driver's hint that pins an unmask_event query
// to the date_created index, or "" when the driver needs none -- or when the
// query has no date window to pin it by.
//
// RefreshPlannerStats fixes the bad plan for low-cardinality GROUP BY columns
// (the planner can skip-scan them once it has statistics), but NOT for
// ip_address: with roughly one distinct IP per three rows a skip-scan is
// worthless, so even a fully analysed SQLite keeps scanning the whole
// (ip_address, date_created) covering index.  Measured on a multi-million-row
// production database: `GROUP BY ip_address` over a 1-hour window took 1.4s warm /
// 10.3s cold and did NOT get faster with a narrower window -- pinned to the date
// index it is 0.005s.
//
// window is the query's date_created predicate, or "" when it has none.  It is
// a parameter rather than a caller-side precondition because INDEXED BY makes
// SQLite reject a plan that cannot use the named index: a caller that pins an
// unwindowed query gets a hard error, so the guard belongs where it cannot be
// forgotten.  MariaDB names its indexes differently (idx_date) and its
// optimizer estimates the range from live InnoDB statistics, so it is
// deliberately left unhinted.
//
// The index named is the date cover index where the database has it
// (migration 0038), the plain date index where that migration waits for the
// operator: both lead with date_created, so the plan is the same.
func (d *DB) EventDateIndexHint(window string) string {
	if window == "" {
		return ""
	}
	if h := d.indexHint(IdxEventDateCover); h != "" {
		return h
	}
	return d.indexHint("idx_unmask_event_date")
}

// IdxEventDateCover is the event table's date index with the columns reads of
// a window take beside the time -- address, phase, flags, verdict (migration
// 0038, which drops the plain idx_unmask_event_date it replaces).
const IdxEventDateCover = "idx_unmask_event_date_cover"

// EventDateCoverHint pins a read of a window to the date cover index, or ""
// when the database does not have it yet.  For a read that is better left to
// the planner without it: one that also seeks by address, where a pin to the
// plain date index would trade those seeks for a table read of every event in
// the window.
func (d *DB) EventDateCoverHint() string { return d.indexHint(IdxEventDateCover) }

// The stats page's card indexes (migration 0037): partial indexes, each over
// one card family's rows of the event table, carrying the columns those cards
// read.  A large install may hold them unbuilt (a deferred schema update the
// operator has not applied); the hint is then "" and the cards read the table
// as before.  IdxEventCommunityBans (0039) is the Community Bans tab's, of the
// same kind: the serve events the shared feed sent to a challenge, by time and
// address.
const (
	IdxEventReload        = "idx_unmask_event_reload"
	IdxEventVerifyNG      = "idx_unmask_event_verify_ng"
	IdxEventCaptchaPass   = "idx_unmask_event_captcha_pass"
	IdxEventRebind        = "idx_unmask_event_rebind"
	IdxEventRateLimited   = "idx_unmask_event_rate_limited"
	IdxEventCommunityBans = "idx_unmask_event_community_bans"
)

// CardIndexHint is the INDEXED BY clause for one of the card indexes, or ""
// where the driver takes none or the index is not built.  The query has to
// carry the index's WHERE terms: SQLite uses a partial index only for a query
// that names them, and rejects a pinned one it cannot use.
func (d *DB) CardIndexHint(name string) string {
	return d.indexHint(name)
}

// AIPageIndexHint pins the read of what AI crawlers read to its table's index
// by site (migration 0057): the read takes the rows in that index's order, and
// left to itself the planner takes them by day and sorts them.
func (d *DB) AIPageIndexHint() string { return d.indexHint("idx_ai_page_site_day") }

// PayloadReadable is the payload test in the WHERE of every card index that
// reads the payload: a row whose payload is not JSON stays out of the index,
// where json_extract would otherwise fail its write.  The writer only ever
// stores JSON or NULL; a database carried over from older releases may hold
// rows from before it did.
const PayloadReadable = "(payload_json IS NULL OR json_valid(payload_json))"

// CardPayloadTerm is the AND-term a query over a payload-reading card index
// adds: PayloadReadable on SQLite, nothing elsewhere.  Without the index it
// only drops rows the query's json_extract would have failed on.
func (d *DB) CardPayloadTerm() string {
	if d.Driver != DriverSQLite {
		return ""
	}
	return " AND " + PayloadReadable
}

// SQLiteSpace is what the database file holds: its size on disk, and the
// bytes actually in use (pages not on the free list) -- the amount a VACUUM
// writes out again, and the base for estimating what a rebuild copies.
type SQLiteSpace struct {
	FileBytes int64
	LiveBytes int64
	PageSize  int64
}

// Scattered reports whether the file is largely free pages: a quarter of it,
// and a gigabyte.  doctor advises a compaction from there; it is also where
// what is left of a table lies scattered through the file and a read that
// walks it seeks where it would have streamed.
func (sp SQLiteSpace) Scattered() bool {
	free := sp.FileBytes - sp.LiveBytes
	return free >= 1<<30 && free*4 >= sp.FileBytes
}

// Space reads the page accounting of a SQLite database.  MariaDB returns an
// error: there is nothing to vacuum there.
func (d *DB) Space(ctx context.Context) (SQLiteSpace, error) {
	var sp SQLiteSpace
	if d.Driver != DriverSQLite {
		return sp, errors.New("space: SQLite only")
	}
	var pages, free int64
	for _, q := range []struct {
		sql string
		dst *int64
	}{
		{`PRAGMA page_size`, &sp.PageSize},
		{`PRAGMA page_count`, &pages},
		{`PRAGMA freelist_count`, &free},
	} {
		if err := d.QueryRowContext(ctx, q.sql).Scan(q.dst); err != nil {
			return sp, fmt.Errorf("space: %s: %w", q.sql, err)
		}
	}
	sp.FileBytes = pages * sp.PageSize
	sp.LiveBytes = (pages - free) * sp.PageSize
	return sp, nil
}

// DirFree is the space available to this process on the filesystem holding
// path -- where OpenMaintenance puts SQLite's temporary files, and where a
// rebuild's new table and a VACUUM's copy land.
func DirFree(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// tightenSQLiteModes: the database and its WAL and shared-memory files are
// readable by their owner and group alone.  The data directory lets others
// pass through (x) so that nginx's worker reaches the ban list beside it,
// and a database created under a 022 umask (SysVinit, a CLI run) was
// 0644, that is readable by any local account: the events, the admin
// accounts, every settings snapshot.  Best effort: a file that is not ours
// is left as it is.  SQLite gives a -wal or -shm it creates later the
// database file's own mode, so the first chmod carries forward.
func tightenSQLiteModes(path string) {
	if path == "" {
		return
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if perm := fi.Mode().Perm(); perm&0o037 != 0 {
			_ = os.Chmod(p, perm&^0o037)
		}
	}
}
