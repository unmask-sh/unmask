// Package settings: YAML config loading.
//
// The config file defaults to /etc/unmask/config.yml.
// The UNMASK_CONFIG environment variable overrides the path.
//
// Layout:
//
//	db:
//	  driver: sqlite | mariadb   ("mysql" is accepted as an alias for mariadb)
//	  sqlite_path: /var/lib/unmask/unmask.sqlite
//	  mariadb:
//	    host: 127.0.0.1
//	    port: 3306
//	    user: unmask
//	    password: ...
//	    database: unmask
//	secret:
//	  bv_secret: <random 32+ chars>      # _bv cookie HMAC key (sig_hash: sha1 | sha256 | sha256-128)
//	  captcha_secret_base: <random>      # math captcha token HMAC-SHA256 base
//	  admin_secret: <random>             # admin session / CSRF key; the daemon's own, never rendered into nginx
//	challenge:
//	  default:                             # every site's values; a site's own
//	                                       # go under challenge.sites.<host>.
//	                                       # A key put straight under
//	                                       # challenge is not read (Load warns)
//	    pow_cookie_valid_seconds: 604800       # 7 days
//	    captcha_cookie_valid_seconds: 1209600  # 14 days
//	    debug_rate_limit_per_5min: 20
//	    challenge_html_path: ""            # empty → use the built-in copy
//	    challenge_js_path: ""              # ditto; /usr/share/unmask/challenge/
//	                                       # holds a copy to start from
//	    challenge_js_inline: false         # true → the script inside the page on
//	                                       # every serve, not in a file beside it
//	    challenge_page_gzip: true          # false → the page leaves the daemon
//	                                       # as it is; nginx compresses it or not
//	    captcha:
//	      provider: builtin
//	      builtin_score_threshold: 0.8     # behavioral pass threshold (builtin only)
//	server:
//	  bind: 127.0.0.1
//	  port: 9477
//	  base_path: /unmask                 # URL prefix for the admin app
//
// Authentication uses the internal user DB (= unmask_user table). On first
// startup an admin/superadmin user is auto-created and a random password is
// printed to the log exactly once. The CLI can also manage users:
// `unmask user create / reset-password / set-role / delete`.
package settings

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"github.com/unmask-sh/unmask/admin/internal/privacypass"
	"gopkg.in/yaml.v3"
)

var defaultPaths = []string{
	"/etc/unmask/config.yml",
	"/etc/unmask/config.yaml",
}

type DB struct {
	Driver     string  `yaml:"driver"`
	SQLitePath string  `yaml:"sqlite_path"`
	MariaDB    MariaDB `yaml:"mariadb"`
	// MySQLTLS: whether the MariaDB connection is encrypted, and how the
	// server is checked.  "" (the default) is a plain connection, as every
	// release before this setting made; "true" is TLS with the server's
	// certificate verified against the system's roots and its name against
	// mariadb.host; "skip-verify" is TLS without the check (a self-signed
	// server certificate); "preferred" is TLS when the server offers it;
	// and a path is a PEM file of the CA that signed the server's
	// certificate, verified against that.  A database on another host --
	// the shared-database install -- sends the credentials and every event
	// (addresses, user agents) over the network, which this keeps private.
	// Not web-editable.
	MySQLTLS string `yaml:"mysql_tls,omitempty"`
	// PerfProfile picks how much of the host's memory SQLite may use.  It is a
	// RESOURCE dial, not a speed dial: measured on a multi-GB event DB, page
	// cache barely changes query time once the range scans ride their index, so
	// "generous" buys headroom for unusual workloads rather than a speed-up.
	//   "" / "standard" -> ~6% of usable memory (default)
	//   "conservative"  -> ~3%   (small VPS)
	//   "generous"      -> ~12%  (large box / heavy ad-hoc aggregation)
	//   "custom"        -> SQLiteCacheMB + MaxConns below
	PerfProfile string `yaml:"perf_profile,omitempty"`
	// SQLiteCacheMB pins the SQLite page-cache budget in MB, shared across the
	// connection pool (see db.sqlitePerConnBytes).  Consulted
	// only under the "custom" profile; 0 there falls back to the standard
	// derivation.  It is the ceiling for the whole daemon, not per connection.
	SQLiteCacheMB int `yaml:"sqlite_cache_mb,omitempty"`
	// MaxConns pins the DB connection pool size.  0 (the default) derives it
	// from the CPUs this process may use, which is almost always right: SQLite
	// reads are CPU-bound once cached and writes are serial, so more connections
	// than CPUs add no parallelism while thinning each one's share of the memory
	// budget.  Consulted only under the "custom" profile.
	MaxConns int `yaml:"max_conns,omitempty"`
	// SchemaUpdateDeferSeconds is how long building an index may be expected
	// to take before the daemon leaves that migration for the operator
	// (applied from the admin UI or with `unmask migrate`) instead of running
	// it at startup, where it is that long with no daemon.  0 (the default)
	// means 20 seconds; a negative value applies everything at startup, as
	// every version before this setting did.
	SchemaUpdateDeferSeconds float64 `yaml:"schema_update_defer_seconds,omitempty"`
}

// Connection is the part of the section that says which database: the
// driver and where it is.  The rest is tuning, or the other driver's: a
// config.yml that names SQLite reads with MariaDB's defaults beside it, and
// the setup wizard's choice has none.  Two sections name the same database
// when their Connection is equal.
func (d DB) Connection() DB {
	if d.Driver == "" || d.Driver == "sqlite" {
		return DB{Driver: "sqlite", SQLitePath: d.SQLitePath}
	}
	return DB{Driver: d.Driver, MariaDB: d.MariaDB, MySQLTLS: d.MySQLTLS}
}

// SchemaUpdateDeferOver is SchemaUpdateDeferSeconds as the threshold the
// migration pass takes: 0 for "the default", negative for "defer nothing".
func (d DB) SchemaUpdateDeferOver() time.Duration {
	switch {
	case d.SchemaUpdateDeferSeconds < 0:
		return -1
	case d.SchemaUpdateDeferSeconds == 0:
		return 0
	}
	// At least a nanosecond: a value too small to convert must not come out
	// as 0, which means "the default".
	return max(time.Duration(d.SchemaUpdateDeferSeconds*float64(time.Second)), 1)
}

// PerfProfile values.
const (
	PerfProfileStandard     = "standard"
	PerfProfileConservative = "conservative"
	PerfProfileGenerous     = "generous"
	PerfProfileCustom       = "custom"
)

// ResolvedPerfProfile normalises the stored value; anything unknown (including
// empty) reads as the standard profile.
func (d DB) ResolvedPerfProfile() string {
	switch d.PerfProfile {
	case PerfProfileConservative, PerfProfileGenerous, PerfProfileCustom:
		return d.PerfProfile
	default:
		return PerfProfileStandard
	}
}

type MariaDB struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	User     string `yaml:"user"`
	Password string `yaml:"password"`
	Database string `yaml:"database"`
}

type Secret struct {
	BVSecret          string `yaml:"bv_secret"`
	CaptchaSecretBase string `yaml:"captcha_secret_base"`
	// AdminSecret: the key the admin's own signatures derive from -- the
	// session cookie, the CSRF tokens and the sign-in form's token
	// (handlers/session.go, csrf.go), each under its own HKDF label.  Held
	// by the daemon alone: it is never rendered into http.inc or any other
	// nginx file (unmask doctor checks), unlike bv_secret, which every nginx
	// node verifying passes must hold.  Until 0.1.54 those keys derived from
	// bv_secret, so whoever could read one node's http.inc could sign a
	// superadmin session for every node.  Unset, Load persists a generated
	// one beside the runtime state (adminSecretSidecarPath); config-init
	// writes one.  Rotating it signs every operator out once.
	AdminSecret string `yaml:"admin_secret"`
	// SigHash: the form the daemon signs the _bv and _bvj cookies in, and
	// the MAC it derives the proof-of-work seed with:
	//
	//	sha1        HMAC-SHA1, a 64-bit signature -- the default, what every
	//	            release before 0.1.53 used
	//	sha256      HMAC-SHA256, a 64-bit signature (the 0.1.53 module or newer
	//	            verifies it)
	//	sha256-128  HMAC-SHA256, a 128-bit signature (the 0.1.58 module or
	//	            newer verifies it); what config-init writes for a new
	//	            install
	//
	// The verifier, in the daemon and in the nginx module, accepts every
	// form it knows, so the setting can move once every nginx that verifies
	// the site's passes runs a module that knows the new one, and the
	// cookies signed before stay good for their window.  A later release
	// makes sha256-128 the default and a later one still stops accepting the
	// 64-bit forms.  Not web-editable, like the rest of this block.
	SigHash string `yaml:"sig_hash,omitempty"`
}

// ChallengeConfig: multi-site Default + Sites wrapper around a ChallengeValues
// record.  A site without an entry in Sites uses Default; the record of one
// that has it is laid over Default field by field, an empty field being
// Default's (mergeChallenge).  Resolve(site) returns the effective record.
type ChallengeConfig struct {
	Default ChallengeValues            `yaml:"default"`
	Sites   map[string]ChallengeValues `yaml:"sites,omitempty"`
}

// JA4 trust at the admin / HTTP layer is gated by the LB CIDR list alone
// (= settings.Nginx.TrustedLBPresets / TrustedLBExtra plus the loopback
// default).  An X-Client-JA4 header is honored iff the connection peer falls
// inside that list; no separate on/off knob exists.  Configuring at least
// one trusted LB CIDR turns the trust on; leaving the list empty (loopback
// only) means only nginx (= the local proxy) can supply JA4, which is the
// shape every native-mode install ends up in by default.

// Resolve returns the ChallengeValues the given site gets: its record in
// Sites laid over Default field by field (inherit.go), or Default where the
// site has no record or the record is turned off.
func (c ChallengeConfig) Resolve(site string) ChallengeValues {
	if v, ok := c.Sites[site]; ok && !v.Disabled {
		return mergeChallenge(c.Default, v)
	}
	return c.Default
}

// ChallengeValues: one challenge record.  Default carries the whole set of
// knobs (PoW difficulty, cookie windows, CAPTCHA provider, ...); a site record
// carries only the ones that site sets, and Resolve lays it over Default field
// by field.  "Not set" is the Go zero for most fields; the bools where false is
// a real answer are pointers so silence stays distinguishable from off.
type ChallengeValues struct {
	// PowCookieValidSeconds: server-side validity window for _bv issued via
	// the PoW path (= 4-segment "pow2" cookie).  Browser-side cookie Max-Age
	// is fixed at 365 days so a server-side window change takes effect on the
	// next request.  0 falls through to the hard default in
	// PowCookieValidSecondsResolved.
	PowCookieValidSeconds int `yaml:"pow_cookie_valid_seconds,omitempty"`
	// CaptchaCookieValidSeconds: same but for _bv issued via the CAPTCHA path
	// (= 3-segment HMAC cookie).
	CaptchaCookieValidSeconds int `yaml:"captcha_cookie_valid_seconds,omitempty"`
	DebugRateLimitPer5Min     int `yaml:"debug_rate_limit_per_5min"`
	// ChallengeHTMLPath / ChallengeJSPath: serve the operator's own copy of the
	// challenge page or its script instead of the built-in one.  Empty (the
	// default) uses the copy embedded in the binary, which is always the one
	// this build was tested with.
	//
	// The package also drops a copy under /usr/share/unmask/challenge/ to start
	// from.  That copy is a REFERENCE, not an override: it used to be preferred
	// automatically, which meant a file left over from an older release quietly
	// pinned the challenge to that release -- an upgrade that swapped only the
	// binary changed nothing the visitor saw.  Naming a path here is the only
	// way to override, so an override is now always something someone chose.
	ChallengeHTMLPath string `yaml:"challenge_html_path"`
	ChallengeJSPath   string `yaml:"challenge_js_path"`
	// ChallengeJSInline: put the challenge script inside the page on every
	// serve, as it was before the script became a file.  Off (the default),
	// the page
	// names the script's file (/unmask/static/challenge.<hash>.js, cached by
	// the browser) and a serve to a client that runs no script is a fifth of
	// the size; a browser that cannot load the file is given the page with
	// the script inside, by itself.
	ChallengeJSInline *bool `yaml:"challenge_js_inline,omitempty"`
	// ChallengePageGzip: the daemon compresses the challenge page itself
	// (gzip) for a client that reads it, when the request came through the
	// nginx module.  On when unset.  nginx compresses a 403 only where the
	// operator turned gzip on -- and, behind a load balancer or a CDN, said
	// gzip_proxied too -- and a 429 never; where it does not, every serve
	// went out at three times the size, mostly to clients that run no
	// script.  Off, the page leaves the daemon as it is and nginx compresses
	// it or not: the choice for an nginx that does it better (brotli), or
	// that rewrites the page on its way out (sub_filter).
	ChallengePageGzip *bool `yaml:"challenge_page_gzip,omitempty"`
	// PublicTestPages: /unmask/test/ + /unmask/test/{reset-cookie,force-pow,force-captcha}
	// **publicly**. Default false (= 404). /unmask/admin/test/ is always
	// available to logged-in users regardless of this flag. Turning public
	// access ON exposes cookie-clear / PoW / CAPTCHA test pages to anyone,
	// so it should be enabled only for demos or CI smoke tests.
	PublicTestPages *bool `yaml:"public_test_pages,omitempty"`
	// PublicTestPagesPassword: optional shared password that gates the public
	// test pages via HTTP Basic Auth.  When PublicTestPages is true and this
	// is non-empty, /unmask/test/* requires Basic Auth (= the visitor's
	// browser pops the standard "site requests authentication" dialog).
	// Any username is accepted; only the password is checked.  Empty value
	// (= default) leaves the pages open to anyone once PublicTestPages is on.
	PublicTestPagesPassword string `yaml:"public_test_pages_password,omitempty"`
	// PublicTestPagesSitePicker: also show the site picker on the PUBLIC test
	// pages, so visitors can exercise the challenge of a site that has its own
	// settings (branding / PoW difficulty / CAPTCHA provider).  The admin-side
	// test page (login required) always has the picker regardless of this flag.
	//
	// Unset means ON -- see IsPublicTestPagesSitePicker.  It reveals the list
	// of sites that carry custom settings, which is real disclosure, but it
	// cannot happen without PublicTestPages being switched on first: that flag
	// ships OFF, and the moment an operator turns it on this checkbox and the
	// Basic Auth field are in the same block on screen, already showing their
	// state.  The decision therefore still gets made deliberately, and the
	// default can favour a public test page that actually works.
	PublicTestPagesSitePicker *bool `yaml:"public_test_pages_site_picker,omitempty"`
	// CAPTCHA provider: "builtin" (= unmask's standard behavioral) | "turnstile" |
	// "hcaptcha" | "recaptcha" (= reCAPTCHA v3). Default is "builtin".
	CaptchaProvider Captcha `yaml:"captcha,omitempty"`
	// PowDifficulty: target leading-zero-bits for the SHA-256 PoW.
	// Practical range is 8-24.  Default 18 = 2^18 (~262k) expected hashes,
	// which measures at ~0.4s average in a Web Worker on a desktop core.
	// Fleet data (21k real sessions, load -> pow-pass wall clock, so it
	// includes page load and the beacon): 88.8% inside 2s, desktop mean 2.45s,
	// mobile 2.06s.  Higher is harsher on bots -- and on the unlucky tail:
	// solve time is geometrically distributed, so a few percent of visitors
	// wait 3-4x the mean whatever the setting, and raising it stretches that
	// tail proportionally.
	PowDifficulty int `yaml:"pow_difficulty,omitempty"`
	// DisplayStyle: how the challenge page presents itself while the PoW runs.
	//
	//	"visible" (default) : the interstitial shows from the first paint and,
	//	                      via MinDisplayMS, stays long enough to read -- the
	//	                      Cloudflare-style "a check ran here" beat.  Without
	//	                      the floor a modern device solves in ~150ms and the
	//	                      page is a flash the visitor notices but cannot
	//	                      parse.
	//	"invisible"         : nothing but the themed background until
	//	                      InvisibleRevealMS elapses; a fast solve redirects
	//	                      before anything appears, so the visit reads as a
	//	                      plain navigation (AWS-WAF-style).  Slow devices
	//	                      still get the spinner and its explanation.
	//
	// A CAPTCHA escalation and every error state reveal immediately in both
	// styles: a screen that needs interaction is never withheld.
	DisplayStyle string `yaml:"display_style,omitempty"`
	// MinDisplayMS: visible style's floor on total page display before the
	// post-solve redirect (the remainder shows the "verified" state).  Pointer
	// semantics: nil = the built-in default (800ms), an explicit 0 = no floor
	// (redirect the instant the solve lands, accepting the flash).  The floor
	// pads only the visitor-perceived stay -- the pow_elapsed_ms beacon field
	// keeps reporting the pure solve time.
	MinDisplayMS *int `yaml:"min_display_ms,omitempty"`
	// InvisibleRevealMS: invisible style's blank window.  A solve that beats
	// it shows nothing at all; past it the page content appears.  0 / unset =
	// the built-in default (1200ms).
	InvisibleRevealMS int `yaml:"invisible_reveal_ms,omitempty"`
	// RevealFadeMS: how long the invisible style's reveal fades in.  nil =
	// the built-in default (200ms), an explicit 0 = no fade (content pops in
	// at the reveal instant).
	RevealFadeMS *int `yaml:"reveal_fade_ms,omitempty"`
	// ObserveOnly: monitor mode.  Every axis still judges and the judgement is
	// recorded, but no visitor is stopped: no challenge, no rate limit, no
	// deny, no ban.  For the observation phase after install, and the place
	// to retreat to when a rule looks wrong.
	//
	// Rendered into nginx: protect.inc's gate, the rate zone keys and
	// server.inc's deny / ban rewrites read $unmask_observe, and the access
	// log carries ob=1 so the aggregator files the request under its own kind
	// (observe_pass).  Takes effect at render-nginx + reload, like every
	// other map.  The daemon's challenge route takes no part: an earlier
	// design answered it with a cookie-less redirect back to the page, which
	// nginx -- judging by the cookie alone -- sent back again, forever (fixed
	// in 0.1.51).
	//
	// Resolved per site (Resolve); the operating-mode tab sets the default.
	ObserveOnly *bool `yaml:"observe_only,omitempty"`
	// Disabled: when true on a Sites[<host>] entry, Resolve(site) returns
	// Default instead of this record.  Used by the admin UI's override
	// toggle so the operator can flip an override off without losing the
	// carefully-edited values stored in the entry.  Default zero (= override
	// enabled) keeps pre-existing per-site entries effective.
	Disabled bool `yaml:"disabled,omitempty"`
}

// ChallengeThemeColors is one theme's operator-set background + text override.
type ChallengeThemeColors struct {
	Bg   string `yaml:"bg,omitempty"`
	Text string `yaml:"text,omitempty"`
}

// IsValidHexColor reports whether s is a CSS hex color (#rgb / #rgba / #rrggbb /
// #rrggbbaa).  Gate for operator-supplied challenge colors before they reach the
// page CSS so an injected value can never carry CSS-breaking characters.
func IsValidHexColor(s string) bool {
	if len(s) == 0 || s[0] != '#' {
		return false
	}
	h := s[1:]
	switch len(h) {
	case 3, 4, 6, 8:
	default:
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ResolvedPowDifficulty: returns PowDifficultyDefault (18) when 0 / out of
// range (PowDifficultyOutOfRange names the records where that hides a number
// the operator wrote).
func (c ChallengeValues) ResolvedPowDifficulty() int {
	if c.PowDifficulty < PowDifficultyMin || c.PowDifficulty > PowDifficultyMax {
		return PowDifficultyDefault
	}
	return c.PowDifficulty
}

// ChallengeDisplayVisible / ChallengeDisplayInvisible: the two DisplayStyle
// values.  Anything else (including "") resolves to visible.
const (
	ChallengeDisplayVisible   = "visible"
	ChallengeDisplayInvisible = "invisible"
)

// UpgradeReviewPolicy values (see Nginx.UpgradeReviewPolicy).
const (
	UpgradeReviewApply  = "apply"  // a new default-on enforcement preset is active immediately
	UpgradeReviewReview = "review" // ...is held inert until the operator acknowledges the upgrade
)

// ResolvedUpgradeReviewPolicy maps the empty default to "apply".
func (n Nginx) ResolvedUpgradeReviewPolicy() string {
	if n.UpgradeReviewPolicy == UpgradeReviewReview {
		return UpgradeReviewReview
	}
	return UpgradeReviewApply
}

// ResolvedDisplayStyle: "invisible" only when set exactly; everything else is
// the visible default.
func (c ChallengeValues) ResolvedDisplayStyle() string {
	if c.DisplayStyle == ChallengeDisplayInvisible {
		return ChallengeDisplayInvisible
	}
	return ChallengeDisplayVisible
}

// ResolvedMinDisplayMS: nil = default 800; explicit values clamp to 0..30000
// (matching the /unmask/test/ ?_pow_display override's ceiling).
func (c ChallengeValues) ResolvedMinDisplayMS() int {
	if c.MinDisplayMS == nil {
		return 800
	}
	n := *c.MinDisplayMS
	if n < 0 {
		return 0
	}
	if n > 30000 {
		return 30000
	}
	return n
}

// ResolvedInvisibleRevealMS: <=0 = default 1200; clamps to 30000.
func (c ChallengeValues) ResolvedInvisibleRevealMS() int {
	n := c.InvisibleRevealMS
	if n <= 0 {
		return 1200
	}
	if n > 30000 {
		return 30000
	}
	return n
}

// ResolvedRevealFadeMS: nil = default 200; explicit values clamp to 0..5000.
func (c ChallengeValues) ResolvedRevealFadeMS() int {
	if c.RevealFadeMS == nil {
		return 200
	}
	n := *c.RevealFadeMS
	if n < 0 {
		return 0
	}
	if n > 5000 {
		return 5000
	}
	return n
}

// MinDisplayMSField / RevealFadeMSField: the raw form value ("" = unset,
// follow the built-in default) for the settings template, which cannot
// dereference a *int on its own.
func (c ChallengeValues) MinDisplayMSField() string {
	if c.MinDisplayMS == nil {
		return ""
	}
	return strconv.Itoa(*c.MinDisplayMS)
}

func (c ChallengeValues) RevealFadeMSField() string {
	if c.RevealFadeMS == nil {
		return ""
	}
	return strconv.Itoa(*c.RevealFadeMS)
}

// Branding: multi-site Default + Sites wrapper around a BrandingValues
// record.  Same shape as ChallengeConfig: a site either inherits Default
// verbatim (= no entry in Sites) or carries a complete BrandingValues
// record (= every field set, no field-level merge with Default).
//
// All operator-facing fields are LANGUAGE-AGNOSTIC (= a logo image, a short
// brand string).  Visitor-facing copy lives in challenge.js as a fixed set
// of presets the operator picks from -- that way ja/en stays consistent
// regardless of the visitor's browser locale.
//
// There is intentionally no "enabled" toggle: leaving the identity fields
// blank already produces the same end result (visitor sees the copy preset
// only, no logo / name / footer), so the toggle was a redundant control.
type Branding struct {
	Default BrandingValues            `yaml:"default"`
	Sites   map[string]BrandingValues `yaml:"sites,omitempty"`
}

// DefaultBrandingLogoDir: where the admin stores uploaded logos (the
// LogoPath of each record points into it), and where `unmask backup`
// collects them from.  Variable data under /var/lib (FHS), never beside
// config.yml.  Not configurable.
const DefaultBrandingLogoDir = "/var/lib/unmask/branding"

// Resolve returns the BrandingValues the given site gets: its record in
// Sites laid over Default field by field (inherit.go), or Default where the
// site has no record or the record is turned off.
func (b Branding) Resolve(site string) BrandingValues {
	if v, ok := b.Sites[site]; ok && !v.Disabled {
		return mergeBranding(b.Default, v)
	}
	return b.Default
}

// BrandingValues: per-site identity shown on the challenge page so visitors
// can recognise "this is operated by <site>" instead of feeling like a
// 3rd-party security tool hijacked the browser.  The defaults ("Verifying
// your browser…") triggered a recurring "is my browser infected?" question
// from real users; a logo + site name + softer copy preset cuts that
// confusion.
type BrandingValues struct {
	// LogoPath: absolute path on disk to the uploaded logo file (PNG / JPEG /
	// SVG). Empty = no logo. Served via /branding/logo with Content-Type set
	// from the file extension. SVGs are sanitized at upload time (= <script>
	// / on*= / <foreignObject> / external href stripped).
	LogoPath string `yaml:"logo_path,omitempty"`
	// LogoHeight: the height the logo is shown at on the challenge and deny
	// pages, in CSS pixels; the width follows.  0 = the image's own pixel
	// size (within the page's max-width / max-height caps), which is how the
	// logo was always shown -- and why one exported at 2x for sharp screens
	// came out twice as large as meant.  Clamped to LogoHeightMin..Max.
	LogoHeight int `yaml:"logo_height,omitempty"`
	// SiteName: short brand string substituted into {site_name} placeholders
	// in the preset copy. Plain text; HTML-escaped at render time.
	SiteName string `yaml:"site_name,omitempty"`
	// FooterText: optional small text below the challenge content (e.g.
	// "Operated by ACME"). Plain text; HTML-escaped at render time.
	FooterText string `yaml:"footer_text,omitempty"`
	// PrivacyURL: optional address of the site's privacy notice, linked
	// from the CAPTCHA card's note, so a visitor can read what the check
	// collects (see the branding help).  An https:// or http:// address, or
	// a path on this site; anything else is not rendered.
	PrivacyURL string `yaml:"privacy_url,omitempty"`
	// CopyPreset: which copy preset to apply to the challenge page strings.
	// "friendly" (= default / reassurance-leaning) | "neutral" (= status-quo
	// compatible) | "minimal" (= short text). Empty / unknown → "friendly".
	CopyPreset string `yaml:"copy_preset,omitempty"`
	// Theme: challenge-page theme. "default" | "cat" etc. Must match the
	// handler-side allowlist (= challengeThemes). Invalid / empty values fall
	// back to "auto" (= follow the visitor's OS), the out-of-the-box default.
	// Lives here rather than on ChallengeValues because it is what the page
	// LOOKS like, not how it behaves: keeping it beside the logo means picking
	// a theme no longer has to mint a challenge-behaviour override for the site.
	Theme string `yaml:"theme,omitempty"`
	// CustomColors: optional per-theme background + text overrides that recolor a
	// built-in theme to the site's palette ("match my site colors").  Keyed by
	// theme name (default / dark / terminal / paper / cat); each entry recolors
	// that theme's body / spinner / captcha / input / button from the two colors
	// while the theme keeps its structure (fonts, art, scanlines).  "auto" is NOT
	// keyed here -- it composes the default entry (OS light) and the dark entry
	// (OS dark) at render time.  Colors are validated as hex (#rgb / #rrggbb /
	// #rrggbbaa); an invalid or half-set entry is ignored (= built-in colors).
	// Travels with Theme: the two are read together at render time, so splitting
	// them across records would let a site's own theme draw in another record's
	// colors.
	CustomColors map[string]ChallengeThemeColors `yaml:"custom_colors,omitempty"`
	// ShowCredit: whether to show the "protected by unmask" credit at the
	// bottom-right of the challenge page. Default false (= hidden). Turning
	// it ON shows it as pill + icon. The trade-off between the self-hosted
	// principle (= hide the backend from visitors) and brand exposure is left
	// to the site owner.
	ShowCredit *bool `yaml:"show_credit,omitempty"`
	// Deny page design (rate-limit "retry" deny + ban "blocked" deny), part of
	// this site's appearance so it follows the same per-site Default/Sites
	// resolution as the logo / site name.  Theme: "" / auto / light / dark;
	// copy preset: "" (inherit this record's CopyPreset) / friendly / neutral /
	// minimal; colors: per-theme bg+text keyed by "light" / "dark" ("auto"
	// composes both via a CSS media query).  rate and ban are independent.
	DenyRateTheme      string                          `yaml:"deny_rate_theme,omitempty"`
	DenyRateCopyPreset string                          `yaml:"deny_rate_copy_preset,omitempty"`
	DenyRateColors     map[string]ChallengeThemeColors `yaml:"deny_rate_colors,omitempty"`
	DenyBanTheme       string                          `yaml:"deny_ban_theme,omitempty"`
	DenyBanCopyPreset  string                          `yaml:"deny_ban_copy_preset,omitempty"`
	DenyBanColors      map[string]ChallengeThemeColors `yaml:"deny_ban_colors,omitempty"`
	// Disabled: when true, Resolve(site) returns the Default record even
	// though this entry exists.  Used to express "operator turned override
	// off but wants the carefully-edited values kept for next time" so the
	// admin UI's checkbox toggle does not destroy work.  Default zero
	// (= override enabled) keeps pre-existing per-site entries effective.
	Disabled bool `yaml:"disabled,omitempty"`
}

// LogoHeightMin / LogoHeightMax bound BrandingValues.LogoHeight (pixels).
const (
	LogoHeightMin = 16
	LogoHeightMax = 320
)

// CopyPreset values (= the allowlist).
const (
	BrandingPresetFriendly = "friendly"
	BrandingPresetNeutral  = "neutral"
	BrandingPresetMinimal  = "minimal"
)

// IsValidBrandingPreset: allowlist check used by the save handler and
// the challenge-page serve. Empty falls back to friendly.
func IsValidBrandingPreset(p string) bool {
	switch p {
	case BrandingPresetFriendly, BrandingPresetNeutral, BrandingPresetMinimal:
		return true
	}
	return false
}

// ResolvedCopyPreset: returns CopyPreset clamped to a known value, or the
// friendly default if unset / invalid.
// CustomColorsFor returns the validated (bg, text) override for the named theme,
// or ("", "") when there is no override or either color is invalid.  Both colors
// must be valid hex for the pair to apply, so the page never renders with one
// custom color and one built-in.
func (b BrandingValues) CustomColorsFor(theme string) (bg, text string) {
	p, ok := b.CustomColors[theme]
	if !ok {
		return "", ""
	}
	if IsValidHexColor(p.Bg) && IsValidHexColor(p.Text) {
		return p.Bg, p.Text
	}
	return "", ""
}

func (b BrandingValues) ResolvedCopyPreset() string {
	if IsValidBrandingPreset(b.CopyPreset) {
		return b.CopyPreset
	}
	return BrandingPresetFriendly
}

// deny page design resolution (per kind).  Theme defaults to "auto"; the copy
// preset falls back to this record's challenge CopyPreset; colors return
// ("","") unless both halves of the pair are valid hex.
func resolvedDenyTheme(t string) string {
	if IsValidDenyTheme(t) {
		return t
	}
	return DenyThemeAuto
}

func denyColorsFor(m map[string]ChallengeThemeColors, name string) (bg, text string) {
	p, ok := m[name]
	if ok && IsValidHexColor(p.Bg) && IsValidHexColor(p.Text) {
		return p.Bg, p.Text
	}
	return "", ""
}

func (b BrandingValues) ResolvedDenyRateTheme() string { return resolvedDenyTheme(b.DenyRateTheme) }
func (b BrandingValues) ResolvedDenyBanTheme() string  { return resolvedDenyTheme(b.DenyBanTheme) }

func (b BrandingValues) DenyRateColorsFor(name string) (bg, text string) {
	return denyColorsFor(b.DenyRateColors, name)
}
func (b BrandingValues) DenyBanColorsFor(name string) (bg, text string) {
	return denyColorsFor(b.DenyBanColors, name)
}

// ResolvedDenyRateCopyPreset / ...Ban: the deny page's wording tone, set
// explicitly per kind (friendly default).  Unlike before, the deny pages do NOT
// inherit the challenge copy preset -- each of challenge / deny / ban carries
// its own tone so there is no hidden cross-page coupling.
func (b BrandingValues) ResolvedDenyRateCopyPreset() string {
	if IsValidBrandingPreset(b.DenyRateCopyPreset) {
		return b.DenyRateCopyPreset
	}
	return BrandingPresetFriendly
}
func (b BrandingValues) ResolvedDenyBanCopyPreset() string {
	if IsValidBrandingPreset(b.DenyBanCopyPreset) {
		return b.DenyBanCopyPreset
	}
	return BrandingPresetFriendly
}

// Captcha: CAPTCHA provider settings. Non-builtin providers use an external
// siteverify service, so they carry site_key (= shown in HTML) and secret_key
// (= used for server verification).
//
// secret_key is written in plain text to config.yml (= unmask does not provide
// env-var indirection; protect via file permissions). Even if leaked, impact
// on the site is limited (= the attacker can use the key on their own site,
// but cannot bypass unmask's protection).
type Captcha struct {
	Provider string `yaml:"provider,omitempty"` // "builtin" (default) | "turnstile" | "hcaptcha" | "recaptcha"
	// BuiltinScoreThreshold: above 0 and at most 1; unset is
	// DefaultBuiltinScoreThreshold (BuiltinScoreThresholdResolved). The pass
	// threshold for the unmask builtin behavioral CAPTCHA (captcha.Score).
	// Only consulted when Provider == "builtin"; the third-party providers
	// hand verification off to their own siteverify endpoint.
	BuiltinScoreThreshold float64 `yaml:"builtin_score_threshold,omitempty"`
	TurnstileSiteKey      string  `yaml:"turnstile_site_key,omitempty"`
	TurnstileSecretKey    string  `yaml:"turnstile_secret_key,omitempty"`
	HCaptchaSiteKey       string  `yaml:"hcaptcha_site_key,omitempty"`
	HCaptchaSecretKey     string  `yaml:"hcaptcha_secret_key,omitempty"`
	RecaptchaSiteKey      string  `yaml:"recaptcha_site_key,omitempty"`
	RecaptchaSecretKey    string  `yaml:"recaptcha_secret_key,omitempty"`
	RecaptchaMinScore     float64 `yaml:"recaptcha_min_score,omitempty"` // reCAPTCHA v3 score threshold. default 0.5
}

// DefaultBuiltinScoreThreshold is the score the built-in CAPTCHA passes a
// visitor at where the configuration names none.  A signal starts at 1.0 and
// the smallest deduction is 0.3 (captcha.Score), so at 0.8 a single sign of a
// machine is enough to be asked the arithmetic, which a person solves and is
// through.  It was 0.5 until 0.1.64: a browser driven by a program that moves
// its cursor to the box in a few steps scores 0.7, and passed.  An install
// from before has the 0.5 written in its file, and keeps it.
const DefaultBuiltinScoreThreshold = 0.8

// BuiltinScoreThresholdResolved is the threshold in force: a file with the
// provider and no threshold (0) has the default, as a score of 0 would pass
// everything.
func (c Captcha) BuiltinScoreThresholdResolved() float64 {
	if c.BuiltinScoreThreshold <= 0 {
		return DefaultBuiltinScoreThreshold
	}
	return c.BuiltinScoreThreshold
}

// MapLocation is a point on the dashboard's map: the server's own position,
// and the label shown beside it (the city, the region, the host).
type MapLocation struct {
	Lat   float64 `yaml:"lat"`
	Lon   float64 `yaml:"lon"`
	Label string  `yaml:"label,omitempty"`
}

// Valid reports whether the point is on the globe.
func (m MapLocation) Valid() bool {
	return m.Lat >= -90 && m.Lat <= 90 && m.Lon >= -180 && m.Lon <= 180
}

type Server struct {
	// Bind: an IP for TCP (= "127.0.0.1" / "0.0.0.0" / a specific IP).
	// For unix domain socket, "unix:/path/to.sock" form. When the "unix:"
	// prefix is detected, Port is ignored and listen happens on the socket
	// file (= no TCP listener). All major reverse proxies (nginx / Apache,
	// etc.) support unix-socket upstreams.
	// Benefits: no port collisions, no firewall config, slightly faster than
	// TCP loopback, and OS-level access control via socket file owner/mode.
	Bind     string `yaml:"bind"`
	Port     int    `yaml:"port"`
	BasePath string `yaml:"base_path"` // always "/unmask" once loaded (normalizeBasePath)
	// SocketMode: file permission for the unix domain socket. Written as an
	// octal string (= "0660" etc.). Empty → default 0660 (= owner rw,
	// group rw, other none). Group access (= 0660) is required so the
	// nginx worker can read/write the socket.
	SocketMode string `yaml:"socket_mode,omitempty"`
	// SocketGroup: group owner name for the unix domain socket. Empty →
	// default "nginx". If the nginx worker is in the same group it can
	// read/write directly. Override to "apache" / "www-data" etc. when the
	// httpd runs as a different group.
	SocketGroup string `yaml:"socket_group,omitempty"`
	// MapLocation: where this server is, for the dashboard's map of inbound
	// traffic to draw its streams towards.  Unset, the map shows the source
	// countries only.  Set from the dashboard (the card's own button) rather
	// than the settings page; it means nothing to the data plane.
	MapLocation *MapLocation `yaml:"map_location,omitempty"`
	// HostID: name that identifies "which machine produced this record" in a
	// shared DB / aggregated dashboard. Unset → main.go's startup resolves
	// to os.Hostname(). For single-host installs leave empty (= hostname is
	// filled automatically). In shared-DB setups where hostnames collide or
	// change dynamically, pin a fixed name in config.
	HostID string `yaml:"host_id,omitempty"`
	// AccessLog: whether the daemon writes a line per request it serves to
	// its own log (the journal): method, path, status, duration.  Unset or
	// "on": every request (the default).  "off": none.  nginx's access log
	// is the record of the traffic; the daemon's line is its own account,
	// worth having when the two disagree.
	AccessLog string `yaml:"access_log,omitempty"`
}

// SameStart reports whether a and b agree on what is read when unmask starts:
// what it listens on (the socket of nginx's access log with it), the database,
// the length of a trap's ban and the file of the bans, and where the lists it
// pulls come from.  The place on the map is in the first of these sections and is
// read as it changes.
func SameStart(a, b Settings) bool {
	type start struct {
		server                Server
		db                    DB
		log                   NginxLog
		banSeconds            int
		banFile, hub, majors  string
		insecureTLS, signedBy bool
	}
	read := func(s Settings) start {
		s.Server.MapLocation = nil
		if IsSecretMask(s.DB.MariaDB.Password) {
			s.DB.MariaDB.Password = "" // the one form of a password this host does not have (kept_secrets.go)
		}
		n := s.Nginx
		return start{s.Server, s.DB, s.NginxLog, n.Honeypot.ResolvedBanDurationSec(), n.Honeypot.BanFilePath,
			n.SyncHubURL, n.BrowserMajorsHubURL, n.SyncInsecureTLS, n.SyncRequireSignature}
	}
	return read(a) == read(b)
}

// KeepNode gives s the settings of cur that are of the machine and not of the
// site: its name and what it listens on, the way it reaches the database, what
// the install wrote of the nginx beside it (the bootstrap part of Nginx), the
// places of the files unmask keeps there, the logos among them, and the names its
// admin page is opened by.  Whether it is a gateway is of the machine too: beside
// an nginx of the site's own the gateway's part configures nothing, and without it
// a gateway has neither its names nor its certificates.  A gateway takes the
// visitor's address from the load balancer's header unasked, so its row says
// nothing of whether an nginx of the site's own is to (TrustedLBRealIP).
func (s *Settings) KeepNode(cur Settings) {
	s.Server, s.DB, s.NginxLog = cur.Server, cur.DB, cur.NginxLog
	s.Nginx.OutputDir, s.Nginx.UpstreamAddr = cur.Nginx.OutputDir, cur.Nginx.UpstreamAddr
	s.Nginx.ConfPath, s.Nginx.RateComposeMode = cur.Nginx.ConfPath, cur.Nginx.RateComposeMode
	s.Nginx.Honeypot.BanFilePath, s.CommunityBans.MapDir = cur.Nginx.Honeypot.BanFilePath, cur.CommunityBans.MapDir
	s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = cur.IPGeo.MMDBPath, cur.IPGeo.MMDBASNPath
	n, c := &s.Nginx, &cur.Nginx
	n.AdminPublicURL, n.AdminAllowedHosts, n.AdminAllowedHostsTitle = c.AdminPublicURL, c.AdminAllowedHosts, c.AdminAllowedHostsTitle
	n.AdminAllowedHostsDisabled = c.AdminAllowedHostsDisabled
	n.AdminAllowedHostsCreatedAt, n.AdminAllowedHostsUpdatedAt = c.AdminAllowedHostsCreatedAt, c.AdminAllowedHostsUpdatedAt
	if s.Gateway.Active() != cur.Gateway.Active() {
		s.Gateway, n.TrustedLBRealIP = cur.Gateway, c.TrustedLBRealIP
	}
	logo := func(v, here BrandingValues) BrandingValues {
		v.LogoPath, v.LogoHeight = here.LogoPath, here.LogoHeight
		return v
	}
	s.Branding.Default = logo(s.Branding.Default, cur.Branding.Default)
	s.Branding.Sites = maps.Clone(s.Branding.Sites)
	for site, v := range s.Branding.Sites {
		s.Branding.Sites[site] = logo(v, cur.Branding.Sites[site])
	}
}

// AccessLogOn reports whether the daemon logs a line per request: unless
// access_log says off (or false / no / 0).
func (s Server) AccessLogOn() bool {
	switch strings.ToLower(strings.TrimSpace(s.AccessLog)) {
	case "off", "false", "no", "0":
		return false
	}
	return true
}

// TCPHost is the bind as the host of a TCP address: an IPv6 literal without
// its brackets, whichever way it was written ("::1" and "[::1]" are one bind),
// anything else as it stands.  Join it with net.JoinHostPort, which puts the
// brackets where an address needs them; gluing ":port" on by hand did not, so
// a bind of "::" -- the form the settings page takes -- never listened.
// "" for a socket bind, and for an empty bind (every interface).
func (s Server) TCPHost() string {
	b := strings.TrimSpace(s.Bind)
	if strings.HasPrefix(b, "unix:") {
		return ""
	}
	if len(b) >= 2 && b[0] == '[' && b[len(b)-1] == ']' {
		return b[1 : len(b)-1]
	}
	return b
}

// DefaultListenSocket is the default unix-socket path for the HTTP listener in
// socket mode -- the value the settings UI pre-fills, so the field is never empty
// (an empty `bind: unix:` is a hard error, not silently defaulted).  Named for
// the HTTP role (not "admin", a holdover from the old unmask-admin binary) and
// parallel to the nginx-log socket /run/unmask/log.sock.
const DefaultListenSocket = "/run/unmask/http.sock"

// IPGeo: optional IP-geolocation mmdb integration (DB-IP Lite / MaxMind
// GeoLite2 / etc., all consumable via the maxminddb-format reader).
//
//	mmdb_path     : Country or City DB. Pointing at the City DB also enables
//	                city-level lookup. (e.g., /usr/share/GeoIP/GeoLite2-Country.mmdb).
//	                Unset → no country chart and no country row in popovers.
//	mmdb_asn_path : ASN DB (GeoLite2-ASN.mmdb etc.). Unset → no ASN row.
//	For GeoLite2 the MaxMind license prohibits bundling the binary, so the
//	user downloads it themselves; DB-IP Lite (CC BY 4.0) can be auto-fetched
//	via `unmask install-ipgeo`.
type IPGeo struct {
	MMDBPath    string `yaml:"mmdb_path"`
	MMDBASNPath string `yaml:"mmdb_asn_path"`
	// AutoFetch: when a managed (= default-path) DB-IP Lite mmdb is missing at
	// startup, fetch it in the background on first run so geo features light up
	// without a manual `unmask install-ipgeo` / 1-click -- regardless of how the
	// daemon was installed (binary / docker / any distro). Default true.  With
	// both of the switches below off nothing is fetched either (FirstFetch).
	AutoFetch bool `yaml:"auto_fetch"`
	// AutoUpdate: keep a managed (= default-path) mmdb current instead of
	// letting it rot after the first fetch.  The daemon checks daily and
	// replaces the file when the snapshot on disk is older than a month --
	// daily rather than monthly on purpose: DB-IP publishes several days into
	// the month, and a fixed-day schedule that fires too early simply misses
	// that month (observed on the mirror, which served a three-week-old
	// snapshot for exactly this reason).  Each replacement is temp-file ->
	// verify -> atomic rename, so a failed download leaves the working file
	// alone, and the in-process reader is reloaded without a restart.
	//
	// Defaults to true, but only ever acts on a file unmask itself manages:
	// a custom mmdb_path is never touched, and nothing is downloaded for an
	// install that has no mmdb (that is AutoFetch's decision).  Air-gapped
	// hosts turn this and AutoUpdateASN off.
	AutoUpdate bool `yaml:"auto_update"`
	// AutoUpdateASN: the same switch for the ASN database, kept separate
	// because the two are separate decisions in practice -- an install can
	// have the country DB on unmask's managed path while the ASN one is a
	// vendor file the operator maintains, or want one refreshed and the other
	// pinned for a comparison.  Defaults to true alongside AutoUpdate.
	AutoUpdateASN bool `yaml:"auto_update_asn"`
	// RelayListOff: stop using the relay egress list (relay package) -- the
	// addresses of Apple's iCloud Private Relay then count, and are judged,
	// where the country database places them, and the network rules apply to
	// them as to any address.  The list is still pulled and kept, so turning
	// it back on takes effect at once (nginx after the next render and
	// reload).  Off by default, i.e. the list is used.
	RelayListOff bool `yaml:"relay_list_off,omitempty"`
}

// FirstFetch reports whether a managed file that is missing is fetched at
// startup: AutoFetch, while either file is kept up to date.  The settings page
// has those two switches, and a host with both off downloads nothing.
func (g IPGeo) FirstFetch() bool { return g.AutoFetch && (g.AutoUpdate || g.AutoUpdateASN) }

// NginxLog: the lines nginx sends the daemon, one per request.  Most of the
// statistics are made of them, and so are the bans of the honeypot and of
// forged crawlers, the automatic bans' rule for missing paths and part of the
// pass budget (handlers/log_feed.go).
//
//	enabled    : false → do not render the access_log directive in
//	             nginx-rendered.{conf,server.inc}: no datagram is sent or
//	             received, and all of the above stops.  Default true. Empty
//	             socket_path is effectively disabled too.
//	socket_path: path of the Unix datagram socket the admin binds. Keep in
//	             sync with nginx access_log syslog:server=unix:<same path>.
//	socket_mode: file mode of that socket, octal ("0660").  Empty → 0660,
//	             shared by group with nginx's worker -- or 0666 when no
//	             group can be applied (see socket_group), so the worker can
//	             still write; `unmask doctor` says which it is.
//	socket_group: group owner of the socket: the group nginx's worker runs
//	             as.  Empty → the first of nginx / apache / www-data /
//	             http / www that exists on the host.  The daemon must be a
//	             member of it (the service unit adds it as a supplementary
//	             group) for the chown to succeed.
type NginxLog struct {
	Enabled     bool   `yaml:"enabled"`
	SocketPath  string `yaml:"socket_path"`
	SocketMode  string `yaml:"socket_mode,omitempty"`
	SocketGroup string `yaml:"socket_group,omitempty"`
}

// On reports whether nginx is to send its lines, and the daemon to take them.
func (n NginxLog) On() bool { return n.Enabled && n.SocketPath != "" }

// Outbound: where a connection the daemon opens to a destination the
// operator configured -- the alert webhook, the SMTP relay, the AI
// provider, the Community Bans hub, the feeds it pulls, the geo database
// it downloads -- may go (internal/outbound).  The cloud metadata
// addresses are refused under every setting.  Config-file only.
//
//	deny_private  : refuse the private ranges too (RFC 1918, fc00::/7,
//	                100.64.0.0/10).  Default false: an alert receiver on
//	                the office network is the common case.
//	allow_loopback: let a configured destination be this host.  Default
//	                false; the SMTP relay and the AI provider reach loopback
//	                regardless (a relay on localhost, a local model).
type Outbound struct {
	DenyPrivate   bool `yaml:"deny_private,omitempty"`
	AllowLoopback bool `yaml:"allow_loopback,omitempty"`
}

// Nginx: input that `unmask render-nginx` uses to generate the nginx config.
//
// Users only need to edit config.yml's nginx.* — no per-file conf editing
// (= no legacy search-bots.conf / honeypot.map / sites.map / secret.conf etc.).
// Search bot UAs and JA4 verdicts are held in preset groups, with group-level
// enable/disable plus the ability to add custom patterns.
//
// Edit boundary:
//   - bootstrap (= not web-editable, install-time ops only): OutputDir / UpstreamAddr
//   - runtime   (= editable from the web): everything else
type Nginx struct {
	// ── bootstrap ────────────────────────────────────────
	OutputDir    string `yaml:"output_dir"`
	UpstreamAddr string `yaml:"upstream_addr"`

	// ConfPath: host nginx.conf path, probed (read-only) before emitting our own
	// map_hash_bucket_size / map_hash_max_size into http.inc -- a duplicate of a
	// host-declared one makes `nginx -t` fail.  Empty → /etc/nginx/nginx.conf.
	// Bootstrap-only (install-time path), not web-editable.
	ConfPath string `yaml:"conf_path,omitempty"`

	// RateComposeMode selects the rate-limit ↔ challenge composition flow:
	//   "" / "auto" — probe the host nginx at startup: >=1.17.6 → compose,
	//                 otherwise classic.  Resolves to classic when nginx can't
	//                 be detected (admin-only box), so it is safe everywhere.
	//   "always"    — force compose (needs nginx 1.17.6+: limit_req_dry_run AND
	//                 the r->main->limit_req_status field the plugin reads;
	//                 `nginx -t` fails on older nginx).
	//   "never"     — force classic (deny zones can't preempt a challenge).
	// Compose lets a deny zone win over a protected-path challenge; classic's
	// REWRITE-phase gate pre-empts limit_req, so deny only hard-blocks
	// un-challenged traffic there.  See nginxconf.ComposeCapable.  Bootstrap-only
	// (an nginx-environment fact, not per-request policy).
	//
	// Split deployments where the admin binary and nginx run in SEPARATE
	// containers/hosts should set this explicitly: "auto" probes the LOCAL nginx,
	// so an admin box with no nginx resolves to classic even when the real nginx
	// (elsewhere) supports compose.  serve / doctor / render-nginx warn when a
	// deny zone is configured but the resolved flow is classic (see
	// nginxconf.DiagnoseComposeMode).
	RateComposeMode string `yaml:"rate_compose_mode,omitempty"`

	// SeenVersion: admin version at the last time the user saved the settings page.
	// Drives ONLY the settings UI's informational "NEW since your last save"
	// badge (nginxconf.PresetIsNew); it no longer gates rendering.  Overwritten
	// with the current version on each save.  The upgrade "don't silently change
	// enforcement" protection is a separate, ack-only value (see below).
	SeenVersion string `yaml:"seen_version,omitempty"`

	// UpgradeReviewPolicy governs what happens to a NEW default-on ENFORCEMENT
	// preset (one that adds a challenge/deny/honeypot -- i.e. tightens what is
	// blocked) that a version bump introduces:
	//
	//   "" / "apply"  -- active immediately, like any shipped default (the
	//                    default for existing installs; preserves the behavior
	//                    after the opt-in gate was removed).
	//   "review"      -- held inert until the operator acknowledges the upgrade
	//                    (see EnforcementReviewedVersion).  config-init writes
	//                    this for fresh installs so a growing operator base is
	//                    not surprised by a tightened ruleset on `dnf upgrade`.
	//
	// The same goes for what a release makes a setting of the operator's own
	// stop that it let through before (nginxconf.HeldPreset.Own).
	//
	// RESCUE / bypass presets are never held under either policy: loosening what
	// passes must not wait on a review (CLAUDE.md: search bots always get
	// through).  An OPT-IN preset is never held either -- turning it on is the
	// consent.
	UpgradeReviewPolicy string `yaml:"upgrade_review_policy,omitempty"`

	// EnforcementReviewedVersion: the admin version whose enforcement changes the
	// operator has acknowledged.  Unlike SeenVersion it advances ONLY on an
	// explicit acknowledge (settings "apply upgrade" / `unmask upgrade-review
	// --apply`), never on an incidental save -- so it does not drift the way the
	// old seen_version gate did.  Under the "review" policy, a tightening preset
	// with an AddedIn newer than this stays inert.  Empty/unparseable = "runs
	// tip" (nothing held), so an existing config that never set it is unaffected.
	EnforcementReviewedVersion string `yaml:"enforcement_reviewed_version,omitempty"`

	// ── runtime ───────────────────────────────────────────
	// Allowlist (IP / CIDR) that passes through challenge / rate_limit (= 4 parallel arrays for the row UI).
	BypassIPs          []string `yaml:"bypass_ips"`
	BypassIPsTitle     []string `yaml:"bypass_ips_title,omitempty"`
	BypassIPsDisabled  []bool   `yaml:"bypass_ips_disabled,omitempty"`
	BypassIPsCreatedAt []int64  `yaml:"bypass_ips_created_at,omitempty"`
	BypassIPsUpdatedAt []int64  `yaml:"bypass_ips_updated_at,omitempty"`
	// IDs of official IP-range preset groups (= Googlebot / Bingbot / OAI etc.)
	// to enable.  Empty → no preset enabled (= no automatic crawler rescue).
	// Group definitions live in nginxconf/iprange.go.
	//
	// Schema matches BypassPathsConfig.EnabledPresets / ProtectedPathsConfig.
	// EnabledPresets so every preset list across the app reads the same way:
	// the user lists what's ON, never what's OFF.  Defaults() seeds this with
	// every shipped group ID so a fresh install still rescues crawlers out of
	// the box; toggling a group OFF in the UI removes its ID from this list.
	//
	// A group listed here rests while the UA filter stops a crawler of it,
	// unless a search engine uses the group too (nginxconf/bypass_lists.go).
	//
	// No omitempty: the default is the full list, so "every group off" has to
	// be written out as an empty list -- left out of the file, it read back
	// as the default and the groups came back on (TestZeroValuesAreKept).
	BypassIPEnabledPresets []string `yaml:"bypass_ip_enabled_presets"`
	// BypassIPAutoFromUA: derive additional enabled presets from the UA-filter
	// tab's standing intent.  A vendor the operator already passes by UA
	// string (its patterns rescued: group mode white, not upstream-disabled)
	// gets its published-range preset enabled automatically -- which flips
	// that vendor to address verification (uarange resolution), so the only
	// visitors whose fate changes are impostors wearing the name.  The
	// derived set is never written back to this file: it is computed at read
	// time (nginxconf.EffectiveBypassIPPresets) so the operator's saved list
	// stays exactly what they wrote.  The age of the address data is not
	// asked: a derived preset behaves as one the operator enabled, and doctor
	// warns once the data is more than 30 days old.  nil / unset = ON.
	BypassIPAutoFromUA *bool `yaml:"bypass_ip_auto_from_ua,omitempty"`
	// SyncInsecureTLS: let the iprange hub pull skip transport certificate
	// verification -- for hosts whose CA bundle cannot verify the hub
	// (legacy trust stores).  The daemon honors it only together with the
	// feed's detached signature: with this set, an unsigned or badly signed
	// document is refused outright, so the trust the transport no longer
	// provides is carried by the content signature instead.  Prefer fixing
	// the trust store; this is the escape hatch when you cannot.
	SyncInsecureTLS bool `yaml:"sync_insecure_tls,omitempty"`
	// SyncRequireSignature: refuse an unsigned feed document even over
	// verified TLS.  Implied by SyncInsecureTLS.  It decides for a hub of
	// your own (sync_hub_url), which may not sign; the published feed is
	// refused without its signature whether or not this is set.
	SyncRequireSignature bool `yaml:"sync_require_signature,omitempty"`
	// SyncHubURL / BrowserMajorsHubURL: where the two hub feeds are pulled
	// from -- the aggregated bypass-IP document and the browser-majors
	// baselines.  Empty = the published documents on unmask.sh, which is
	// what an install wants.  They exist for a self-hosted mirror of the
	// feeds, and for test harnesses: a daemon booted from the defaults
	// otherwise fetches both documents from production on every CI run.
	SyncHubURL          string `yaml:"sync_hub_url,omitempty"`
	BrowserMajorsHubURL string `yaml:"browser_majors_hub_url,omitempty"`
	// SyncDisabled: stop the two scheduled pulls above -- the crawler IP
	// ranges, with the lists the hub keeps beside them (relay and CDN egress,
	// the AI providers' prices), and the browser version baselines -- on a
	// host that should not call out.  What is already here stays in use: the
	// snapshot and the baselines each release ships, or the copies pulled
	// before.  A manual sync from the settings page and `unmask
	// update-iprange -file` still work, and doctor warns as the range data
	// ages (it stays in use: a crawler from an address its vendor added since
	// is judged like any other client).  Toggled from the About tab.
	SyncDisabled bool `yaml:"sync_disabled,omitempty"`
	// BypassIPAutoExcluded: preset IDs the operator explicitly opted OUT of
	// the auto-from-UA derivation (= unchecked an auto-enabled row in the
	// UI).  An excluded preset behaves exactly as before the feature: off
	// unless listed in BypassIPEnabledPresets.
	BypassIPAutoExcluded []string `yaml:"bypass_ip_auto_excluded,omitempty"`
	// IP / CIDR list excluded entirely from statistics (= own monitoring tools,
	// internal probes etc. that would otherwise be dashboard noise).  These IPs
	// skip the challenge AND are dropped from the unmask_minimal access_log, so
	// they never reach the funnel / cookie / crawler aggregation.  Scope: stats +
	// challenge only.  They are NOT ban-exempt — a stats-exclude IP can still be
	// banned (manually or by honeypot/community-bans); only bypass_ips + the
	// crawler presets are the ban allowlist (nginxconf.BypassIPCIDRs vs
	// ChallengeBypassIPCIDRs).
	StatsExcludeIPs []string `yaml:"stats_exclude_ips,omitempty"`
	// StatsExcludeIPsTitle: optional per-entry label, parallel to
	// StatsExcludeIPs by index (same pattern as BypassIPsTitle).  UI-only
	// metadata -- every consumer of the exclusion reads the IP strings alone.
	StatsExcludeIPsTitle []string `yaml:"stats_exclude_ips_title,omitempty"`
	// StatsExcludePrivateNetworks, when on, appends the private-network CIDRs
	// (RFC1918 + loopback + link-local, IPv4 and IPv6) to StatsExcludeIPs at
	// render time — a convenience preset for dropping internal monitoring / LAN
	// noise from the dashboard.  Off by default: an intranet deployment serves
	// real users from private addresses, and StatsExcludeIPs also bypasses the
	// challenge, so turning this on there would drop those users from stats AND
	// stop protecting them.  The operator opts in only on an internet-facing
	// site where private-source traffic is genuinely internal.
	StatsExcludePrivateNetworks bool `yaml:"stats_exclude_private_networks,omitempty"`
	// StatsExcludeGCPLBHC, when on, appends nginxconf.GCPLBHealthCheckCIDRs
	// (Google Cloud's fixed LB health-check ranges) to StatsExcludeIPs at render
	// time -- a convenience preset for a GCP-LB-fronted deployment, where health
	// checks are dashboard noise and must not be challenged (a failed check drops
	// the node).  Off by default: only relevant behind a GCP load balancer.
	StatsExcludeGCPLBHC bool `yaml:"stats_exclude_gcp_lb_hc,omitempty"`
	// AdminAllowedIPs: source-IP allowlist for /admin/* (= the admin UI),
	// enforced at the admin handler layer (AdminIPAllowMiddleware).  Empty =
	// no IP restriction (login + CSRF + login rate-limit still apply).
	// Pairs with AdminAllowedHosts below: this is WHO may connect, that is
	// WHICH hostname exposes the UI.
	AdminAllowedIPs  []string `yaml:"admin_allowed_ips"`
	MetricsAllowFrom []string `yaml:"metrics_allow_from"`
	// Per-entry notes, positionally paired with the lists they annotate (same
	// shape as BypassIPsTitle above).  An address allowlist is unreadable
	// without them: six months on, "10.8.11.1" does not say whose laptop that
	// is, and the only way to find out is to go digging through VPN configs --
	// which is exactly the research an operator has to redo before they dare
	// remove a line.  Empty entries are kept so the index still lines up.
	AdminAllowedIPsTitle   []string `yaml:"admin_allowed_ips_title,omitempty"`
	MetricsAllowFromTitle  []string `yaml:"metrics_allow_from_title,omitempty"`
	AdminAllowedHostsTitle []string `yaml:"admin_allowed_hosts_title,omitempty"`
	// *Disabled: parallel per-row OFF flags for the three lists above (=
	// same convention as the rule-list ExtraDisabled slices).  A disabled row
	// keeps its value in the yml for one-click re-enable but is skipped by
	// every consumer (gates, allow-all detection, the lockout guard).
	AdminAllowedIPsDisabled   []bool `yaml:"admin_allowed_ips_disabled,omitempty"`
	MetricsAllowFromDisabled  []bool `yaml:"metrics_allow_from_disabled,omitempty"`
	AdminAllowedHostsDisabled []bool `yaml:"admin_allowed_hosts_disabled,omitempty"`
	// *CreatedAt / *UpdatedAt: parallel add + last-edit times for the three
	// lists above, same convention as the rule-list slices.  An allowlist entry
	// outlives the reason it was added, and the audit log is pruned (90 days by
	// default), so the row is the only place that can still say when it arrived.
	AdminAllowedIPsCreatedAt   []int64 `yaml:"admin_allowed_ips_created_at,omitempty"`
	MetricsAllowFromCreatedAt  []int64 `yaml:"metrics_allow_from_created_at,omitempty"`
	AdminAllowedHostsCreatedAt []int64 `yaml:"admin_allowed_hosts_created_at,omitempty"`
	AdminAllowedIPsUpdatedAt   []int64 `yaml:"admin_allowed_ips_updated_at,omitempty"`
	MetricsAllowFromUpdatedAt  []int64 `yaml:"metrics_allow_from_updated_at,omitempty"`
	AdminAllowedHostsUpdatedAt []int64 `yaml:"admin_allowed_hosts_updated_at,omitempty"`

	// AdminAllowedHosts: Host header allowlist for /admin/* (= the admin UI).
	// Empty = allow every Host that reaches the admin (= the default; an
	// install without a Host allowlist is exposed under any name nginx
	// proxies through).  When the same nginx serves multiple domains and
	// only one should expose the admin UI, list that domain here.
	// Comparison is case-insensitive and the port suffix (= :443 etc.) is
	// stripped before matching.
	//
	// Notes:
	//   - The challenge surfaces (= /unmask/challenge/, /unmask/_check,
	//     /unmask/_rl/, /unmask/healthz) ignore this list because they must
	//     work on every public-traffic vhost.  Only /admin/* is gated.
	//   - This is an HTTP-layer check inside admin; nginx still proxies
	//     /unmask/* to admin unchanged (= no nginx config involvement).
	AdminAllowedHosts []string `yaml:"admin_allowed_hosts,omitempty"`

	// AdminPublicURL: the address operators open the admin UI at -- scheme,
	// host, and the base path when nginx serves unmask under one
	// ("https://admin.example.com/unmask"; "/admin" is appended) -- for the
	// links the daemon puts in mail: a password-reset or account-setup link,
	// an alert's link to the admin.  The daemon does not otherwise know the
	// name visitors reach it by, and a request's Host header is the client's
	// to set: a reset link built on it would hand the token to whatever host
	// the requester named.  Empty: the first host AdminAllowedHosts names
	// stands in, and when none does a reset mail carries the path alone.
	// Validated by ParseAdminPublicURL.
	AdminPublicURL string `yaml:"admin_public_url,omitempty"`

	// Preset IDs of trusted LBs. Default is empty (= all disabled, secure default).
	// Pick IDs from the presets in nginxconf/lb_iprange.go to enable. Example:
	//   trusted_lb_presets: [gcp]
	// → trust X-Client-JA4 only on requests from the GCP LB IP range.
	TrustedLBPresets []string `yaml:"trusted_lb_presets,omitempty"`

	// Custom definitions for LBs not in the preset list. Merged in parallel
	// with presets into the effective list. Example:
	//   trusted_lb_extra:
	//     - id: "internal-lb"
	//       cidrs: ["10.0.1.0/24"]
	//       header: "$http_x_client_ja4"
	TrustedLBExtra []TrustedLBExtra `yaml:"trusted_lb_extra,omitempty"`

	// TrustedLBRealIP: on native nginx, take the visitor's address from the
	// header the trusted LB / CDN set names it in, the way the gateway
	// container does: http.inc then carries set_real_ip_from for every range
	// of the set and real_ip_header -- X-Forwarded-For with
	// real_ip_recursive on, or CF-Connecting-IP while Cloudflare is the whole
	// set -- so $remote_addr -- the bans, the rate limits, the cookies'
	// binding, the log -- is the visitor behind CloudFront and not
	// CloudFront.  Off by default: it changes nginx for every server block,
	// and an operator who already sets real_ip_header in nginx.conf keeps
	// their own (a second one in http{} is a duplicate-directive error; the
	// render leaves ours out and says so when it finds theirs).  Without
	// effect on the gateway, which does this whenever the set is not empty.
	TrustedLBRealIP bool `yaml:"trusted_lb_realip,omitempty"`

	// CDNEgressExtra: origin-facing ranges of a CDN the hub list does not
	// carry (an Akamai SiteShield map of the operator's own), CIDR or
	// address.  Treated like the listed vendors: an automatic ban is not
	// placed on them (cdn package).
	CDNEgressExtra []string `yaml:"cdn_egress_extra,omitempty"`

	// CDNEgressBan: place automatic bans on a CDN's origin-facing address
	// after all.  Off by default, i.e. such an address is not banned: it is
	// shared by every customer of the CDN, and a site behind one loses its
	// own images and scripts when its CDN is banned.  A site that is behind
	// no CDN may turn this on: a scan arriving through someone's CDN then
	// costs that CDN address a ban, which costs this site nothing.
	CDNEgressBan bool `yaml:"cdn_egress_ban,omitempty"`

	SearchBots       SearchBotsConfig       `yaml:"search_bots"`
	JA4Verdicts      JA4VerdictsConfig      `yaml:"ja4_verdicts"`
	ChallengeTargets ChallengeTargetsConfig `yaml:"challenge_targets"`
	Honeypot         HoneypotConfig         `yaml:"honeypot"`
	Bans             BansConfig             `yaml:"bans,omitempty"`
	ProtectedPaths   ProtectedPathsConfig   `yaml:"protected_paths"`
	BypassPaths      BypassPathsConfig      `yaml:"bypass_paths"`
	Geo              GeoConfig              `yaml:"geo,omitempty"`
	Asn              AsnConfig              `yaml:"asn,omitempty"`
	// CustomRules: the operator's own rules, each a conjunction of
	// conditions over the request (addresses, fingerprints, countries,
	// networks, user agent, path, host) with one action.  Tried in order;
	// the first that holds decides.  Rendered as nginx maps.
	CustomRules   []CustomRule        `yaml:"custom_rules,omitempty"`
	CrawlerVerify CrawlerVerifyConfig `yaml:"crawler_verify,omitempty"`

	// HTTPSRedirect, when on, emits an HTTP->HTTPS 301 at the very top of the
	// rendered server.inc — before any ban / honeypot / challenge gate.  A
	// plaintext request then leaves with a redirect instead of being
	// challenged or meeting a trap's answer.  (A plaintext trip bans nobody
	// either way: a browser says nothing there of where a request came from,
	// nginxlog.TripBannable.)  Behind an X-Forwarded-Proto-terminating LB the
	// scheme is read from that header (via the $unmask_forwarded_proto map,
	// which falls back to $scheme for a direct edge), so it is correct in both
	// topologies.
	//
	// Off by default: turning it on means plaintext requests are no longer
	// inspected at all, which is the operator's call — a site may still serve
	// pages over plain HTTP.
	HTTPSRedirect bool `yaml:"https_redirect,omitempty"`

	// HTTPSRedirectExempt lists requests that must NOT be 301'd even when
	// HTTPSRedirect is on — the redirect fires at the very top of server.inc,
	// so an un-exempted health check or ACME probe gets redirected before any
	// gate sees it.  A load-balancer health check that receives a 301 is a
	// failed check (the LB then drops the node from rotation and its traffic
	// silently stops), and GCP/AWS/k8s health probes reach the backend
	// directly without X-Forwarded-Proto, so $unmask_forwarded_proto falls back
	// to $scheme=http and the redirect fires on them.  ACME (path) and
	// load-balancer health checks (user-agent) ship as default-on presets;
	// custom rules add either axis.  Only consulted when HTTPSRedirect is on.
	HTTPSRedirectExempt HTTPSRedirectExemptConfig `yaml:"https_redirect_exempt,omitempty"`

	// AdvancedEnabled is the master reveal-gate for the standards-based
	// attestation axes below (Web Bot Auth + Privacy Pass).  They are
	// implemented and tested, but few clients/agents in the wild emit the
	// signatures/tokens yet (PAT is effectively Apple-only; Web Bot Auth is a
	// growing set of AI agents), so they stay hidden in the UI and inert until
	// an operator opts in.  Off by default.  When off, WebBotAuthActive /
	// PrivacyPassActive are false regardless of the per-feature Enabled flags,
	// so neither nginx nor the daemon looks at a signature or a token --
	// "off" means off, not just hidden.
	AdvancedEnabled bool              `yaml:"advanced_enabled,omitempty"`
	WebBotAuth      WebBotAuthConfig  `yaml:"web_bot_auth,omitempty"`
	PrivacyPass     PrivacyPassConfig `yaml:"privacy_pass,omitempty"`
}

// WebBotAuthActive reports whether Web Bot Auth signature verification should
// run: the advanced master switch AND the feature's own enable flag.  The
// nginx render and the daemon's check both gate on this, so flipping
// AdvancedEnabled off disables the feature everywhere without touching the
// per-feature config (which is preserved for when it is re-enabled).
func (n Nginx) WebBotAuthActive() bool { return n.AdvancedEnabled && n.WebBotAuth.Enabled }

// PrivacyPassActive reports whether Privacy Pass / PAT verification should run
// (advanced master switch AND the feature's own enable flag).  See
// WebBotAuthActive.
func (n Nginx) PrivacyPassActive() bool { return n.AdvancedEnabled && n.PrivacyPass.Enabled }

// WebBotAuthConfig: Web Bot Auth (= RFC 9421 HTTP Message Signatures
// applied to bot traffic, draft-meunier-web-bot-auth-architecture).
//
// When Enabled, the daemon verifies the Signature / Signature-Input /
// Signature-Agent headers of a request that nginx's gate has sent to it, for
// the challenge or a refusal.  A valid signature with the "web-bot-auth" tag
// has nginx pass the request on to the site instead.
//
// AllowedOperators is an allowlist of agent URL hosts (e.g. "openai.com").
// An empty list is fail-closed -- no signed agent passes (see
// IsOperatorAllowed): a veto-pass that skips the whole challenge pipeline must
// not let every signed request through on an unconfigured install.  Operators
// opt in the agent hosts they trust (preset checkboxes or custom rows in the
// settings UI); operators outside the allowlist still get challenged.
//
// CacheTTLSec caps how long the in-memory directory cache holds a fetched
// JWK set per operator.  Default 3600s.
//
// AllowPrivateNetworks relaxes the directory-fetch SSRF dial guard so an
// operator whose key directory lives on a private / loopback address (= an
// intranet bot platform, or a test rig) can be fetched.  TLS verification,
// the https-only rule, and the redirect refusal stay in force.  Leave false
// unless every allowlisted operator is under your own control: with public
// operators this guard is what stops a forged Signature-Agent from steering
// the daemon's fetch at internal services.
type WebBotAuthConfig struct {
	Enabled              bool     `yaml:"enabled"`
	AllowedOperators     []string `yaml:"allowed_operators,omitempty"`
	CacheTTLSec          int      `yaml:"cache_ttl_sec,omitempty"`
	AllowPrivateNetworks bool     `yaml:"allow_private_networks,omitempty"`
}

// ResolvedCacheTTLSec returns CacheTTLSec or 3600 (= 1h) when unset.
func (w WebBotAuthConfig) ResolvedCacheTTLSec() int {
	if w.CacheTTLSec > 0 {
		return w.CacheTTLSec
	}
	return 3600
}

// IsOperatorAllowed checks the allowlist.  Empty list → no operator passes
// (fail closed): Web Bot Auth is a veto-pass that skips the whole challenge
// pipeline, so an unconfigured allowlist must not let every signed agent
// through.  Operators enable WBA by naming the agent hosts they trust.
func (w WebBotAuthConfig) IsOperatorAllowed(host string) bool {
	if len(w.AllowedOperators) == 0 {
		return false
	}
	for _, op := range w.AllowedOperators {
		if strings.EqualFold(op, host) {
			return true
		}
	}
	return false
}

// OperatorPreset is a well-known Web Bot Auth operator offered as a default-off
// checkbox in the settings UI.  Host is the Signature-Agent URL host matched in
// the allowlist; Label is the display name; Since is the unmask version the
// preset was added in (provenance, like the bypass-IP presets).
type OperatorPreset struct {
	Host  string
	Label string
	Since string
}

// WebBotAuthOperatorPresets are the well-known signed-agent operators surfaced
// as preset checkboxes on the Web Bot Auth tab.  Only operators that actually
// publish an http-message-signatures-directory belong here, so checking one
// reliably lets that operator through.  Checking a preset just adds its Host to
// AllowedOperators; AllowedOperators stays the single source of truth.
//
// Host is the Signature-Agent value (the directory host).  Every entry below
// was confirmed by fetching its /.well-known/http-message-signatures-directory
// (2026-06-24); operators not yet endpoint-confirmed are left out so a checkbox
// never silently fails to match.  Cloudflare curates the canonical registry at
// assets.radar.cloudflare.com/bots/signature-agent-registry.txt.
var WebBotAuthOperatorPresets = []OperatorPreset{
	{Host: "chatgpt.com", Label: "OpenAI ChatGPT", Since: "v0.1"},
	{Host: "shopify.com", Label: "Shopify", Since: "v0.1"},
	{Host: "www.browserbase.com", Label: "Browserbase", Since: "v0.1"},
	{Host: "you.com", Label: "You.com", Since: "v0.1"},
	{Host: "api.anchorbrowser.io", Label: "Anchor Browser", Since: "v0.1"},
	{Host: "api.manus.im", Label: "Manus", Since: "v0.1"},
	{Host: "www.klaviyo.com", Label: "Klaviyo", Since: "v0.1"},
}

// PrivacyPassConfig: Privacy Pass / Private Access Token acceptance (RFC 9577
// HTTP authentication scheme + RFC 9578 issuance).  When Enabled, the daemon
// verifies the "Authorization: PrivateToken" header of a request that nginx's
// gate has sent to the challenge, against the configured trusted issuers; a
// valid, origin-bound token passes the request, so an attested real client
// (e.g. an Apple device presenting a Private Access Token) skips the
// challenge.  Requests without a PrivateToken Authorization header are
// unaffected.
//
// Only the publicly verifiable token type 0x0002 (Blind RSA) is supported: the
// origin checks the issuer's RSASSA-PSS signature with the issuer's public key,
// no issuer secret involved.
//
// Issuers lists the trusted issuer keys.  An empty list means no token can match
// (fail closed): like Web Bot Auth, this is a veto-pass that skips the whole
// challenge pipeline, so trust is explicit -- the operator names the issuers
// (and their published token-keys) they accept.
type PrivacyPassConfig struct {
	Enabled bool `yaml:"enabled"`
	// EnabledIssuerPresets opts in well-known issuer presets by ID (see
	// PrivacyPassIssuerPresets); each contributes its issuer name + embedded
	// token-keys.  Issuers are operator-added custom issuers.
	EnabledIssuerPresets []string            `yaml:"enabled_issuer_presets,omitempty"`
	Issuers              []PrivacyPassIssuer `yaml:"issuers,omitempty"`
}

// PrivacyPassIssuer is one trusted issuer.  Name doubles as the TokenChallenge
// issuer_name (so it must match what the issuance handshake advertises) and the
// dashboard label; Key is the base64 DER SubjectPublicKeyInfo (id-RSASSA-PSS) of
// the issuer's published token-key.
type PrivacyPassIssuer struct {
	Name string `yaml:"name"`
	Key  string `yaml:"key"`
}

// PrivacyPassIssuerPreset is a well-known PAT issuer offered as a default-off
// checkbox.  Unlike Web Bot Auth operators, a PAT issuer's token-key ROTATES
// (Cloudflare ~daily, Fastly ~weekly) and the issuer publishes several at once,
// so a preset carries the issuer name + its directory URL (for the auto-refresh
// follow-up) + an embedded snapshot of the current keys.  ID is the stable value
// stored in EnabledIssuerPresets.
//
// NB: Apple is the ATTESTER, never the issuer -- Safari/iOS PATs are issued by
// Cloudflare / Fastly, so those are the issuers to trust.  Apple's own developer
// guidance points origins at the DEMO issuer directories (demo-pat.issuer.
// cloudflare.com / demo-issuer.private-access-tokens.fastly.com), so those are
// the recommended presets for guaranteed Safari/iOS interop.  The bare host
// pat-issuer.cloudflare.com sits behind Cloudflare Access (403 to every fetch,
// browser or not), but the real production directory IS publicly fetchable at
// the dap. subdomain on the RFC 9578 path -- offered as an extra opt-in preset
// below.  Whether Apple devices redeem against it as a named issuer is not
// Apple-documented, so it stays default-off and is labelled "production".
type PrivacyPassIssuerPreset struct {
	ID           string
	Label        string
	IssuerName   string
	DirectoryURL string
	Since        string
	SnapshotKeys []string // base64 DER SPKI (id-RSASSA-PSS); snapshot, keys rotate
}

// PrivacyPassIssuerPresets: the embedded snapshot.  Keys rotate, so the
// auto-refresh (re-fetch DirectoryURL) keeps them current; the snapshot is the
// offline fallback.
var PrivacyPassIssuerPresets = []PrivacyPassIssuerPreset{
	{
		ID: "cloudflare", Label: "Cloudflare (demo issuer)",
		IssuerName:   "demo-pat.issuer.cloudflare.com",
		DirectoryURL: "https://demo-pat.issuer.cloudflare.com/.well-known/private-token-issuer-directory",
		Since:        "v0.1",
		SnapshotKeys: []string{
			"MIIBUjA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAqEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgKiAwIBMAOCAQ8AMIIBCgKCAQEAnxfH2GkcjixUfLEdbsEIUA3esFG344Z6CLBv7ewu9fqLbM5B-WANwly2qc7BihyirqIV6WDCx4W4EFZf8ExBml-O_J0IAybQCMDD8dpfUksUaSejBgQRDTYUNH4cp3pkSVcb29v73ifzhAin9XQ3Do--r4X_w3UA9-kxiJkhe4EKBBTxsOM0JtL0_y7BY9TaiR87GodVxtp8gKq6-MpA29k7WkhaUjbyrdHLZgjZJvRLLz6piFD2VU1wEx6xAx3r0vdhsE4I9-zIRW1xaHXckJrCL39FpmHTHFTutsIbeJ2dsODDVVnbK3ldw_j5vZtSwF304s-nl_wu6IGkiIN4nQIDAQAB",
			"MIIBUjA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAqEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgKiAwIBMAOCAQ8AMIIBCgKCAQEA8IxteJV_QzGt6hC-mI-_8WKJ6hl20wGKKep2oVqQKY4DYXGhh8EP3wUA56qN14Y9XYBo9lqML96Lc44aoaQYbHpWKmmhDJ8m7nj2j0Ez8_DGldZYucn9E55o2bZ526XWpzVFqLvc1sykgkETdNvY1975MyPSIrEVnqDMWd0M-0wJo-n8pJHXAI3Ci7FaKRdJnyL8vKC22GayQa01J0Ax_jRJSP5nVVPMEOkAcJ7lOiJUwfFsuag4_34YIfehvBJiux5bt0JPPaQumBrhovbH45cfDss-xqQTztOBJ917r2ZcbRsnpZepOMq1tEv6dkQHtKfzBDXRzKJsL_9ShCGYIQIDAQAB",
		},
	},
	{
		ID: "fastly", Label: "Fastly (demo issuer)",
		IssuerName:   "demo-issuer.private-access-tokens.fastly.com",
		DirectoryURL: "https://demo-issuer.private-access-tokens.fastly.com/.well-known/token-issuer-directory",
		Since:        "v0.1",
		SnapshotKeys: []string{
			"MIIBUjA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAqEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgKiAwIBMAOCAQ8AMIIBCgKCAQEApas5ORbANn4ljy4ehZfQVtnb1H_AaOpK5BxQIx1aS3w-8s7luSUPXfqqRwSqyYPFuRB0upGhN3lIEwh-8K_qlQmgscuZQpJEmg8_yMAQ0_mOZqc0LJnpb0IO-AMWefgmgXsJH5lDIUQUCpZkJm5LkGGxubQQWDRkZdgecljCuPFFGPONB7vzQJOK11tn4AuE7xOaW6A7Pm1sGoZNK181L-rDlH5NAX_E1J1C4O5a25tGAvuK73dxN_yBkP4bKJYs1G5CaZpSiHfFmm9QAjW-UNhcZ7c4GLJSxntarZHRqD6fgA3TTUBf0yuAyCtNI7AHHWjxNqqdCnghsF_TKCIRhQIDAQAB",
			"MIIBUjA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAqEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgKiAwIBMAOCAQ8AMIIBCgKCAQEAwjw0cXAwtwbaB0aM95IRVs3RicxQscL3k0iP-Ku7qJJKb9U4dQOIfdSDj3UsYVVv5_bTJ6N9TOaUB4Dilhbsb6uE_FoBR281gXHguPm4l-R1qKKTZq9bcdbKODU7BiAkPNsQ1x7y-8u9JQvDT0-Z5edIrTmIuG1oG7QDrm6WAV-0dXefQZ16rCLc4Hm2qOTvSmkFRdT5IkBCb39hklDcRnG3UKzWa0_VhJHGxZP88q9iBqxRsSN365s72G7i8dYECUl49kv6VtPJTXVriHcHwNA23PazMoxu2nJZerQMTlUlWm0kGOQDZqpxeJ2StVtP8i8klKr8aRq8RayXZgMRVQIDAQAB",
		},
	},
	{
		// Cloudflare's real production issuer.  The bare host
		// pat-issuer.cloudflare.com is behind Cloudflare Access (403), but the
		// directory origins actually fetch lives at the dap. subdomain on the RFC
		// 9578 path and is publicly fetchable.  Keys rotate ~daily (current +
		// previous, published 20:00 UTC), so the live re-fetch is what keeps this
		// usable -- the embedded snapshot is a best-effort offline fallback that
		// goes stale within a day.  Default-off: Apple documents only the demo
		// issuer for origin interop, so prefer "cloudflare" unless you
		// specifically want to verify against Cloudflare's production keys.
		ID: "cloudflare-prod", Label: "Cloudflare (production issuer)",
		IssuerName:   "dap.pat-issuer.cloudflare.com",
		DirectoryURL: "https://dap.pat-issuer.cloudflare.com/.well-known/private-token-issuer-directory",
		Since:        "v0.1",
		SnapshotKeys: []string{
			"MIIBUjA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAqEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgKiAwIBMAOCAQ8AMIIBCgKCAQEAtRBq2jki6stE40DLtVAF9UX1uHPzfiGpwIiLveQMKXPXpCAaSJng2mKlS9rKEERfoc47T5cSBPisAEg9RaSKfWPExnDxCojDFoSzYFEaRNdM7urfAxmb6Q_pmh-C5CwGOf8RAGC1d7ebdq44pRELP3F9W8b8RBmzqBb9npXYTu558riKJjfv7CKJ2EjCoNEVYoBXkjNiPF9SJQnu8N4JhEsNfNC5ggD-RZPj3hmVrxndgAqWFC4keup06lTERWc8QXA2mSDG-zBimnU155oll-gwacgvPbmlhhjx-RHNfplmcVBA0i4l4Qvtgkmxxn3exWzIKhh5XtK_RwbVgL3wTQIDAQAB",
			"MIIBUjA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAqEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgKiAwIBMAOCAQ8AMIIBCgKCAQEAm9eIxS3nZkId7kfQEy1pepKVpYz-iLMxSheJOD0x5n7JbV_ATa3tbR2NuzO7Rm1fQwbqMIxUBivF_rJVyw0zGmwBRUYEzYexxVXPQdkNqyx5IEm2Gd_v0Rhgmx1yNuJ58p7OHPmCn2iUkBaxzIJ6YozyLnfRNZvfNosuvqAr_df2Urm4C1qX5RKS7ut0YxDKgQM79z1Ib7_34MmErZE7-3QQsjCyfmlgCKbW1LAQj1pIu9uXoSGrNb_gxfF5ploNEVpVoUYStGD77VZFKsw54o8gAXiOgNuNZiXonGx9Q8XKraOhqV917joOP5zpVxCMMXTmu9z-D0cHGqlBRgZh8QIDAQAB",
		},
	},
}

// IssuerConfigs maps the enabled presets (each as one config carrying its
// directory URL + snapshot keys -- the verifier fetches the live keys and falls
// back to the snapshot) + the custom issuers into the verifier's settings-free
// IssuerConfig shape.
func (c PrivacyPassConfig) IssuerConfigs() []privacypass.IssuerConfig {
	out := make([]privacypass.IssuerConfig, 0, len(c.Issuers)+len(c.EnabledIssuerPresets))
	enabled := map[string]bool{}
	for _, id := range c.EnabledIssuerPresets {
		enabled[id] = true
	}
	for _, p := range PrivacyPassIssuerPresets {
		if !enabled[p.ID] {
			continue
		}
		out = append(out, privacypass.IssuerConfig{
			Name:         p.IssuerName,
			DirectoryURL: p.DirectoryURL,
			SnapshotKeys: p.SnapshotKeys,
		})
	}
	for _, is := range c.Issuers {
		out = append(out, privacypass.IssuerConfig{Name: is.Name, SPKIB64: is.Key})
	}
	return out
}

// BansConfig: per-source default action for entries on the ban list.  The
// "honeypot" source defers to HoneypotConfig.DefaultAction (= keeps the
// existing knob untouched); "manual" consults this struct.  Values follow the
// rate-limit chain modes: deny / pow_only / pow_then_captcha / captcha_only.
// An empty field falls back to "pow_then_captcha" -- the same chain every
// other unset axis resolves to, so an operator does not have to remember which
// tier is the exception.  The action is what a banned client is shown, not
// whether it gets through: the ban list is read ahead of the pass cookie, so
// a client that solves the chain is shown it again for as long as the ban
// lasts, and an entry made by mistake is undone by removing it.  The operator
// can pick "deny" per row for the blocked page, or captcha_only to drop the
// proof-of-work leg.
//
// The community feed is NOT a ban source here: its entries are never copied
// into unmask_ban (map-only enforcement, and ban.Manager.Start deletes any
// legacy rows), so its action lives on CommunityBans.Action instead.
type BansConfig struct {
	ManualDefaultAction string `yaml:"manual_default_action,omitempty"`
	// Deny-page design (theme / copy preset / colors) moved to BrandingValues
	// (DenyBan*) so it follows the per-site appearance record like the logo.
}

// ResolveAction returns the effective action for a given ban source; callers
// with the whole settings ask Settings.BanAction.  "honeypot" defers to
// honeypotDefault, the honeypot tab's own chain.
// manual falls back to the same chain (pow_then_captcha); unknown sources
// hard-deny.
func (b BansConfig) ResolveAction(source, honeypotDefault string) string {
	resolve := func(v, fallback string) string {
		v = strings.TrimSpace(v)
		if v == "" {
			return fallback
		}
		return v
	}
	switch source {
	case "honeypot":
		return resolve(honeypotDefault, RateChallengePoWThenCaptcha)
	case "manual":
		return resolve(b.ManualDefaultAction, RateChallengePoWThenCaptcha)
	}
	return RateChallengeDeny
}

// GeoConfig: country-based decision axis.  A render-time mmdb walk emits a
// `geo $remote_addr $unmask_country` block into http.inc, so the module
// itself does not link libmaxminddb — admin is the only consumer of the mmdb
// file.
//
// Requires IPGeo.MMDBPath to be configured (= walked at render time).  Rule /
// mmdb changes take effect after `unmask render-nginx && nginx -s reload`.
//
// Model: one rule per country.  Default action for unmatched countries (= the
// long-tail of the world) is `DefaultAction`.  Each rule may also opt the
// country IN or OUT of rate-limit counting independently of its access action.
//
// Action values (= rule-level AND DefaultAction; netAction reads them):
//   - ""               : a rule's inherits DefaultRuleAction; DefaultAction's is skip
//   - "skip"           : no geo intervention (the allowlist marker)
//   - "pow_only"
//   - "captcha_only"
//   - "pow_then_captcha"
//   - "deny"           : 403 immediately, no challenge offered
//
// Evaluation order: country runs AFTER `_bv` cookie pass so a visitor who
// already cleared CAPTCHA is not re-blocked by a country list change.
type GeoConfig struct {
	// DefaultAction: applied to countries that do not match any rule.
	// Empty -> "skip" (= blocklist semantics, the common case).
	// Set to a challenge action or "deny" for allowlist semantics
	// (= the matching rules carry "skip" for the few allowed countries).
	DefaultAction string `yaml:"default_action,omitempty"`
	// DefaultRuleAction: what a REGISTERED rule with a blank action inherits.
	// Distinct from DefaultAction (= unmatched countries): registering a
	// country means "act on it", so the inherit target defaults to a
	// challenge (pow_then_captcha), not to the unmatched behavior.
	DefaultRuleAction string `yaml:"default_rule_action,omitempty"`
	// DefaultRatePerMin: the rate a rule inherits when its own RatePerMin is
	// nil and it does not say skip itself, as AsnConfig.DefaultRatePerMin.  0 -> no
	// default throttle (a non-overriding rule fires its action every request).
	DefaultRatePerMin int `yaml:"default_rate_per_min,omitempty"`
	// Rules: per-country overrides.  Index is meaningless for behavior
	// but stable for UI display.  Disabled rules are persisted but skipped
	// at evaluation time.
	Rules []GeoRule `yaml:"rules,omitempty"`
	// ExemptPaths: paths excluded from the COUNTRY axis only (the ASN axis and
	// every other judgment -- ja4 / honeypot / UA / rate / ban -- still run).
	// For endpoints that legitimately draw overseas traffic (RSS/Atom feeds)
	// that a country policy would otherwise sweep up.  Reuses BypassPath rows.
	ExemptPaths []BypassPath `yaml:"exempt_paths,omitempty"`
}

// BypassIPAutoFromUAEnabled reports whether the auto-from-UA preset
// derivation is on.  Unset means ON: the feature only ever narrows a pass
// the operator already grants (name -> verified address).
func (n Nginx) BypassIPAutoFromUAEnabled() bool {
	return n.BypassIPAutoFromUA == nil || *n.BypassIPAutoFromUA
}

// ResolveExemptPaths filters ExemptPaths by site: an empty Site matches every
// host, a set Site matches only that host.  Order is preserved.
func (g GeoConfig) ResolveExemptPaths(site string) []BypassPath {
	return filterExemptPaths(g.ExemptPaths, site)
}

// CustomRule: one of the operator's own rules (settings -> custom rules).
// A rule is a set of conditions and one action: every condition line must
// hold (AND), and within a line any of its values does (OR).  The action is
// what a match does: monitor counts it and does nothing else, the challenge
// actions name the chain the visitor faces, deny answers 403.  Beside the
// action an optional rate limit counts matching clients per address and
// answers the overflow with RateAction (or the rate limit's own mode).
type CustomRule struct {
	ID         string            `yaml:"id"`                     // stable key the log carries ("cr" + base36 of the creation second)
	Label      string            `yaml:"label,omitempty"`        // the rule's name; optional
	Enabled    bool              `yaml:"enabled"`                // false: kept, not rendered
	Conditions []CustomCondition `yaml:"conditions"`             // all must hold
	Action     string            `yaml:"action"`                 // on every match: monitor / pow_only / captcha_only / pow_then_captcha / deny
	RatePerMin int               `yaml:"rate_per_min,omitempty"` // >0: a rate limit beside the action, per address
	RateAction string            `yaml:"rate_action,omitempty"`  // over the rate limit: "" = the rate limit's own mode, else a chain or deny
	CreatedAt  int64             `yaml:"created_at,omitempty"`   // unix sec the rule was added
	UpdatedAt  int64             `yaml:"updated_at,omitempty"`   // unix sec of the last edit
}

// CustomCondition: one line of a rule -- a kind, the values any of which
// holds, and a note.
type CustomCondition struct {
	Kind   string   `yaml:"kind"`           // ip / ja4 / country / asn / hosting / ua / path / host
	Values []string `yaml:"values"`         // addresses or CIDRs; fingerprints (a trailing * matches a prefix); country codes; AS numbers; hosting companies by their id in the catalog, or "any"; regexes (ua, path); host names
	Memo   string   `yaml:"memo,omitempty"` // the operator's note on this line
	// Unknown: what else a config.yml has on the line.  The rule is not applied
	// (Readable), and a save writes the key back.
	Unknown map[string]any `yaml:",inline"`
}

// The condition kinds, in the order the tab lists them.
const (
	CustomCondIP      = "ip"
	CustomCondJA4     = "ja4"
	CustomCondCountry = "country"
	CustomCondASN     = "asn"
	CustomCondHosting = "hosting"
	CustomCondUA      = "ua"
	CustomCondPath    = "path"
	CustomCondHost    = "host"
)

var CustomConditionKinds = []string{CustomCondIP, CustomCondJA4, CustomCondCountry, CustomCondASN, CustomCondHosting, CustomCondUA, CustomCondPath, CustomCondHost}

// CustomHostingAny is the value of a hosting condition that stands for every
// company of the catalog (HostingProviders), the ones a later release adds
// included.
const CustomHostingAny = "any"

func IsValidCustomConditionKind(k string) bool {
	for _, x := range CustomConditionKinds {
		if x == k {
			return true
		}
	}
	return false
}

// CustomCondIsRegex: the kinds whose values are regexes, one per value --
// a comma inside one is part of the pattern, not a separator.
func CustomCondIsRegex(k string) bool { return k == CustomCondUA || k == CustomCondPath }

// CustomRuleMonitor is the action that only counts.
const CustomRuleMonitor = "monitor"

func IsValidCustomRuleAction(a string) bool {
	switch a {
	case CustomRuleMonitor, GeoActionPoWOnly, GeoActionCaptchaOnly, GeoActionPoWThenCaptcha, GeoActionDeny:
		return true
	}
	return false
}

// IsValidCustomRuleRateAction: what a rule answers over its rate limit --
// "" for the rate limit's own mode (settings -> rate limit), else a chain
// or deny.
func IsValidCustomRuleRateAction(a string) bool {
	switch a {
	case "", GeoActionPoWOnly, GeoActionCaptchaOnly, GeoActionPoWThenCaptcha, GeoActionDeny:
		return true
	}
	return false
}

// HasCondition reports whether the rule can ever match.
func (r CustomRule) HasCondition() bool { return len(r.Conditions) > 0 }

func (r CustomRule) IsChallenge() bool {
	return r.Action == GeoActionPoWOnly || r.Action == GeoActionCaptchaOnly || r.Action == GeoActionPoWThenCaptcha
}
func (r CustomRule) IsCaptcha() bool {
	return r.Action == GeoActionCaptchaOnly || r.Action == GeoActionPoWThenCaptcha
}
func (r CustomRule) IsDeny() bool { return r.Action == GeoActionDeny }

var (
	customRuleIDRE   = regexp.MustCompile(`^[a-z0-9_-]{2,24}$`)
	customRuleJA4RE  = regexp.MustCompile(`^[0-9a-z_]{1,64}\*?$`)
	customRuleCCRE   = regexp.MustCompile(`^[A-Z]{2}$`)
	customRuleHostRE = regexp.MustCompile(`^(?:[a-z0-9._-]{1,253}|\[[0-9a-f:.]+\])$`) // as $host has it
)

// NormalizeCustomCondition trims and validates one line for its kind.  A
// line left with no values is reported as ErrEmptyCondition, for the caller
// to drop.
func NormalizeCustomCondition(c *CustomCondition) error {
	c.Kind = strings.ToLower(strings.TrimSpace(c.Kind))
	if !IsValidCustomConditionKind(c.Kind) {
		return errCustomConditionKind(c.Kind)
	}
	c.Memo = strings.TrimSpace(c.Memo)
	if n := len([]rune(c.Memo)); n > 300 {
		return fmt.Errorf("the memo is %d characters; 300 at most", n)
	}
	vals, seen := c.Values[:0], map[string]bool{}
	for _, v := range c.Values {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		v, err := customCondValue(c.Kind, v)
		if err != nil {
			return err
		}
		// Once is enough, and nginx refuses the same key twice in one map:
		// with "JP, jp" on a line no reload went through, and a restart left
		// the sites without unmask, or without nginx.
		if !seen[v] {
			seen[v] = true
			vals = append(vals, v)
		}
	}
	c.Values = vals
	if len(vals) == 0 {
		return ErrEmptyCondition
	}
	return nil
}

func errCustomConditionKind(kind string) error {
	return fmt.Errorf("kind %q is not one of %s", kind, strings.Join(CustomConditionKinds, ", "))
}

// customCondValue is one value of a condition of this kind as nginx and the
// page have it, or what is wrong with it.
func customCondValue(kind, v string) (string, error) {
	switch kind {
	case CustomCondIP:
		if !strings.Contains(v, "/") {
			if net.ParseIP(v) == nil {
				return "", fmt.Errorf("%q is not an address or CIDR", v)
			}
		} else if _, _, err := net.ParseCIDR(v); err != nil {
			return "", fmt.Errorf("%q is not an address or CIDR", v)
		}
	case CustomCondJA4:
		v = strings.ToLower(v)
		if !customRuleJA4RE.MatchString(v) {
			return "", fmt.Errorf("%q is not a JA4 fingerprint (a trailing * matches a prefix)", v)
		}
	case CustomCondCountry:
		v = strings.ToUpper(v)
		if !customRuleCCRE.MatchString(v) {
			return "", fmt.Errorf("%q is not a two-letter country code", v)
		}
	case CustomCondASN:
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(v), "AS"), 10, 32)
		if err != nil || n == 0 {
			return "", fmt.Errorf("%q is not an AS number", v)
		}
		v = strconv.FormatUint(n, 10)
	case CustomCondHosting:
		if strings.EqualFold(v, CustomHostingAny) {
			return CustomHostingAny, nil
		}
		hp := HostingProviderNamed(v)
		if hp == nil {
			return "", fmt.Errorf("%q is not a hosting company on the list: %s, or %s for all of them", v, strings.Join(HostingProviderIDs(), ", "), CustomHostingAny)
		}
		v = hp.ID
	case CustomCondUA:
		if err := CheckRegex("(?i)" + v); err != nil {
			return "", fmt.Errorf("user-agent pattern %q: %v", v, err)
		}
	case CustomCondPath:
		if err := CheckRegex(v); err != nil {
			return "", fmt.Errorf("path pattern %q: %v", v, err)
		}
	case CustomCondHost:
		v = strings.ToLower(v)
		if !customRuleHostRE.MatchString(v) {
			return "", fmt.Errorf("%q is not a host name", v)
		}
		// The scope picker calls the default scope "default", so the word is
		// easy to type here -- where it would only ever match a request whose
		// Host is literally that.
		if mapReservedWords[v] {
			return "", fmt.Errorf("%q is not a host name: name the site's host (a rule with no host line applies to every site)", v)
		}
	}
	return v, nil
}

// ErrEmptyCondition: a condition line with no values; the caller drops it.
var ErrEmptyCondition = errors.New("empty condition")

// CustomRuleLabelMax is the rule name's limit in characters; the save refuses
// a longer one rather than cutting it, and drafts stay within it.
const CustomRuleLabelMax = 80

// customRuleRateMax is the most requests a minute a rule's rate limit takes.
const customRuleRateMax = 1_000_000

var errCustomRuleNoCondition = errors.New("at least one condition is needed")

func errCustomRuleAction(a string) error {
	return fmt.Errorf("action %q is not one of monitor, pow_only, captcha_only, pow_then_captcha, deny", a)
}

func errCustomRuleRateAction(a string) error {
	return fmt.Errorf("the answer over the rate limit %q is not one of pow_only, captcha_only, pow_then_captcha, deny (or empty for the rate limit's own mode)", a)
}

// NormalizeCustomRule trims and validates a rule in place, as the page saves
// it; the error names the field (the caller names the rule).  Empty condition
// lines are dropped; a rule needs at least one.  Readable is the same for a
// rule of a config.yml.
func NormalizeCustomRule(r *CustomRule) error {
	r.ID = strings.ToLower(strings.TrimSpace(r.ID))
	if r.ID != "" && !customRuleIDRE.MatchString(r.ID) {
		return fmt.Errorf("rule id %q: 2 to 24 letters, digits, - and _", r.ID)
	}
	r.Label = strings.TrimSpace(r.Label)
	if n := len([]rune(r.Label)); n > CustomRuleLabelMax {
		return fmt.Errorf("the name is %d characters; %d at most", n, CustomRuleLabelMax)
	}
	r.Action = strings.TrimSpace(r.Action)
	if !IsValidCustomRuleAction(r.Action) {
		return errCustomRuleAction(r.Action)
	}
	// The rate limit sits beside the action; its own answer means nothing
	// without a rate.
	r.RatePerMin = min(max(r.RatePerMin, 0), customRuleRateMax)
	r.RateAction = strings.TrimSpace(r.RateAction)
	if !IsValidCustomRuleRateAction(r.RateAction) {
		return errCustomRuleRateAction(r.RateAction)
	}
	if r.RatePerMin == 0 {
		r.RateAction = ""
	}
	conds := r.Conditions[:0]
	for i := range r.Conditions {
		c := r.Conditions[i]
		if err := NormalizeCustomCondition(&c); err != nil {
			if errors.Is(err, ErrEmptyCondition) {
				continue
			}
			return fmt.Errorf("condition %d (%s): %w", len(conds)+1, c.Kind, err)
		}
		conds = append(conds, c)
	}
	r.Conditions = conds
	if len(conds) == 0 {
		return errCustomRuleNoCondition
	}
	// A rule has to do something: an answer on a match, a rate limit, or
	// both.  Neither would only count, which the form's two ticks cannot
	// express; the save refuses it.
	if r.Action == CustomRuleMonitor && r.RatePerMin == 0 {
		return errors.New("nothing to do: tick an answer on a match or a rate limit")
	}
	return nil
}

// CustomRuleDraftQuery is the query string that opens the custom-rules tab
// with r filled in as an unsaved draft (/admin/settings/custom-rules/?new=1&...):
// one c=<kind>:<values> per condition line.  Every value is percent-encoded
// so the result is one run of [A-Za-z0-9_.%=&-]: the ask page's linkifier
// stops at anything else.
func CustomRuleDraftQuery(r CustomRule) string {
	// new=1 leads so the page and the ask page's linkifier recognise the
	// path by its prefix; url.Values would sort it among the rest.
	q := url.Values{}
	set := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			q.Set(k, v)
		}
	}
	set("label", r.Label)
	for _, c := range r.Conditions {
		if c.Kind != "" && len(c.Values) > 0 {
			q.Add("c", c.Kind+":"+strings.Join(c.Values, ","))
		}
	}
	set("action", r.Action)
	if r.RatePerMin > 0 {
		set("rate", strconv.Itoa(r.RatePerMin))
		set("rate_action", r.RateAction)
	}
	enc := q.Encode()
	enc = strings.ReplaceAll(enc, "+", "%20")
	enc = strings.ReplaceAll(enc, "~", "%7E")
	if enc == "" {
		return "?new=1"
	}
	return "?new=1&" + enc
}

// CustomRulesGoBy says which of the two address databases the rules that render
// go by: the one of countries, for a condition on the country, and the one of
// networks, for an AS number or a hosting company.
func (n Nginx) CustomRulesGoBy() (country, network bool) {
	for _, r := range n.EnabledCustomRules() {
		c, a := r.GoesBy()
		country, network = country || c, network || a
	}
	return country, network
}

// GoesBy is CustomRulesGoBy for one rule.
func (r CustomRule) GoesBy() (country, network bool) {
	for _, c := range r.Conditions {
		switch c.Kind {
		case CustomCondCountry:
			country = true
		case CustomCondASN, CustomCondHosting:
			network = true
		}
	}
	return country, network
}

// EnabledCustomRules returns the rules that render, in order: the enabled
// ones that can be read (Readable).
func (n Nginx) EnabledCustomRules() []CustomRule {
	var out []CustomRule
	for _, r := range n.CustomRules {
		if !r.Enabled || r.ID == "" {
			continue
		}
		if r, _, err := r.Readable(); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// GeoRule: one country override.
type GeoRule struct {
	Country   string `yaml:"country"`              // ISO 3166-1 alpha-2 (upper-case after save)
	Label     string `yaml:"label,omitempty"`      // operator note (display only; not used in the decision)
	Action    string `yaml:"action,omitempty"`     // see GeoConfig docstring; empty = inherit DefaultRuleAction
	Enabled   bool   `yaml:"enabled"`              // false -> rule kept in yaml but skipped at evaluation
	CreatedAt int64  `yaml:"created_at,omitempty"` // unix sec the row was added
	// UpdatedAt: unix sec of the last edit, 0 while the row is untouched since
	// it was added.
	UpdatedAt int64 `yaml:"updated_at,omitempty"`
	// RatePerMin: throttle this country instead of acting on every request --
	// the by-country sibling of AsnRule.RatePerMin.  nil = inherit
	// GeoConfig.DefaultRatePerMin, no throttle for a rule that skips; explicit
	// *0 = no throttle (the action fires immediately); *N = cap the country at
	// N req/min and apply the action only to the overage.
	RatePerMin *int `yaml:"rate_per_min,omitempty"`
}

// Geo action constants.  Reuses RateChallenge* values for the challenge
// branches so the surrounding chMode plumbing (= challenge.js / dashboard
// pills) needs no special-case for country triggers.
//
// "skip" (= the no-op action) is named "skip" rather than "pass" because
// "pass" suggested an explicit full whitelist to operators.  In reality this
// action just means "this geo rule does not act; the decision chain continues
// to honeypot / BAN / JA4 / UA as usual."  Visitors from a `skip` country
// can still be challenged by downstream axes.
const (
	GeoActionSkip           = "skip"
	GeoActionPoWOnly        = RateChallengePoWOnly
	GeoActionCaptchaOnly    = RateChallengeCaptchaOnly
	GeoActionPoWThenCaptcha = RateChallengePoWThenCaptcha
	GeoActionDeny           = RateChallengeDeny
)

// netAction reads the action a country or network rule is written with:
// lower-cased and trimmed, and one that is no action is taken as none, which
// leaves the row what it inherits.  "block" and "Deny" used to be rendered as
// skip, so the rule was listed as enabled and did nothing.  PatternIssues
// names them.  The words for letting a client be, most of them those of
// another list ("pass" is the operating mode's, "none" a crawler's, "monitor"
// a custom rule's), say what skip does: read as no action, they would have
// the country challenged that the operator let be.
func netAction(word, inherited string) string {
	switch w := strings.ToLower(strings.TrimSpace(word)); {
	case w == "pass" || w == "allow" || w == "none" || w == "off" || w == "monitor":
		return GeoActionSkip
	case w != "" && IsValidGeoAction(w):
		return w
	}
	return inherited
}

// NetActionWord is a country or network rule's action as the page shows it:
// the word the rule is applied with, "" (inherits) for one that is no action.
func NetActionWord(word string) string { return netAction(word, "") }

// IsValidGeoAction validates an action submitted via form / yaml.  Empty
// is allowed (= inherit DefaultAction at evaluation time).
func IsValidGeoAction(a string) bool {
	switch a {
	case "", GeoActionSkip,
		GeoActionPoWOnly, GeoActionCaptchaOnly,
		GeoActionPoWThenCaptcha, GeoActionDeny:
		return true
	}
	return false
}

// ResolvedDefaultAction: empty -> "skip" (= no country-based intervention
// for the long tail of unmatched countries).
func (g GeoConfig) ResolvedDefaultAction() string {
	return netAction(g.DefaultAction, GeoActionSkip)
}

// ResolvedDefaultRuleAction: the inherit target for a registered rule with a
// blank action.  Empty -> pow_then_captcha (registering a country means "act
// on it"; a challenge is the safe default, deny would over-block).
func (g GeoConfig) ResolvedDefaultRuleAction() string {
	return netAction(g.DefaultRuleAction, RateChallengePoWThenCaptcha)
}

// RuleAction: what a registered rule written with word does.
func (g GeoConfig) RuleAction(word string) string {
	return netAction(word, g.ResolvedDefaultRuleAction())
}

// InUse reports whether the country filter is set to do something: it has an
// enabled rule, or a default action for the countries no rule names.
func (g GeoConfig) InUse() bool {
	for i := range g.Rules {
		if g.Rules[i].Enabled && strings.TrimSpace(g.Rules[i].Country) != "" {
			return true
		}
	}
	return g.ResolvedDefaultAction() != GeoActionSkip
}

// EffectiveRatePerMin resolves the rate of a rule written with word and
// override the same way AsnConfig does: an explicit override (incl. 0 = no
// throttle) wins, nil inherits DefaultRatePerMin -- unless the rule itself says
// skip.  Taken by such a rule, the default had the visitors the rule was made
// to let pass meet a limit.  A rule that names no action and skips because the
// tab's default does takes the default rate as well: skip and a rate for all
// the rules is how a filter that only throttles is written.
// Exported because the native render decides per rule whether it goes to the
// immediate-action map or a rate zone.
func (g GeoConfig) EffectiveRatePerMin(word string, override *int) int {
	return ruleRate(word, override, g.DefaultRatePerMin)
}

// ruleRate is the rate of a country's or a network's rule: its own, or the
// default one unless word, its own action, is skip.
func ruleRate(word string, override *int, inherited int) int {
	switch {
	case override != nil:
		return *override
	case NetActionWord(word) == GeoActionSkip:
		return 0
	}
	return inherited
}

// GeoRateRule is one enabled rate-mode country rule: the country, the
// per-minute cap, and the resolved over-limit action.  The by-country sibling
// of AsnRateRule.
type GeoRateRule struct {
	Country    string
	RatePerMin int
	Action     string // resolved ("" -> DefaultRuleAction)
}

// RateRules returns every enabled rule whose EFFECTIVE rate is >0 -- what the
// native rate-zone render and the settings UI enumerate.  Rules with an
// effective rate of 0 stay with the ordinary immediate-action country map.
func (g GeoConfig) RateRules() []GeoRateRule {
	var out []GeoRateRule
	for i := range g.Rules {
		r := &g.Rules[i]
		cc := strings.ToUpper(strings.TrimSpace(r.Country))
		if !r.Enabled || cc == "" {
			continue
		}
		rate := g.EffectiveRatePerMin(r.Action, r.RatePerMin)
		if rate <= 0 {
			continue
		}
		out = append(out, GeoRateRule{Country: cc, RatePerMin: rate, Action: g.RuleAction(r.Action)})
	}
	return out
}

// LookupRule returns the enabled rule for the given uppercase country code,
// or nil if none / disabled.  Linear scan — rule count is expected to be
// small (= dozens), so building a map is not worth the alloc.
func (g GeoConfig) LookupRule(country string) *GeoRule {
	for i := range g.Rules {
		r := &g.Rules[i]
		if r.Enabled && r.Country == country {
			return r
		}
	}
	return nil
}

// AsnConfig: autonomous-system-number decision axis, the by-network sibling of
// GeoConfig.  Where geo answers "which country is this IP in", ASN answers
// "which network operator", which is the granularity operators actually need:
// a country block is too coarse (can't block a cloud/VPS provider without
// blocking a whole country), so ASN rules target the data-center / bulletproof
// / rotating-proxy networks that host scrapers (AS16509 Amazon, AS14061
// DigitalOcean, ...) while leaving the residential ISPs of the same country
// untouched.
//
// Requires IPGeo.MMDBASNPath (= the ASN mmdb).  Without it the axis is inert
// (no CIDRs are emitted), so
// an install that configured only the country db never fires ASN rules -- a
// warning is surfaced in `unmask doctor` and the settings UI.
//
// Actions, evaluation order, and the challenge chain reuse the geo machinery
// verbatim (GeoAction* / severityFromAction / chMode) -- an ASN rule is just a
// geo rule keyed by AS number instead of country code.  Crucially the axis
// runs AFTER the bypass-IP check (published crawler ranges), so blocking a
// cloud ASN never challenges Googlebot/GPTBot (they pass on their vendor
// ranges first): the search-bot-safety rule holds.
type AsnConfig struct {
	// DefaultAction: applied to networks that match no rule.  Empty -> "skip"
	// (= blocklist semantics, the common case).
	DefaultAction string `yaml:"default_action,omitempty"`
	// DefaultRuleAction: what a REGISTERED rule/provider with a blank action
	// inherits.  Distinct from DefaultAction (= unmatched networks):
	// registering a network means "act on it", so the inherit target defaults
	// to a challenge (pow_then_captcha), not to the unmatched behavior.
	DefaultRuleAction string `yaml:"default_rule_action,omitempty"`
	// DefaultRatePerMin: the rate a rule/provider inherits when its own
	// RatePerMin is nil and it does not say skip itself.  0 -> no
	// default throttle (a non-overriding rule fires its action every request).
	// Set to N to throttle every network a rule acts on to N req/min by default.
	DefaultRatePerMin int `yaml:"default_rate_per_min,omitempty"`
	// Providers: enabled entries from the built-in hosting-provider catalog
	// (asncatalog.go).  Each names a provider (Amazon, Microsoft, ...) whose
	// ASNs are matched by organization name -- one entry covers all of a
	// provider's networks.  Enabling every provider is the "block all major
	// data centers" posture.
	Providers []AsnProviderSel `yaml:"providers,omitempty"`
	// Rules: custom per-network overrides — an exact AS number, or a free
	// organization-name substring, keyed by whichever field is set.
	Rules []AsnRule `yaml:"rules,omitempty"`
	// ExemptPaths: paths excluded from the ASN axis only (the country axis and
	// every other judgment -- ja4 / honeypot / UA / rate / ban -- still run).
	// For endpoints that legitimately draw datacenter bots -- RSS/Atom feeds
	// pulled by Feedly / Inoreader from AWS/GCP.  Reuses BypassPath rows.
	ExemptPaths []BypassPath `yaml:"exempt_paths,omitempty"`
	// CloudHerdDisabled turns off the rule on herds from a cloud (package
	// cloudherd): one browser that comes from dozens of a catalog provider's
	// addresses within a day, and hardly ever from a search or another site,
	// is asked for a CAPTCHA where the proof of work alone would have let it
	// in.  On by default (a tightening added in CloudHerdAddedIn, held for
	// review on an install that reviews its upgrades).  It is no rule on a
	// network: a provider an enabled row or a custom rule above is about is
	// that row's, and so is one with the action skip.
	CloudHerdDisabled bool `yaml:"cloud_herd_disabled,omitempty"`
}

// CloudHerdAddedIn: the release that turned the rule on herds from a cloud on,
// for the upgrade review.
const CloudHerdAddedIn = "v0.1.64"

// CloudHerdEnabled: the rule on herds from a cloud is on (the default).
// Whether it is in force also depends on the upgrade review:
// nginxconf.CloudHerdActive.
func (a AsnConfig) CloudHerdEnabled() bool { return !a.CloudHerdDisabled }

// ResolveExemptPaths filters ExemptPaths by site: an empty Site matches every
// host, a set Site matches only that host.  Order is preserved.
func (a AsnConfig) ResolveExemptPaths(site string) []BypassPath {
	return filterExemptPaths(a.ExemptPaths, site)
}

// CrawlerVerifyConfig controls forward-confirmed reverse-DNS (rDNS) crawler
// authentication (crawlerverify pkg).  When Enabled, a visitor whose UA claims a
// verifiable crawler (Googlebot/Bingbot/...) is checked against the vendor's
// published rDNS, and the address of a forgery is banned with ForgedAction.
// Nothing follows from a genuine one: it is let through by its range or by its
// name, as without the check.
// Verification is asynchronous (never blocks the request), so this adds no
// request latency -- see crawlerverify's load discipline.
type CrawlerVerifyConfig struct {
	Enabled      bool   `yaml:"enabled,omitempty"`
	ForgedAction string `yaml:"forged_action,omitempty"` // GeoAction*; empty -> pow_then_captcha (safe default)
	// DisabledCrawlers: crawler names (crawlerverify.Crawlers) the operator
	// turned OFF individually -- e.g. a range preset already covers Googlebot, so
	// rDNS for it is redundant.  Empty = every catalog crawler is verified.
	DisabledCrawlers []string `yaml:"disabled_crawlers,omitempty"`
}

// CrawlerActive reports whether rDNS should verify the named crawler (i.e. the
// operator has not turned it off).  Case-insensitive.
func (c CrawlerVerifyConfig) CrawlerActive(name string) bool {
	for _, d := range c.DisabledCrawlers {
		if strings.EqualFold(strings.TrimSpace(d), name) {
			return false
		}
	}
	return true
}

// ResolvedForgedAction is the action applied to a proven-forged crawler.  An
// unset/invalid value defaults to pow_then_captcha (challenge, not deny) so an
// operator enabling the axis never hard-blocks by accident.
func (c CrawlerVerifyConfig) ResolvedForgedAction() string {
	if c.ForgedAction == "" || !IsValidGeoAction(c.ForgedAction) || c.ForgedAction == GeoActionSkip {
		return GeoActionPoWThenCaptcha
	}
	return c.ForgedAction
}

// AsnProviderSel: one enabled catalog provider + the action to apply to it.
type AsnProviderSel struct {
	ID         string `yaml:"id"`                     // HostingProviders[].ID
	Action     string `yaml:"action,omitempty"`       // GeoAction*; empty = inherit DefaultAction
	RatePerMin *int   `yaml:"rate_per_min,omitempty"` // nil = inherit DefaultRatePerMin; *0 = no throttle; *N = throttle (see AsnRule)
	Enabled    bool   `yaml:"enabled"`
}

// AsnRule: one custom autonomous-system override.  Exactly one of ASN / Org
// identifies the target: ASN is an exact number, Org is a case-insensitive
// organization-name substring (covers every ASN of a network operator without
// listing their numbers).
type AsnRule struct {
	ASN    uint   `yaml:"asn,omitempty"`    // exact AS number (0 -> this is an Org rule)
	Org    string `yaml:"org,omitempty"`    // organization-name substring (empty -> this is an ASN rule)
	Label  string `yaml:"label,omitempty"`  // operator note (display only)
	Action string `yaml:"action,omitempty"` // GeoAction*; empty = inherit DefaultAction
	// RatePerMin selects the "rate" (throttle) mode, mirroring how Action inherits
	// DefaultAction:
	//   nil (unset) -> inherit AsnConfig.DefaultRatePerMin (none for a rule that skips)
	//   *0          -> no throttle (Action fires on every request)
	//   *N          -> throttle this network to N req/min, Action on the overage
	RatePerMin *int  `yaml:"rate_per_min,omitempty"`
	Enabled    bool  `yaml:"enabled"`              // false -> kept in yaml but skipped at evaluation
	CreatedAt  int64 `yaml:"created_at,omitempty"` // unix sec the row was added
	// UpdatedAt: unix sec of the last edit, 0 while the row is untouched since
	// it was added.
	UpdatedAt int64 `yaml:"updated_at,omitempty"`
}

// ResolvedDefaultAction: empty -> "skip" (no ASN intervention for the long
// tail of unmatched networks).
func (a AsnConfig) ResolvedDefaultAction() string {
	return netAction(a.DefaultAction, GeoActionSkip)
}

// ResolvedDefaultRuleAction: the inherit target for a registered rule /
// provider with a blank action.  Empty -> pow_then_captcha (enabling a
// network entry means "act on it"; a challenge is the safe default).
func (a AsnConfig) ResolvedDefaultRuleAction() string {
	return netAction(a.DefaultRuleAction, RateChallengePoWThenCaptcha)
}

// RuleAction: what a registered rule or provider written with word does.
func (a AsnConfig) RuleAction(word string) string {
	return netAction(word, a.ResolvedDefaultRuleAction())
}

// ResolveAction returns the action to apply to a visitor resolved to the
// given AS number + organization name, or "" when no enabled rule/provider
// matches (= this axis stays silent, other axes decide).  Precedence: an
// exact-ASN custom rule wins over an org match (custom or provider), because
// it is the more specific target; among matches the strongest is not chosen
// here — axes compose by max-severity elsewhere, and within the ASN axis a
// single winning action is enough.  The resolved action
// resolves "" -> DefaultAction.
func (a AsnConfig) ResolveAction(asn uint, org string) (action string, matched bool) {
	action, _, matched = a.ResolveRule(asn, org)
	return action, matched
}

// EffectiveRatePerMin resolves the rate of a rule or provider written with
// word and override, mirroring how "" action inherits DefaultRuleAction: an
// explicit *value (incl. 0 = "no throttle") -> that value, nil ->
// DefaultRatePerMin, and none for an entry that says skip itself (see
// GeoConfig.EffectiveRatePerMin).
func (a AsnConfig) EffectiveRatePerMin(word string, override *int) int {
	return ruleRate(word, override, a.DefaultRatePerMin)
}

// ResolveRule is ResolveAction plus the matched rule/provider's EFFECTIVE
// RatePerMin (its override, else DefaultRatePerMin).  ratePerMin>0 selects the
// "rate" mode: the caller throttles the network to that many requests/min and
// applies action only to the overage.
func (a AsnConfig) ResolveRule(asn uint, org string) (action string, ratePerMin int, matched bool) {
	// A registered row's blank action inherits DefaultRuleAction -- NOT the
	// unmatched-network DefaultAction (a registered row exists to act).
	resolve := a.RuleAction
	// 1. exact AS number custom rule (most specific).
	if asn != 0 {
		for i := range a.Rules {
			r := &a.Rules[i]
			if r.Enabled && r.ASN == asn && r.Org == "" {
				return resolve(r.Action), a.EffectiveRatePerMin(r.Action, r.RatePerMin), true
			}
		}
	}
	// 2. org-substring custom rule.
	for i := range a.Rules {
		r := &a.Rules[i]
		if r.Enabled && r.Org != "" && OrgMatchesAny(org, []string{r.Org}) {
			return resolve(r.Action), a.EffectiveRatePerMin(r.Action, r.RatePerMin), true
		}
	}
	// 3. enabled catalog provider (its AS numbers or org match).
	for i := range a.Providers {
		p := &a.Providers[i]
		if !p.Enabled {
			continue
		}
		hp := HostingProviderByID(p.ID)
		if hp != nil && hp.Matches(asn, org) {
			return resolve(p.Action), a.EffectiveRatePerMin(p.Action, p.RatePerMin), true
		}
	}
	return "", 0, false
}

// AsnRateRule is one enabled rate-mode rule (RatePerMin>0): its target (exact
// AS number XOR org substring), the per-minute cap, and the resolved over-limit
// action.  The by-network sibling of a rate zone.
type AsnRateRule struct {
	ASN        uint
	Org        string
	RatePerMin int
	Action     string // resolved ("" -> DefaultAction)
}

// RateRules returns every enabled rule/provider whose EFFECTIVE rate (override
// or DefaultRatePerMin) is >0 -- what the native rate-zone render (one
// limit_req_zone per entry, keyed on ipgeo.ASNRateCIDRs) and the settings UI
// enumerate.  A provider expands to one entry per OrgPattern and one per AS
// number of its own.  Entries with an
// effective rate of 0 stay with the ordinary immediate-action geo block
// (EnabledASNRules / EnabledOrgPatterns).
func (a AsnConfig) RateRules() []AsnRateRule {
	act := a.RuleAction
	var out []AsnRateRule
	for i := range a.Rules {
		r := &a.Rules[i]
		if r.Enabled && (r.ASN != 0 || r.Org != "") && a.EffectiveRatePerMin(r.Action, r.RatePerMin) > 0 {
			out = append(out, AsnRateRule{ASN: r.ASN, Org: r.Org, RatePerMin: a.EffectiveRatePerMin(r.Action, r.RatePerMin), Action: act(r.Action)})
		}
	}
	for i := range a.Providers {
		p := &a.Providers[i]
		if !p.Enabled {
			continue
		}
		rate := a.EffectiveRatePerMin(p.Action, p.RatePerMin)
		if rate <= 0 {
			continue
		}
		if hp := HostingProviderByID(p.ID); hp != nil {
			for _, pat := range hp.OrgPatterns {
				out = append(out, AsnRateRule{Org: pat, RatePerMin: rate, Action: act(p.Action)})
			}
			for _, n := range hp.ASNs {
				out = append(out, AsnRateRule{ASN: n, RatePerMin: rate, Action: act(p.Action)})
			}
		}
	}
	return out
}

// EnabledOrgPatterns returns every org-name substring that an enabled rule or
// provider matches on, paired with its resolved action, for the native render
// walk.  Exact-ASN rules are returned separately by EnabledASNRules.
func (a AsnConfig) EnabledOrgPatterns() []struct {
	Pattern string
	Action  string
} {
	var out []struct {
		Pattern string
		Action  string
	}
	add := func(pat, act string) {
		out = append(out, struct {
			Pattern string
			Action  string
		}{pat, a.RuleAction(act)})
	}
	for i := range a.Rules {
		// Effective-rate>0 rules are the "throttle" mode -- they render as a rate
		// zone (RateRules), NOT the immediate-action geo block, so skip them here.
		if r := &a.Rules[i]; r.Enabled && r.Org != "" && a.EffectiveRatePerMin(r.Action, r.RatePerMin) == 0 {
			add(r.Org, r.Action)
		}
	}
	for i := range a.Providers {
		p := &a.Providers[i]
		if !p.Enabled || a.EffectiveRatePerMin(p.Action, p.RatePerMin) > 0 { // rate providers -> rate zone, not here
			continue
		}
		if hp := HostingProviderByID(p.ID); hp != nil {
			for _, pat := range hp.OrgPatterns {
				add(pat, p.Action)
			}
		}
	}
	return out
}

// EnabledASNRules returns the enabled exact-AS-number custom rules with their
// resolved actions, for the native render walk.
func (a AsnConfig) EnabledASNRules() []struct {
	ASN    uint
	Action string
} {
	var out []struct {
		ASN    uint
		Action string
	}
	for i := range a.Rules {
		r := &a.Rules[i]
		// Skip effective-rate>0 rules -- they render as a rate zone (RateRules),
		// not the immediate-action geo block (see EnabledOrgPatterns).
		if r.Enabled && r.ASN != 0 && r.Org == "" && a.EffectiveRatePerMin(r.Action, r.RatePerMin) == 0 {
			out = append(out, struct {
				ASN    uint
				Action string
			}{r.ASN, a.RuleAction(r.Action)})
		}
	}
	return out
}

// EnabledProviderASNs returns the AS numbers of the enabled catalog providers
// (HostingProvider.ASNs) with each provider's resolved action, for the native
// render walk.  They rank as the provider does in ResolveRule: below every
// custom rule, the org-substring ones included, so the walk places them after
// EnabledOrgPatterns rather than with the exact-AS custom rules.
func (a AsnConfig) EnabledProviderASNs() []struct {
	ASN    uint
	Action string
} {
	var out []struct {
		ASN    uint
		Action string
	}
	for i := range a.Providers {
		p := &a.Providers[i]
		if !p.Enabled || a.EffectiveRatePerMin(p.Action, p.RatePerMin) > 0 { // rate providers -> rate zone, not here
			continue
		}
		hp := HostingProviderByID(p.ID)
		if hp == nil {
			continue
		}
		act := a.RuleAction(p.Action)
		for _, n := range hp.ASNs {
			out = append(out, struct {
				ASN    uint
				Action string
			}{n, act})
		}
	}
	return out
}

// AsnWalkEntry is one target of the native render's $unmask_asn walk, with
// the action its key gets in the $unmask_asn_action map.
type AsnWalkEntry struct {
	ASN        uint   // an exact AS number: a custom rule's, or a provider's own
	OrgPattern string // or an organization-name substring
	Provider   bool   // a provider's own AS number, ranked under every custom rule
	Action     string // the resolved immediate action; skip for a throttled entry
	RatePerMin int    // a throttled entry's rate, 0 for the others
}

// WalkEntries lists what the native render walks the ASN database for, in
// the order the walk ranks them -- the exact-AS custom rules, then the
// org-substring rules and the providers' org patterns, then the providers'
// own AS numbers, as EnabledASNRules, EnabledOrgPatterns and
// EnabledProviderASNs list them -- with the throttled entries among them.
//
// A throttled entry (an effective RatePerMin above 0) acts on the overage
// only, through its rate zone (RateRules), and lets the requests under its
// cap through, so its key maps to skip.  Left out of the walk, as the three
// lists leave it, its network resolved to no key at all and took
// DefaultAction -- the action for networks no rule names, a CAPTCHA, say --
// on every request under the cap.
func (a AsnConfig) WalkEntries() []AsnWalkEntry {
	entry := func(raw string, override *int) AsnWalkEntry {
		if rate := a.EffectiveRatePerMin(raw, override); rate > 0 {
			return AsnWalkEntry{Action: GeoActionSkip, RatePerMin: rate}
		}
		return AsnWalkEntry{Action: a.RuleAction(raw)}
	}
	var out []AsnWalkEntry
	for i := range a.Rules {
		if r := &a.Rules[i]; r.Enabled && r.ASN != 0 && r.Org == "" {
			e := entry(r.Action, r.RatePerMin)
			e.ASN = r.ASN
			out = append(out, e)
		}
	}
	for i := range a.Rules {
		if r := &a.Rules[i]; r.Enabled && r.Org != "" {
			e := entry(r.Action, r.RatePerMin)
			e.OrgPattern = r.Org
			out = append(out, e)
		}
	}
	var providers []*HostingProvider
	var entries []AsnWalkEntry
	for i := range a.Providers {
		p := &a.Providers[i]
		if !p.Enabled {
			continue
		}
		if hp := HostingProviderByID(p.ID); hp != nil {
			providers = append(providers, hp)
			entries = append(entries, entry(p.Action, p.RatePerMin))
		}
	}
	for i, hp := range providers {
		for _, pat := range hp.OrgPatterns {
			e := entries[i]
			e.OrgPattern = pat
			out = append(out, e)
		}
	}
	for i, hp := range providers {
		for _, n := range hp.ASNs {
			e := entries[i]
			e.ASN, e.Provider = n, true
			out = append(out, e)
		}
	}
	return out
}

// HasEnabled reports whether any provider or rule is enabled (= the axis is
// active).  Used to skip the render walk entirely when nothing is configured.
func (a AsnConfig) HasEnabled() bool {
	for i := range a.Providers {
		if a.Providers[i].Enabled {
			return true
		}
	}
	for i := range a.Rules {
		if a.Rules[i].Enabled {
			return true
		}
	}
	return false
}

// InUse is GeoConfig.InUse for the ASN filter: an enabled provider or rule, or
// a default action for the networks none of them names.
func (a AsnConfig) InUse() bool {
	return a.HasEnabled() || a.ResolvedDefaultAction() != GeoActionSkip
}

// BypassPathsConfig: allowlisted paths (= bypass all unmask checks per path).
//
// Use case: register paths where unmask challenge would break things —
// static / api / health / .well-known etc. Makes it easy to keep the whole
// site under unmask while excluding specific paths.
//
// Scope (= matching access bypasses all features):
//   - JA4 verdict bot detection → passthrough
//   - honeypot → passthrough (= no ban record)
//   - protected paths → passthrough
//   - rate limit (= not counted in the $rate_limit_key map)
//
// v2 layout (= multi-site phase 2): Paths is a flat struct slice; each row
// carries an optional `site` filter -- empty applies to all sites, a string
// applies only when the visitor's `$host` equals that value.  Replaces the
// pre-v2 parallel-array form (Extra / ExtraTitle / ExtraDisabled /
// ExtraCreatedAt / ExtraSite).
type BypassPathsConfig struct {
	// EnabledPresets / DisabledPresets record the operator's DEVIATIONS from
	// each preset's factory default (= nginxconf BypassPathGroup.DefaultOn):
	//
	//   - EnabledPresets:  default-OFF presets the operator turned ON
	//   - DisabledPresets: default-ON presets the operator turned OFF
	//
	// A preset in neither list follows its code-declared default, so a preset
	// added in a later version brings its own default to existing installs
	// without any config migration.  Resolution lives in
	// nginxconf.EffectiveBypassPathPresets; the settings
	// save writes only deviations (a choice that matches the default is stored
	// as nothing).  Unknown IDs on either list are ignored.
	EnabledPresets  []string `yaml:"enabled_presets,omitempty"`
	DisabledPresets []string `yaml:"disabled_presets,omitempty"`
	// Paths: per-row custom bypass entries.  Order is preserved (= operator-
	// edited).  See BypassPath for the per-row fields.
	Paths []BypassPath `yaml:"paths,omitempty"`
}

// BypassPath: one custom bypass row.  Site is the v2 multi-site filter:
// empty = applies to all sites, a host string = applies only when the
// request's normalized site equals that value.
type BypassPath struct {
	Path      string `yaml:"path"`
	Title     string `yaml:"title,omitempty"`
	Disabled  bool   `yaml:"disabled,omitempty"`
	CreatedAt int64  `yaml:"created_at,omitempty"`
	// UpdatedAt: unix sec of the last edit, 0 while the row is untouched since
	// it was added.
	UpdatedAt int64  `yaml:"updated_at,omitempty"`
	Site      string `yaml:"site,omitempty"`
	// SafeMethodsOnly: the row passes GET, HEAD and OPTIONS only; any other
	// method on the path is judged as usual.  Unset, the row passes every
	// method -- an API takes its POSTs.  A path that is only ever fetched (a
	// feed, a text file) wants it set: a body sent there is then judged before
	// it reaches whatever serves the path.  Read by bypass_paths.paths; the
	// per-axis exempt-path lists share this struct and do not read it.
	SafeMethodsOnly bool `yaml:"safe_methods_only,omitempty"`
}

// ResolvePaths returns the BypassPath rows whose Site matches the requested
// site identifier.  Empty Site matches every site (= the "all sites" rule);
// otherwise only the exact match is returned.  Order is preserved.
func (b BypassPathsConfig) ResolvePaths(site string) []BypassPath {
	out := make([]BypassPath, 0, len(b.Paths))
	for _, p := range b.Paths {
		if p.Site == "" || p.Site == site {
			out = append(out, p)
		}
	}
	return out
}

// filterExemptPaths: shared site filter for the per-axis exempt-path lists
// (GeoConfig.ExemptPaths / AsnConfig.ExemptPaths).  Same semantics as
// BypassPathsConfig.ResolvePaths: an empty Site matches every host, a set
// Site matches only that host.  Order is preserved.
func filterExemptPaths(rows []BypassPath, site string) []BypassPath {
	out := make([]BypassPath, 0, len(rows))
	for _, p := range rows {
		if p.Site == "" || p.Site == site {
			out = append(out, p)
		}
	}
	return out
}

// HTTPSRedirectExemptConfig: which requests skip the HTTP->HTTPS 301.  Same
// deviation model as BypassPathsConfig — EnabledPresets/DisabledPresets record
// only departures from each preset's factory default (nginxconf
// RedirectExemptGroup.DefaultOn), and Rules holds custom per-row exemptions.
// A missing exemption is the dangerous state (a 301'd health check drops the
// node), so a default-on exemption applies immediately on upgrade.
type HTTPSRedirectExemptConfig struct {
	EnabledPresets  []string                  `yaml:"enabled_presets,omitempty"`
	DisabledPresets []string                  `yaml:"disabled_presets,omitempty"`
	Rules           []HTTPSRedirectExemptRule `yaml:"rules,omitempty"`
}

// HTTPSRedirectExemptRule: one custom exemption row.  Type selects the match
// axis: "path" tests $request_uri (like a bypass path), "ua" tests
// $http_user_agent case-insensitively (for load-balancer / monitor probes that
// vary the path but keep a stable user-agent).  Pattern is a PCRE regex.
type HTTPSRedirectExemptRule struct {
	Type      string `yaml:"type"` // "path" | "ua"
	Pattern   string `yaml:"pattern"`
	Title     string `yaml:"title,omitempty"`
	Disabled  bool   `yaml:"disabled,omitempty"`
	CreatedAt int64  `yaml:"created_at,omitempty"`
	// UpdatedAt: unix sec of the last edit, 0 while the row is untouched since
	// it was added.
	UpdatedAt int64 `yaml:"updated_at,omitempty"`
}

// ProtectedPathsConfig: protected-paths feature. Forces CAPTCHA / PoW / strict
// when a specific path is visited. Difference vs honeypot:
//
//	honeypot       : "if you step on the trap → persistent IP BAN affecting
//	                 every subsequent path"
//	protected path : "visitors hitting here are human-verified; only that
//	                 path is affected"
//
// Designed for real human admins to pass via CAPTCHA (= transparent admin
// gate / important-path protection).  Rows are a flat struct slice with a
// per-row Site filter.  Mode == action: a row's / preset's Mode maps 1:1 to a
// challenge chain (pow / captcha / pow_then_captcha) with no separate chMode,
// default-action, or rate-limit-linkage layer (removed in the redesign).
type ProtectedPathsConfig struct {
	// EnabledPresets: explicit opt-in list of preset group IDs to enable.
	// nil / [] mean "no preset enabled"; a file without the key gets the
	// default, which turns on the one group that gates unmask's own admin
	// ("unmask").  The others (common-admin etc.) stay a deliberate operator
	// choice: turning one on inserts a challenge before the site's own login.
	//
	// No omitempty: with "unmask" on by default, "no preset" has to be
	// written out as an empty list, or it reads back as the default and the
	// preset the operator switched off is on again (TestZeroValuesAreKept).
	EnabledPresets []string `yaml:"enabled_presets"`
	// Paths: per-row custom protected entries.  See ProtectedPath for the
	// per-row fields.
	Paths []ProtectedPath `yaml:"paths,omitempty"`
	// PresetMode: per-preset mode override (preset ID → "pow" | "captcha" |
	// "pow_then_captcha").  Absent / empty for a preset = inherit DefaultMode.
	// Applied to every rule in the group by EffectiveProtectedPathRules.
	PresetMode map[string]string `yaml:"preset_mode,omitempty"`
	// DefaultMode: what a row or preset whose own mode is blank runs -- the
	// same "registered rule with a blank action inherits this" knob the geo and
	// ASN tabs call DefaultRuleAction, so the protected tab is no longer the one
	// axis without a settable default.  Empty resolves to ProtectedModeDefault
	// (pow_then_captcha), which is what a blank row ran before this existed, so
	// an install that never sets it is unchanged.
	//
	// Deliberately NOT the old default_action this replaces: that one OVERRODE
	// each path's mode (making the per-row picker decorative) and, when itself
	// unset, inherited from the unrelated rate-limit tab -- so the admin gate's
	// behaviour could change because another tab was edited.  This only fills in
	// a blank; an explicit mode on the row or preset always wins, and nothing
	// outside this tab feeds it.
	DefaultMode string `yaml:"default_mode,omitempty"`
}

// ProtectedPath: one custom protected-path row.  Mode is both the match mode
// and the action: "pow" / "captcha" / "pow_then_captcha" maps directly to the
// challenge chain served for the path.
type ProtectedPath struct {
	Path      string `yaml:"path"`
	Title     string `yaml:"title,omitempty"`
	Mode      string `yaml:"mode,omitempty"`
	Disabled  bool   `yaml:"disabled,omitempty"`
	CreatedAt int64  `yaml:"created_at,omitempty"`
	// UpdatedAt: unix sec of the last edit, 0 while the row is untouched since
	// it was added.
	UpdatedAt int64  `yaml:"updated_at,omitempty"`
	Site      string `yaml:"site,omitempty"`
}

// HoneypotConfig: honeypot path configuration + persistent BAN list management.
//
// Behavior:
//  1. nginx matches a honeypot path (= /wp-login.php etc.) → $serve_bot_challenge=1
//  2. nginx access_log writes "hp=1 ja4=t13d... ip=1.2.3.4" → the admin
//     receives it on the syslog socket
//  3. admin appends the (ip, ja4) tuple to `ban_file_path` (= TTL=ban_duration)
//  4. nginx module watches ban_file by mtime and exposes $unmask_banned=1
//  5. user picks the behavior in their server block:
//     `if ($unmask_banned = 1) { rewrite ^ /unmask/challenge/ last; }`
//     (= force CAPTCHA) or `return 403;` (= hard ban). The behavior is the
//     conf's responsibility (= unmask only exposes the variable)
//
// v2 layout: list-style URLs are stored as []HoneypotURL with a per-row site
// filter.  Per-site scalar parameters (= BanDurationSec etc.) live in
// Default + Sites map, mirroring Branding / Challenge.  Install-wide knobs
// (= BanFilePath / DefaultAction / PresetAction) stay on the parent struct.
type HoneypotConfig struct {
	// DisabledPresets: preset groups that are kept OFF (= same shape as
	// search-bots etc.).  Only meaningful for groups whose HoneypotGroup.OptIn
	// is false (= the historical on-by-default set: wordpress / secrets /
	// cms-admin / shell / cgi-tomcat / scan-paths).
	//
	// No omitempty: the default keeps those groups off, so "every group on"
	// has to be written out as an empty list, or it reads back as the default
	// and the groups go off again (TestZeroValuesAreKept).
	DisabledPresets []string `yaml:"disabled_presets"`
	// EnabledPresets: explicit opt-in list for preset groups whose
	// HoneypotGroup.OptIn is true (= patterns that need a human go-ahead
	// because the trade-off is non-obvious -- e.g. sql-injection probes that
	// could collide with a site-search query echoing SQL keywords).  Listed
	// here = the group renders; absent = the group stays inactive even
	// though the patterns ship in the binary.
	EnabledPresets []string `yaml:"enabled_presets,omitempty"`
	// URLs: custom honeypot path rows.  Each row may bind to a single site
	// via the Site field; an empty Site applies to every host.  Honeypot
	// fires BAN on hit with fixed behavior, so there is no per-row mode
	// column.  For "force CAPTCHA / PoW" use the separate protected-paths
	// tab.
	URLs []HoneypotURL `yaml:"urls,omitempty"`
	// BanFilePath: output path for the ban list (= honeypot / manual / all
	// sources).  Install-wide; default /var/lib/unmask/nginx/banned.txt
	// because the file is admin-rendered state, not a user-edited config
	// (= FHS: /etc/ is for hand-edited files only).  The module reads it.
	BanFilePath string `yaml:"ban_file_path,omitempty"`
	// DefaultAction: chain to run when a honeypot trip results in a
	// challenge (= chMode used by challenge.html JS).  Empty = the install's
	// default chain (RateLimit.Default.ResolvedChallengeMode), which is where
	// the native serve starts; Settings.HoneypotDefaultChain resolves it.
	// Where the chain ends in a CAPTCHA, so must the pass that opens the trap
	// (nginxconf, HoneypotCaptchaActive).
	DefaultAction string `yaml:"default_action,omitempty"`
	// PresetAction: per-preset action override (preset ID → mode).
	// Path-level resolution (= which preset was tripped) is wired up in a
	// follow-up; the field is stored now so the UI is round-trippable.
	PresetAction map[string]string `yaml:"preset_action,omitempty"`
	// BanDurationSec: ban TTL in seconds applied to every honeypot trip.
	// 0 falls back to the 24h default (= ResolvedBanDurationSec), so the
	// settings page refuses a 0 rather than show one that means a day.  Single
	// global value; per-site overrides were considered and dropped because
	// the ban list is keyed on IP+JA4 and not on the visited host.
	BanDurationSec int `yaml:"ban_duration_sec,omitempty"`
}

// HoneypotURL: one custom honeypot path row.  No Mode column (= honeypot
// behavior is uniform).  Action overrides the chain when present.
type HoneypotURL struct {
	Path      string `yaml:"path"`
	Title     string `yaml:"title,omitempty"`
	Action    string `yaml:"action,omitempty"`
	Disabled  bool   `yaml:"disabled,omitempty"`
	CreatedAt int64  `yaml:"created_at,omitempty"`
	// UpdatedAt: unix sec of the last edit, 0 while the row is untouched since
	// it was added.
	UpdatedAt int64  `yaml:"updated_at,omitempty"`
	Site      string `yaml:"site,omitempty"`
}

// ResolveURLs: filter URLs by site (same shape as BypassPathsConfig.ResolvePaths).
func (h HoneypotConfig) ResolveURLs(site string) []HoneypotURL {
	out := make([]HoneypotURL, 0, len(h.URLs))
	for _, u := range h.URLs {
		if u.Site == "" || u.Site == site {
			out = append(out, u)
		}
	}
	return out
}

// ResolvedBanDurationSec returns BanDurationSec when set; otherwise the
// canonical 24h default so an empty value does not flip the ban to
// "permanent" by accident.
func (h HoneypotConfig) ResolvedBanDurationSec() int {
	if h.BanDurationSec > 0 {
		return h.BanDurationSec
	}
	return 86400
}

// ChallengeTargetsConfig: which UAs receive a challenge when bot signals fire.
//
//	all              : true → always target regardless of UA (= preset / extra ignored)
//	disabled_presets : list of preset-group IDs to keep OFF
//	extra            : custom UA patterns (= nginx case-insensitive regex)
type ChallengeTargetsConfig struct {
	DisabledPresets []string `yaml:"disabled_presets"`
	Extra           []string `yaml:"extra"`
	ExtraTitle      []string `yaml:"extra_title,omitempty"`
	ExtraDisabled   []bool   `yaml:"extra_disabled,omitempty"`
	ExtraCreatedAt  []int64  `yaml:"extra_created_at,omitempty"`
	// ExtraUpdatedAt: parallel to ExtraCreatedAt -- unix sec of the last edit,
	// 0 while untouched.
	ExtraUpdatedAt []int64 `yaml:"extra_updated_at,omitempty"`
	// ExtraAction: parallel to Extra -- the chain this row alone runs, empty
	// to inherit DefaultAction.  Presets have carried a per-row override
	// (PresetAction) all along; the operator's own rows had only the
	// list-wide default, so pinning one pattern to a different chain meant
	// moving every other pattern with it.  What forced this: a residential
	// browser farm that solves PoW at scale (96% of one node's passes) needs
	// captcha_only, while the rest of the black list is better served by
	// pow_then_captcha.
	ExtraAction []string `yaml:"extra_action,omitempty"`
	// DefaultAction: chain to run when a black-list UA also triggers a JA4
	// bot signal (= "pow_only" / "pow_then_captcha" / "captcha_only" /
	// "deny").  Empty = fall back to rate_limit.default.challenge_mode so
	// existing installs keep their previous behaviour.  Editable from the
	// ua-filter tab.
	DefaultAction string `yaml:"default_action,omitempty"`
	// PresetAction: per-preset action override.  Keys are preset IDs
	// (= nginxconf.ChallengeTargetGroups[i].ID).  An entry overrides
	// DefaultAction when the UA matches that preset's patterns.  Empty
	// value or absent key = inherit DefaultAction.
	PresetAction map[string]string `yaml:"preset_action,omitempty"`
}

// SearchBotsConfig: search-bot UA preset enable/disable + extras.
//
// Extra / ExtraTitle / ExtraDisabled are parallel slices (= aligned by index).
// ExtraTitle is the human-readable label (= same role as preset.Label) that
// explains the pattern's purpose. Examples: "in-house monitoring crawler" /
// "Slack unfurl". Rows with ExtraDisabled[i]=true are not emitted to
// nginx-rendered.conf (= temporary OFF; unlike deletion, the yml history is
// preserved so a single checkbox click re-enables).
//
// yml: extra: [pat] / extra_title: [title] / extra_disabled: [false].
// Compatible with older yml (= no title / disabled): missing values default
// to empty string / false.
// RangeVerificationRequired reports whether the standing policy is on:
// crawlers whose vendor publishes an egress range are never rescued by their
// UA string.  Unset means ON -- see the field's comment for why the default
// sits on that side.
func (c SearchBotsConfig) RangeVerificationRequired() bool {
	return c.RequireRangeVerification == nil || *c.RequireRangeVerification
}

type SearchBotsConfig struct {
	// DisabledPresets was removed with the built-in whitelist presets
	// (Googlebot / Bingbot / ...).  Search/AI rescue now flows through the
	// upstream crawler-user-agents.json path (UpstreamGroupMode) plus Extra;
	// any leftover `disabled_presets:` key in an old config.yml is ignored.
	Extra          []string `yaml:"extra"`
	ExtraTitle     []string `yaml:"extra_title,omitempty"`
	ExtraDisabled  []bool   `yaml:"extra_disabled,omitempty"`
	ExtraCreatedAt []int64  `yaml:"extra_created_at,omitempty"` // unix sec. analogous to preset's AddedIn
	// ExtraUpdatedAt: parallel to ExtraCreatedAt -- unix sec of the last edit,
	// 0 while untouched.
	ExtraUpdatedAt []int64 `yaml:"extra_updated_at,omitempty"`
	// RequireRangeVerification: for every crawler whose vendor publishes an
	// official IP range, refuse the UA-string rescue outright -- only an
	// address inside the published range passes, so a spoofed UA is
	// challenged like any other visitor.  It needs the vendor's range presets
	// enabled to act: until the addresses are loaded, the name stands (see
	// nginxconf.RangeVerifiedUA).
	//
	// One standing policy rather than a per-crawler choice: "a name tag is
	// not an ID for vendors that publish their addresses" is true of all of
	// them at once.  Patterns with no published range are unaffected (the UA
	// string is their only rescue path, so refusing it would just block the
	// crawler).
	//
	// A pointer so "not in the config" is distinguishable from "turned off":
	// unset means ON, the safe direction; turning it off is a decision the
	// operator makes, and one that has to be recorded to survive.
	RequireRangeVerification *bool `yaml:"require_range_verification,omitempty"`
	// UpstreamGroupMode: per-group override mapping that places a category
	// into "white" (pass), "black" (stop: challenge or deny, the genuine
	// crawler from its vendor's published addresses included), or "none"
	// (normal checks).  Only entries that differ from the built-in default
	// are stored.  See classify.DefaultGroupMode for the defaults.
	//
	// The group's mode is the default for every crawler in it, including the
	// ones a newer catalog adds later; UpstreamPatternMode holds the
	// crawlers the operator set one by one.
	UpstreamGroupMode map[string]string `yaml:"upstream_group_mode,omitempty"`
	// UpstreamPatternMode: crawlers set one by one, keyed by their catalog
	// pattern (crawler-user-agents.json `pattern`), each "white" / "none" /
	// "black" like a group.  A listed pattern keeps its mode whatever its
	// group is set to; an unlisted one follows the group.  Resolved through
	// classify.ResolvePatternMode.  Edited in the group's Detail dialog.
	UpstreamPatternMode map[string]string `yaml:"upstream_pattern_mode,omitempty"`
	// UpstreamGroupAction: the chain a group's stopped crawlers get (=
	// "pow_only" / "pow_then_captcha" / "captcha_only" / "deny") -- the whole
	// group when it is set to "black", or the crawlers in it set to "black"
	// one by one.  Empty / absent = inherit ChallengeTargets.DefaultAction.
	// Stored as a flat map so the YAML stays small and inspectable.
	UpstreamGroupAction map[string]string `yaml:"upstream_group_action,omitempty"`
	// NameOnlyRatePerMin: the per-address budget, in requests a minute, for
	// requests passed on a crawler's name alone -- no vendor range, no
	// signature, no pass cookie.  nil = the default (30); 0 = no budget.  See
	// NameOnlyRatePerMinResolved.
	NameOnlyRatePerMin *int `yaml:"name_only_rate_per_min,omitempty"`
}

// JA4VerdictsConfig: JA4 verdict preset enable/disable + extras.
//
// Extra plus parallel slices:
//   - Extra            : list holding pattern + verdict + action as a struct
//   - ExtraTitle       : human label in the row UI (= same role as preset.Label)
//   - ExtraDisabled    : temporary OFF flag (= same as UA filter)
//   - ExtraCreatedAt   : add/update unix sec (= same as UA filter)
//
// Pattern / Verdict / Action come from Extra[i]; ExtraTitle / Disabled /
// CreatedAt align by the same index.
type JA4VerdictsConfig struct {
	DisabledPresets []string              `yaml:"disabled_presets"`
	Extra           []JA4VerdictExtraRule `yaml:"extra"`
	ExtraTitle      []string              `yaml:"extra_title,omitempty"`
	ExtraDisabled   []bool                `yaml:"extra_disabled,omitempty"`
	ExtraCreatedAt  []int64               `yaml:"extra_created_at,omitempty"`
	// ExtraUpdatedAt: parallel to ExtraCreatedAt -- unix sec of the last edit,
	// 0 while untouched.
	ExtraUpdatedAt []int64 `yaml:"extra_updated_at,omitempty"`
	// DefaultAction: chain to run when a request hits a JA4 verdict that
	// resolves to action="bot".  Empty = inherit the operating default chain
	// (RateLimit.Default.ResolvedChallengeMode — pow_then_captcha on a fresh
	// install), resolved through nginxconf.EffectiveJA4BotChain on every
	// consumer (check / serve / grade gate / render).
	DefaultAction string `yaml:"default_action,omitempty"`
	// PresetAction: per-preset (= JA4VerdictGroups[i].ID) action override.
	// Empty / absent = inherit DefaultAction.
	PresetAction map[string]string `yaml:"preset_action,omitempty"`
	// ExtraAction: per-custom-row action override, aligned by index with
	// Extra.  Empty string in slot i = inherit DefaultAction.
	ExtraAction []string `yaml:"extra_action,omitempty"`
}

// JA4VerdictExtraRule: a custom pattern added via the web UI.
//
// Verdict is a free-form label (= for log / dashboard display). Action is an
// enum that decides behavior ("bot" | "suspect" | "ok").
//
// ID: rename-safe immutable identifier (= used for DB linking). Auto-numbered
// from 100+. After loading an old config.yml (= without the ID column), init
// backfills and saves once.
// TrustedLBExtra: custom definition for an LB not in the preset list.
//   - id     : value used by the $unmask_lb_vendor nginx variable
//     (= lowercase letters + digits + _). Must not collide with preset IDs.
//   - cidrs  : trusted source IP ranges. IPv4 / IPv6 may be mixed.
//   - header : nginx variable this LB places JA4 into (= "$http_x_client_ja4"
//     etc.). Default is "$http_x_client_ja4".
//   - label  : for UI display (= optional).
type TrustedLBExtra struct {
	ID    string   `yaml:"id"`
	Label string   `yaml:"label,omitempty"`
	CIDRs []string `yaml:"cidrs"`
	// Header: the nginx variable of the header the load balancer names the
	// visitor's JA4 in; "" for X-Client-JA4, LBSendsNoJA4 for one that sends
	// none.
	Header string `yaml:"header,omitempty"`
	// Disabled: row kept in the yml but excluded from the trusted set (=
	// the render, the daemon's trusted proxies and the settings preview all
	// skip it).
	Disabled bool `yaml:"disabled,omitempty"`
}

// LBSendsNoJA4 in a TrustedLBExtra's Header: no header is read from the load
// balancer.  One that passes on whatever a client sends would otherwise let
// the client name a JA4 of its own.
const LBSendsNoJA4 = "-"

type JA4VerdictExtraRule struct {
	ID      int    `yaml:"id,omitempty"`
	Pattern string `yaml:"pattern"`
	Verdict string `yaml:"verdict"`
	Action  string `yaml:"action"`
}

// GlobalConfig: settings-wide knobs that cross axis boundaries (= UA /
// JA4 / honeypot / protected paths).  Lives at the root of settings so the
// "Operating mode" tab can drive them without dragging other tabs into shared
// state.
// OverBlockConfig: the over-block circuit breaker.  The daemon samples the
// event log, and raises an alert when most of the addresses that ran the
// challenge are stuck at it: shown it again right after they passed, the shape
// of the 2026-06-08 production incident that ran ~14h before anyone noticed, or
// refused at a CAPTCHA (events.StuckVisitors).  With AutoPassthrough it lets
// visitors in meanwhile where only a proof of work is asked for.
//
// A pass that is lost shows at the challenge that everyone meets whom no rule
// names -- the operating mode's, the default action of a tab -- and not at one
// a rule asks for.  A site that challenges by its rules alone (its protected
// paths, say) gets no alert of such a loop.
//
// It's a safety net, so it runs by default (alert-only) with no settings UI; the
// operator tunes or turns it off via config only.
type OverBlockConfig struct {
	// Disabled turns the breaker OFF.  Zero value = false = the breaker runs out
	// of the box (on unless the operator explicitly opts out).
	Disabled bool `yaml:"disabled,omitempty"`
	// WindowMinutes: the window the breaker reads.  Default 10.  An hour (or
	// WindowMinutes, if longer) is read besides, for a site too quiet to show
	// MinStuckIPs stuck visitors in ten minutes.
	WindowMinutes int `yaml:"window_minutes,omitempty"`
	// MinStuckIPs: the breaker trips once at least this many addresses are
	// stuck at the challenge (events.StuckVisitors) ...  Default 3.
	MinStuckIPs int `yaml:"min_stuck_ips,omitempty"`
	// StuckPercent: ... and they make up at least this share of the addresses
	// that ran the challenge.  Default 50.  A few percent are stuck on an
	// ordinary day (a browser that drops cookies, a crawler without a cookie
	// jar); a loop makes it nearly all of them.
	StuckPercent int `yaml:"stuck_percent,omitempty"`
	// AutoPassthrough: while visitors are stuck at a proof of work, also hand
	// out a signed _bv in its place, to everyone whose page asks for nothing
	// more.  Default false = alert only; the operator decides whether to drop
	// protection automatically.  It opens by the two figures above, over the
	// addresses at such pages alone.  It closes when neither window shows them
	// stuck any more: an hour or so after the last one, or WindowMinutes where
	// that is longer.
	//
	// A page that ends in a CAPTCHA stays as it is, and visitors stuck at one
	// raise the alert alone.  The pass is worth a solved proof of work: it
	// lasts as long as one, past the end of the alert, and is enough where one
	// is, at a rate limit and a trap too.  Where nginx takes no pass of this
	// daemon's -- the two are on different keys -- it lets nobody in.
	//
	// The breaker counts only what the daemon saw -- answers its verify
	// refused, passes it vouched for or refused, an IPv6 address as its /64 --
	// so a beacon a client makes up opens nothing.  What remains is what it
	// exists to see, from enough addresses.  Whoever holds enough of them
	// (MinStuckIPs, and StuckPercent of those that ran the challenge in the
	// window) can still have each of them load the page, report a pass that is
	// none and ask for the page again, and so open the breaker from outside.
	// On its own that is a false alarm; with AutoPassthrough it would stop the
	// proof of work for everyone, their bots included, for as long as they
	// keep it open -- for which MinStuckIPs addresses an hour are enough, there
	// being nobody else then who runs one.  That is why handing out passes
	// while it is open stays off by default.
	AutoPassthrough bool `yaml:"auto_passthrough,omitempty"`
}

// WindowMinutesResolved returns the window, defaulting to 10.
func (c OverBlockConfig) WindowMinutesResolved() int {
	if c.WindowMinutes <= 0 {
		return 10
	}
	return c.WindowMinutes
}

// LongWindowMinutesResolved returns the second window the breaker reads: an
// hour, or the window itself when that is longer.
func (c OverBlockConfig) LongWindowMinutesResolved() int {
	return max(60, c.WindowMinutesResolved())
}

// MinStuckIPsResolved returns the stuck-address floor, defaulting to 3.
func (c OverBlockConfig) MinStuckIPsResolved() int {
	if c.MinStuckIPs <= 0 {
		return 3
	}
	return c.MinStuckIPs
}

// StuckPercentResolved returns the stuck share in percent, defaulting to 50.
func (c OverBlockConfig) StuckPercentResolved() int {
	switch {
	case c.StuckPercent <= 0:
		return 50
	case c.StuckPercent > 100:
		return 100
	}
	return c.StuckPercent
}

// RebindConfig: the roaming silent-rebind policy.  When a client's _bv no
// longer verifies because its IP changed (a 5G cell handoff to a new CGNAT
// address), the admin can re-bind a fresh _bv entry for the new IP on the
// challenge route instead of issuing a PoW -- if the request carries a valid
// _bvj proving an earlier solve AND still matches that solve's fingerprint.
// This cuts re-challenges for mobile clients toward one per device rather than
// one per cell.  Gated by three independent checks (see the _bvj doc in package
// cookies):
//   - signature + JA4/UA fingerprint match (the same client that solved)
//   - ASN veto (the new IP shares the solve-time autonomous system) when an ASN
//     db is loaded; skipped otherwise so the feature still works without one
//   - a server-side per-lineage cap (lifetime count + hourly rate), which is
//     the only bound left when no ASN db is present
//
// On by default; the operator opts out or tunes via config (no settings UI).
type RebindConfig struct {
	// Disabled turns silent rebind OFF.  Zero value = false = rebind runs out of
	// the box (on unless the operator explicitly opts out).
	Disabled bool `yaml:"disabled,omitempty"`
	// AllowNoJA4 permits rebind even when no JA4 is available (a front that
	// doesn't forward X-Client-JA4): the JA4 match degenerates to
	// empty==empty, leaving rebind to lean on the ASN veto + cap alone.  Default
	// false = refuse rebind without a JA4 (safe side).
	AllowNoJA4 bool `yaml:"allow_no_ja4,omitempty"`
	// ASNVeto selects the ASN check: "auto" (default) applies it when an ASN db
	// is loaded and skips it otherwise; "off" never applies it (cap-only, e.g.
	// to avoid splitting a CGNAT carrier that spans multiple AS numbers).
	ASNVeto string `yaml:"asn_veto,omitempty"`
	// MaxRebinds caps how many times one solve (one lineage) is ever re-bound,
	// counted once per change of address (handlers/moves.go).  Default 16.
	// What an open page asks for by itself is counted apart, up to half of
	// this and of the next (partShare).
	MaxRebinds int `yaml:"max_rebinds,omitempty"`
	// MaxRebindsPerHour caps re-binds per lineage within a rolling hour (a phone
	// roaming naturally re-binds a few times; a stolen cookie fanned out across a
	// proxy pool would burst).  Default 10: a two-exit NAT or a relay that moves
	// its egress now and then re-binds more often than a phone does, and the
	// lifetime cap still bounds what one solve can be stretched to.
	MaxRebindsPerHour int `yaml:"max_rebinds_per_hour,omitempty"`
	// MaxEntries caps how many per-IP signatures one _bv accumulates -- the number
	// of networks a roaming client (home wifi/5G, office, cafes, ...) stays
	// verified on at once before the oldest is dropped.  Clamped to [1, 16]; 16 is
	// the verifier ceiling (Go cookies.maxVerifyEntries and the native plugin's
	// matching loop).  Default 16.  Independent of rebind: it bounds the _bv list
	// even when silent rebind is off.
	MaxEntries int `yaml:"max_entries,omitempty"`
}

// RebindEnabled reports whether silent rebind is active.
func (c RebindConfig) RebindEnabled() bool { return !c.Disabled }

// bvMaxEntriesCeiling mirrors cookies.maxVerifyEntries (kept as a literal to
// avoid a settings->cookies import); AppendEntry re-clamps to the same value.
const bvMaxEntriesCeiling = 16

// MaxEntriesResolved returns the roaming network cap (how many per-IP _bv
// signatures accumulate), defaulting to the ceiling and clamped to [1, 16].
func (c RebindConfig) MaxEntriesResolved() int {
	if c.MaxEntries <= 0 {
		return bvMaxEntriesCeiling
	}
	if c.MaxEntries > bvMaxEntriesCeiling {
		return bvMaxEntriesCeiling
	}
	return c.MaxEntries
}

// RebindMode collapses Disabled + ASNVeto into one operator-facing mode:
//
//	"strict" = silent rebind off; only the accumulated per-IP _bv list works, so
//	           every genuinely new IP re-challenges (most conservative).
//	"asn"    = rebind on, ASN-gated: a new IP is rebound silently only when it
//	           shares the solve-time autonomous system (same carrier).  Default.
//	"any"    = rebind on, no ASN gate: any new IP with the same JA4/UA/lineage is
//	           rebound (still cap- and budget-bounded).  Loosest.
func (c RebindConfig) RebindMode() string {
	if c.Disabled {
		return "strict"
	}
	if c.ASNVetoResolved() == "off" {
		return "any"
	}
	return "asn"
}

// SetRebindMode applies a RebindMode() value back onto Disabled + ASNVeto.
// Unknown values fall back to the safe default ("asn").
func (c *RebindConfig) SetRebindMode(mode string) {
	switch mode {
	case "strict":
		c.Disabled = true
		c.ASNVeto = ""
	case "any":
		c.Disabled = false
		c.ASNVeto = "off"
	default: // "asn"
		c.Disabled = false
		// The default posture — store it as the non-deviation ("" resolves to
		// "auto" via ASNVetoResolved) so picking the default radio round-trips
		// a config that never set the key.
		c.ASNVeto = ""
	}
}

// ASNVetoResolved returns the normalized ASN-veto mode ("auto" | "off").
func (c RebindConfig) ASNVetoResolved() string {
	if c.ASNVeto == "off" {
		return "off"
	}
	return "auto"
}

// MaxRebindsResolved returns the lifetime rebind cap, defaulting to 16.
func (c RebindConfig) MaxRebindsResolved() int {
	if c.MaxRebinds <= 0 {
		return 16
	}
	return c.MaxRebinds
}

// MaxRebindsPerHourResolved returns the hourly rebind cap, defaulting to 10.
func (c RebindConfig) MaxRebindsPerHourResolved() int {
	if c.MaxRebindsPerHour <= 0 {
		return 10
	}
	return c.MaxRebindsPerHour
}

type GlobalConfig struct {
	// (passthrough, the operator-facing pass-through switch, was removed in
	// 0.1.51: monitor mode -- Challenge.Default.ObserveOnly -- is the one
	// switch that lets every visitor through, and the over-block breaker keeps
	// its own OverBlock.AutoPassthrough.  A leftover key is ignored with a
	// warning: warnRemovedGlobalPassthrough.)
	//
	// KnownBrowserAction: chain for no-match requests whose UA looks like a
	// real browser (= classify.IsKnownBrowser).  Default "pow_only" = a
	// transparent first-visit PoW.  "pass" lets all of them through, whatever
	// their JA4 verdict: a block verdict raises the screen of a challenge and
	// asks for none by itself.  pow_then_captcha / captcha_only / deny gate
	// harder.
	KnownBrowserAction string `yaml:"known_browser_action,omitempty"`
	// UnknownUAAction: chain for no-match requests whose UA is NOT a known
	// browser (= curl / library / empty / oddball).  Default (unset) ==
	// pow_only: defaults() deliberately leaves this empty and the render and
	// the serve map empty -> RateChallengePoWOnly, so non-browser clients are
	// PoW-challenged out of the box (a JS PoW that scripts can't solve).  Set "pass" to let
	// them through, or captcha_only / deny to gate harder.
	UnknownUAAction string `yaml:"unknown_ua_action,omitempty"`

	// HeaderIntegrity enables the header-integrity axis: a UA advertising a
	// Chromium-family browser over HTTPS on h2/h3 that carries no Sec-CH-UA
	// header is a spoof tell (a real Chromium sends client hints there).  On
	// by default (defaults(), which says why).
	// The axis is clamped to a challenge -- it NEVER denies (the header can be
	// legitimately stripped by a corporate TLS-intercept proxy, so a hard block
	// would over-block real users -- the chrome_fake_h1 lesson).
	//
	// No omitempty: the default is on, so off has to be written out.  Left
	// out of the file, an unticked box read back as on at the next restart,
	// at the next save of any tab and at the hourly Community Bans pull,
	// each of which loads the file first (TestZeroValuesAreKept).
	HeaderIntegrity bool `yaml:"header_integrity"`
	// HeaderIntegrityAction: the chain a header-mismatch gets.  Empty ->
	// pow_then_captcha, which ends in the interaction a header-spoofing bot
	// cannot cheaply provide and, before it, records whether the client could
	// run the JavaScript at all (see HeaderIntegrityResolvedAction).  pow_only
	// and captcha_only are also honoured; deny is rejected on save so this axis
	// can never hard-block.
	HeaderIntegrityAction string `yaml:"header_integrity_action,omitempty"`
	// UATLSConsistencyDisabled turns the UA-TLS consistency tier off.  On by
	// default (a tightening added in UATLSAddedIn, held for review on an
	// install that reviews its upgrades): a request whose TLS fingerprint
	// says Chromium while its User-Agent names Firefox or Safari, or whose
	// TLS session is 1.3 while the User-Agent names a browser version from
	// before TLS 1.3, contradicts itself, and is escalated to a challenge when
	// it would otherwise pass.  A contradiction, not a missing header: it
	// does not reach the old browsers and stripping proxies the header tier
	// spares.  A proxy that rewrites the User-Agent is the one population
	// that can trip it, and is answered with a screen it can clear, never a
	// deny.
	UATLSConsistencyDisabled bool `yaml:"ua_tls_consistency_disabled,omitempty"`
	// UATLSConsistencyAction: the chain the contradiction gets.  Empty ->
	// captcha_only: the tier is for the client that solves the proof-of-work
	// on every page under a borrowed name, so the screen is the one it cannot
	// script.  pow_only / pow_then_captcha are honoured; deny is refused on
	// save (UATLSResolvedAction).
	UATLSConsistencyAction string `yaml:"ua_tls_consistency_action,omitempty"`
	// UATLSReverseCheck adds the reverse contradiction to the tier: a
	// User-Agent that names Chrome, Edge or another Chromium browser over a
	// TLS 1.3 fingerprint that is not Chromium's.  Off by default, because a
	// population exists for it that is not a bot: antivirus and corporate
	// proxies that terminate TLS re-originate the session with a stack of
	// their own under the browser's unchanged name, and every person behind
	// one would meet the screen.  An operator whose audience has none of
	// those turns it on.
	UATLSReverseCheck bool `yaml:"ua_tls_reverse_check,omitempty"`
	// StaleBrowserChallenge enables the stale-browser tier: a UA advertising a
	// Chromium-family major version far behind the current stable is escalated
	// to a CAPTCHA even when it would otherwise pass or only face PoW.  Off by
	// default (zero behaviour change / zero rendered-config diff on upgrade).
	//
	// Rationale (a 2026-07-15 incident): a distributed scraper pinned one
	// outdated Chrome build (Chrome/139 while stable was 150) across a large pool
	// of residential-proxy addresses and solved the transparent PoW headlessly.  Its one
	// tell was the frozen version.  PoW is cheap for a headless engine; a CAPTCHA
	// is not, so escalating stale UAs to CAPTCHA raises the automation cost
	// without hard-blocking the genuine long-tail of old-browser humans (who can
	// still solve it).  bypass_ips (monitoring probes) are evaluated first and
	// are never subject to this tier.
	//
	// Off by default is a MEASURED choice, not caution: run in production, this
	// tier reached noticeably more real people than the header-integrity axis
	// did.  A browser major two or three releases behind is an ordinary state
	// for someone who has not restarted their browser in a fortnight, and the
	// version distribution has no gap between "a little behind" and "frozen" to
	// put a threshold in.  header_integrity, measured the same way, caught few
	// enough real users to ship on by default; this one did not.  So an operator
	// turning it on should expect to show CAPTCHAs to some humans, and should
	// pick current_chrome_major / stale_browser_lag against their own traffic
	// rather than trusting the shipped floor.
	StaleBrowserChallenge bool `yaml:"stale_browser_challenge,omitempty"`
	// CurrentChromeMajor is the operator-maintained "current stable" Chromium
	// major (unmask cannot discover it on its own; update it centrally on
	// unmask.sh and let subscribers fetch).  0 disables the tier regardless of
	// StaleBrowserChallenge.
	CurrentChromeMajor int `yaml:"current_chrome_major,omitempty"`
	// CurrentFirefoxMajor: same as CurrentChromeMajor for the Firefox family
	// (desktop/Android carry `Firefox/<major>` and share Chromium's ~4-week
	// cadence, so StaleBrowserLag spans both).  0 -> the shipped
	// DefaultCurrentFirefoxMajor.  The current Firefox ESR major (shipped
	// baseline, no operator field) is always exempt — ESR legitimately trails
	// stable by up to ~15 majors while fully patched.
	CurrentFirefoxMajor int `yaml:"current_firefox_major,omitempty"`
	// StaleBrowserLag is N: a UA at least N majors behind CurrentChromeMajor is
	// stale (currentMajor-major >= N).  Empty/<=0 falls back to
	// DefaultStaleBrowserLag.  Larger N = only very outdated UAs are challenged.
	StaleBrowserLag int `yaml:"stale_browser_lag,omitempty"`
	// StaleBrowserLagFirefox: Firefox's own lag, fully independent of the
	// Chrome-side value (one N used to span both, but if the release paces
	// diverge, one major stops meaning the same amount of time per family).
	// Empty/<=0 -> DefaultStaleBrowserLagFirefox.
	StaleBrowserLagFirefox int `yaml:"stale_browser_lag_firefox,omitempty"`
	// StaleBrowserAction is the chain a stale UA gets.  Empty ->
	// DefaultStaleBrowserAction (pow_then_captcha): it ends in the harder
	// screen a headless PoW-solver cannot cheaply clear, and the leg before it
	// is what separates a client that cannot run JavaScript from one that
	// solves the work and then abandons the CAPTCHA.  captcha_only and deny are
	// also accepted; pow_only is accepted but pointless (the scraper already
	// solves PoW), so the UI steers away from it.
	StaleBrowserAction string `yaml:"stale_browser_action,omitempty"`
}

// Stale-browser tier defaults.
const (
	// DefaultStaleBrowserLag: how many Chromium majors behind current stable
	// counts as stale when the operator leaves StaleBrowserLag unset.  The
	// 2026-07-15 scraper sat 11 behind (139 vs 150), so the threshold has to
	// stay under that -- but 10 sat right on top of the genuine long tail.
	// Over a production day, visitors escalated by this tier abandoned at many
	// times the baseline rate, and a large share of the ones who stayed solved
	// the CAPTCHA -- i.e. they were people, and the tier was costing a sizeable
	// fraction of them.  At Chromium's ~4-week cadence 10 majors is roughly
	// ten months; a corporate or auto-update-disabled browser lands there
	// routinely.  15 (~14 months) still catches the incident's UA with room to
	// spare while stepping off the population that was paying for it.
	DefaultStaleBrowserLag = 15
	// DefaultStaleBrowserLagFirefox: Firefox's own built-in lag, judged
	// independently per family.  It happens to equal the Chromium value today
	// because the release cadences (and the genuine-old-UA long tails) look
	// alike -- not because the families share a constant; revisit separately
	// if either pace changes.  Raised alongside Chromium: the measurement
	// above is Chromium-side, but the reasoning (cadence vs real-world update
	// lag) applies the same way, and leaving Firefox stricter than Chromium
	// would be an accident rather than a decision.
	DefaultStaleBrowserLagFirefox = 15
	// DefaultStaleBrowserAction: the chain, for the same reason the
	// header-integrity axis runs it -- what the operator learns.  The extra leg
	// costs a person 123ms at the median (measured over a day of real passes:
	// p90 366ms, p99 1.2s), which disappears under the CAPTCHA that follows it;
	// what this tier costs real users is the CAPTCHA itself, and that is the
	// same either way.
	//
	// This tier was built for an adversary that solves the proof-of-work
	// headlessly, so the original default skipped straight to the CAPTCHA on
	// the grounds that the PoW leg is free to that adversary.  True, and
	// beside the point: the leg it clears for free is the leg that PROVES it
	// clears it.  A frozen-major client that never reaches pow_pass could not
	// run the JavaScript at all; one that reaches pow_pass and then abandons
	// the CAPTCHA is the PoW-solving bot this tier exists for; one that clears
	// both is a person on an old browser.  Sending all three straight to the
	// CAPTCHA records the same outcome for each and tells them apart nowhere.
	// Both chains end in a CAPTCHA, so nothing that was stopped now passes,
	// and the PoW leg mints no cookie of its own.
	DefaultStaleBrowserAction = RateChallengePoWThenCaptcha
	// DefaultCurrentChromeMajor: the Chrome stable major current when this
	// binary was built, shipped so the tier works out of the box with just the
	// toggle — no operator bookkeeping required.  It is a floor, not a ceiling:
	// an operator who sets current_chrome_major overrides it, and it only goes
	// stale in the safe direction (an aging binary challenges FEWER browsers,
	// never more), which `unmask doctor` flags.  **Bump this each release** to
	// track Chrome's ~4-week cadence.  (150 = stable on 2026-07, the release
	// that introduced the tier.)
	DefaultCurrentChromeMajor = 150
	// DefaultCurrentFirefoxMajor: the Firefox stable major current when this
	// binary was built.  Same shipped-baseline contract as
	// DefaultCurrentChromeMajor — **bump each release**.  (153 = stable on
	// 2026-07-22.)
	DefaultCurrentFirefoxMajor = 153
	// DefaultFirefoxESRMajor: the current Firefox ESR major, exempted from the
	// stale tier (a supported, fully-patched release that legitimately trails
	// stable — enterprise / Debian default).  **Bump each release** when a new
	// ESR ships (~yearly: 115 -> 128 -> 140).  (140 = ESR on 2026-07.)
	DefaultFirefoxESRMajor = 140
)

// StaleBrowserEnabled reports whether the stale-browser tier is active.  Just
// the toggle: the current-major baseline always resolves (operator value or the
// shipped DefaultCurrentChromeMajor), so enabling the tier alone is enough.
func (g GlobalConfig) StaleBrowserEnabled() bool {
	return g.StaleBrowserChallenge
}

// HubBrowserBaselinesData: the last known hub-published current-stable majors
// (https://unmask.sh's daily aggregate of the vendor version feeds).  Kept
// package-level (atomic) because every consumer of the resolve chain — serve
// handlers, the nginx render, doctor — reads it through the GlobalConfig
// Resolved* methods; the browsermajors sync (serve) or a one-shot disk load
// (render-nginx CLI) publishes it.
type HubBrowserBaselinesData struct {
	Chrome     int
	Firefox    int
	FirefoxESR []int
	FetchedAt  time.Time
}

var hubBrowserBaselines atomic.Pointer[HubBrowserBaselinesData]

// SetHubBrowserBaselines publishes hub-fetched baselines for the resolve chain.
func SetHubBrowserBaselines(d HubBrowserBaselinesData) { hubBrowserBaselines.Store(&d) }

// HubBrowserBaselines returns the published hub baselines; ok=false when no
// sync/load has run (or a zero document was stored, e.g. a test resetting the
// package state).
func HubBrowserBaselines() (HubBrowserBaselinesData, bool) {
	p := hubBrowserBaselines.Load()
	if p == nil || (p.Chrome == 0 && p.Firefox == 0) {
		return HubBrowserBaselinesData{}, false
	}
	return *p, true
}

// Baseline-source labels for the settings UI (= "where does the effective
// current major come from").
const (
	BaselineSourceManual  = "manual"  // operator-set current_*_major
	BaselineSourceHub     = "hub"     // hub value, newer than the built-in
	BaselineSourceBuiltin = "builtin" // shipped Default* constant
)

// AutoChromeBaseline returns the automatic (no-operator-override) Chrome
// baseline and its source: the NEWER of the hub-published value and the
// shipped DefaultCurrentChromeMajor.  Both are lower-bound observations of
// the true current stable (versions only move forward), so max() is the
// closest estimate — and a stale hub (outage, rollback) can never drag the
// baseline below what this binary shipped with.
func AutoChromeBaseline() (major int, source string) {
	major, source = DefaultCurrentChromeMajor, BaselineSourceBuiltin
	if hub, ok := HubBrowserBaselines(); ok && hub.Chrome > major {
		major, source = hub.Chrome, BaselineSourceHub
	}
	return
}

// AutoFirefoxBaseline: AutoChromeBaseline's Firefox twin.
func AutoFirefoxBaseline() (major int, source string) {
	major, source = DefaultCurrentFirefoxMajor, BaselineSourceBuiltin
	if hub, ok := HubBrowserBaselines(); ok && hub.Firefox > major {
		major, source = hub.Firefox, BaselineSourceHub
	}
	return
}

// CurrentChromeMajorResolved returns the effective "current stable" major:
// the operator's value when set (>0), else the automatic baseline.
func (g GlobalConfig) CurrentChromeMajorResolved() int {
	if g.CurrentChromeMajor > 0 {
		return g.CurrentChromeMajor
	}
	m, _ := AutoChromeBaseline()
	return m
}

// ChromeBaselineSource labels CurrentChromeMajorResolved's origin for the UI.
func (g GlobalConfig) ChromeBaselineSource() string {
	if g.CurrentChromeMajor > 0 {
		return BaselineSourceManual
	}
	_, s := AutoChromeBaseline()
	return s
}

// CurrentFirefoxMajorResolved: CurrentChromeMajorResolved's Firefox twin.
func (g GlobalConfig) CurrentFirefoxMajorResolved() int {
	if g.CurrentFirefoxMajor > 0 {
		return g.CurrentFirefoxMajor
	}
	m, _ := AutoFirefoxBaseline()
	return m
}

// FirefoxBaselineSource labels CurrentFirefoxMajorResolved's origin for the UI.
func (g GlobalConfig) FirefoxBaselineSource() string {
	if g.CurrentFirefoxMajor > 0 {
		return BaselineSourceManual
	}
	_, s := AutoFirefoxBaseline()
	return s
}

// FirefoxESRMajors returns the exempt ESR majors: the union of the shipped
// DefaultFirefoxESRMajor and whatever the hub publishes (both the old and the
// new ESR during a transition window).  Union, not replacement: over-exempting
// a just-EOL'd ESR briefly is the safe direction — its users are still real —
// while dropping the shipped value on a hub glitch would CAPTCHA the entire
// current-ESR population.
func (g GlobalConfig) FirefoxESRMajors() []int {
	out := []int{DefaultFirefoxESRMajor}
	if hub, ok := HubBrowserBaselines(); ok {
		for _, m := range hub.FirefoxESR {
			if m > 0 && m != DefaultFirefoxESRMajor {
				out = append(out, m)
			}
		}
	}
	return out
}

// StaleBrowserLagN returns the effective lag, applying DefaultStaleBrowserLag
// when unset/invalid.
func (g GlobalConfig) StaleBrowserLagN() int {
	if g.StaleBrowserLag > 0 {
		return g.StaleBrowserLag
	}
	return DefaultStaleBrowserLag
}

// FirefoxStaleLagN returns Firefox's effective lag: its own value when set,
// otherwise Firefox's own built-in default.  Deliberately independent of the
// Chrome-side lag -- per-family settings must not leak into each other.
func (g GlobalConfig) FirefoxStaleLagN() int {
	if g.StaleBrowserLagFirefox > 0 {
		return g.StaleBrowserLagFirefox
	}
	return DefaultStaleBrowserLagFirefox
}

// StaleBrowserResolvedAction returns the effective chain for a stale UA,
// applying DefaultStaleBrowserAction when unset/invalid.
func (g GlobalConfig) StaleBrowserResolvedAction() string {
	// IsValidRateChallengeMode already excludes "pass" (a stale UA must face a
	// real screen), so an operator who somehow stored "pass" falls back to the
	// CAPTCHA default rather than silently disabling the tier per-request.
	if IsValidRateChallengeMode(g.StaleBrowserAction) {
		return g.StaleBrowserAction
	}
	return DefaultStaleBrowserAction
}

// HeaderIntegrityResolvedAction: the chain a header-mismatch gets.  Clamped to
// the three challenge chains (pow_only / captcha_only / pow_then_captcha) --
// deny is never honored here even if somehow stored (this axis structurally
// cannot hard-block; a stripped header is a legitimate state, so a misclassified
// real user must always be able to clear the chain).  Empty / anything else ->
// pow_then_captcha.
//
// Why the unset default is the chain and not captcha_only, which it used to be:
// both end in a CAPTCHA, so they stop the same clients and demand the same
// pass grade -- the difference is what the operator gets to see.  Sending a
// suspected spoof straight to the CAPTCHA records one outcome, solved or not.
// Running the proof-of-work first splits that into two: a client that cannot
// execute the JavaScript at all never reaches pow_pass, and one that clears the
// work but abandons the CAPTCHA is a different animal from one that clears
// both.  The funnel reads those apart, and this axis -- a Chromium user-agent
// with no client hints -- is precisely where an operator is trying to tell a
// spoof from a stripped-header proxy.  The cost is a transparent PoW leg for a
// misclassified person, who was going to be shown a CAPTCHA either way.
func (g GlobalConfig) HeaderIntegrityResolvedAction() string {
	switch g.HeaderIntegrityAction {
	case RateChallengePoWOnly, RateChallengeCaptchaOnly, RateChallengePoWThenCaptcha:
		return g.HeaderIntegrityAction
	default:
		return RateChallengePoWThenCaptcha
	}
}

// UATLSAddedIn: the release that turned the UA-TLS consistency tier on, for
// the upgrade review.
const UATLSAddedIn = "v0.1.53"

// UATLSEnabled: the UA-TLS consistency tier is on (the default).  Whether it
// is in force also depends on the upgrade review: nginxconf.UATLSActive.
func (g GlobalConfig) UATLSEnabled() bool { return !g.UATLSConsistencyDisabled }

// UATLSResolvedAction: the chain a UA-TLS contradiction gets.  Clamped to the
// three challenge chains, deny never honoured; empty / anything else ->
// captcha_only.
func (g GlobalConfig) UATLSResolvedAction() string {
	switch g.UATLSConsistencyAction {
	case RateChallengePoWOnly, RateChallengeCaptchaOnly, RateChallengePoWThenCaptcha:
		return g.UATLSConsistencyAction
	default:
		return RateChallengeCaptchaOnly
	}
}

// Site acceptance modes (= SiteAcceptanceConfig.Mode).
const (
	SiteModeAuto    = "auto"    // every observed Host is accepted as a site
	SiteModeDefined = "defined" // only Defined sites are "known"; the rest are ghosts
)

// SiteAcceptanceConfig governs how observed sites (= normalized request Host
// values) are treated.  In "auto" mode every Host is accepted silently.  In
// "defined" mode only the listed sites are known; a Host outside the list is
// still recorded as an event, but flagged as a ghost — surfaced in the
// dashboard's ghost report for one-click promotion into Defined.  The same
// shape is intended to extend to hosts later.
type SiteAcceptanceConfig struct {
	// Mode: "auto" (default) | "defined".  Empty / unrecognized -> auto.
	Mode string `yaml:"mode,omitempty"`
	// Defined: the known sites.  What is accepted goes by them in "defined"
	// mode only; in either mode they are the operator's own, and a link from
	// one is no visit from outside (handlers.fromOutside).
	Defined []string `yaml:"defined,omitempty"`
	// DefinedTitle / DefinedDisabled: parallel note + per-row OFF flag (=
	// rule-list convention).  A disabled row reverts the site to ghost
	// handling -- kept in the yml so re-enabling is one click, without the
	// re-normalization a delete + retype would risk.
	DefinedTitle    []string `yaml:"defined_title,omitempty"`
	DefinedDisabled []bool   `yaml:"defined_disabled,omitempty"`
	// DefinedCreatedAt / DefinedUpdatedAt: parallel add + last-edit times.
	DefinedCreatedAt []int64 `yaml:"defined_created_at,omitempty"`
	DefinedUpdatedAt []int64 `yaml:"defined_updated_at,omitempty"`
}

// ActiveDefined returns the Defined entries whose row is not disabled -- the
// set every consumer (ghost detection, pickers, acceptance) must use.
func (c SiteAcceptanceConfig) ActiveDefined() []string {
	return EnabledValues(c.Defined, c.DefinedDisabled)
}

// DefinedSet returns the active declared sites as a set, but ONLY in "defined"
// mode; "auto" mode returns nil (an unbounded observed-Host set must not drive
// per-site aggregation).  This is the single gate both the aggregate writer
// (dashboard.DefinedSitesFn) and the funnel reader (Funnel's siteAggregated)
// consult, so a site reads its per-site aggregate exactly when one is written.
func (c SiteAcceptanceConfig) DefinedSet() map[string]bool {
	if c.Mode != SiteModeDefined {
		return nil
	}
	act := c.ActiveDefined()
	if len(act) == 0 {
		return nil
	}
	m := make(map[string]bool, len(act))
	for _, v := range act {
		m[v] = true
	}
	return m
}

// EnabledValues filters vals by a parallel disabled-flag slice (rule-list
// convention: flags may be shorter than vals; a missing flag means enabled).
// Returns vals itself when nothing is disabled, so hot-path callers only
// allocate when a row is actually switched off.
func EnabledValues(vals []string, disabled []bool) []string {
	any := false
	for i := range vals {
		if i < len(disabled) && disabled[i] {
			any = true
			break
		}
	}
	if !any {
		return vals
	}
	out := make([]string, 0, len(vals))
	for i, v := range vals {
		if i < len(disabled) && disabled[i] {
			continue
		}
		out = append(out, v)
	}
	return out
}

// ResolvedMode returns the effective mode, defaulting to SiteModeAuto.
func (c SiteAcceptanceConfig) ResolvedMode() string {
	if c.Mode == SiteModeDefined {
		return SiteModeDefined
	}
	return SiteModeAuto
}

// IsGhost reports whether site is a ghost: observed but not in Defined, while
// in "defined" mode.  In "auto" mode nothing is ever a ghost.
func (c SiteAcceptanceConfig) IsGhost(site string) bool {
	if c.ResolvedMode() != SiteModeDefined || site == "" {
		return false
	}
	for i, d := range c.Defined {
		if i < len(c.DefinedDisabled) && c.DefinedDisabled[i] {
			continue // a disabled definition no longer vouches for the site
		}
		if d == site {
			return false
		}
	}
	return true
}

// HostInventoryConfig governs the host inventory (= multi-host).  A host id is
// the unmask instance's own config, not a client-supplied header, so there is
// no acceptance mode — only a Disabled list of retired / mis-configured
// instances.  Disabled hosts are hidden from the host picker and excluded
// from dashboard aggregation (their events stay in the DB).
type HostInventoryConfig struct {
	Disabled []string `yaml:"disabled,omitempty"`
}

// IsDisabled reports whether host is in the disabled list.
func (c HostInventoryConfig) IsDisabled(host string) bool {
	for _, d := range c.Disabled {
		if d == host {
			return true
		}
	}
	return false
}

type Settings struct {
	DB            DB              `yaml:"db"`
	Secret        Secret          `yaml:"secret"`
	Challenge     ChallengeConfig `yaml:"challenge"`
	Branding      Branding        `yaml:"branding,omitempty"`
	Server        Server          `yaml:"server"`
	IPGeo         IPGeo           `yaml:"ipgeo"`
	NginxLog      NginxLog        `yaml:"nginx_log"`
	Nginx         Nginx           `yaml:"nginx"`
	RateLimit     RateLimitConfig `yaml:"rate_limit"`
	CommunityBans CommunityBans   `yaml:"community_bans,omitempty"`
	// AIAdvisor: optional LLM layer for the ban advisor (default off).
	AIAdvisor     AIAdvisorConfig      `yaml:"ai_advisor,omitempty"`
	Notifications Notifications        `yaml:"notifications,omitempty"`
	SMTP          SMTP                 `yaml:"smtp,omitempty"`
	Global        GlobalConfig         `yaml:"global"` // no omitempty: all of it may be zero, header_integrity's "off" among it
	OverBlock     OverBlockConfig      `yaml:"over_block_breaker,omitempty"`
	Rebind        RebindConfig         `yaml:"rebind,omitempty"`
	AutoBan       AutoBanConfig        `yaml:"auto_ban,omitempty"` // the automatic bans' rules (auto_ban.go); every rule off by default
	Sites         SiteAcceptanceConfig `yaml:"sites,omitempty"`
	Hosts         HostInventoryConfig  `yaml:"hosts,omitempty"`
	// Gateway: the container gateway's hostname and certificate source
	// (see gateway.go).  Absent on host installs.
	Gateway GatewayConfig `yaml:"gateway,omitempty"`
	// VersionCheckURL: where the admin overview checks for the latest unmask
	// release + changelog.  Empty -> the default (unmask.sh).  Advanced override;
	// the on/off switch is VersionCheckDisabled (toggled from the About tab).
	VersionCheckURL string `yaml:"version_check_url,omitempty"`
	// VersionCheckDisabled: opt out of the update check entirely (no outbound
	// call at all).  Default false = the check runs.  Toggled from the About tab.
	VersionCheckDisabled bool `yaml:"version_check_disabled,omitempty"`
	// Outbound: where the daemon's own connections may go (see Outbound).
	Outbound Outbound `yaml:"outbound,omitempty"`
	// EventsRetentionDays: retention days for raw unmask_event rows. Default 7.
	// Raw events only back the bot-hunt log, --ref lookups, rankings, analyze
	// and undeclared-site views; everything long-range reads the fixed 32-day
	// aggregates (install-wide dashboard, crawler trend, declared-site funnel),
	// which this setting does NOT touch.  7 keeps a high-volume install's DB
	// bounded (single-digit GB at 7d against tens of GB at 30d) — a
	// disk-full is a hard failure the default must not be able to cause, while
	// an operator who wants deeper raw history raises this knowingly.
	// 0 = retain forever (= prune disabled). On admin server startup, a
	// goroutine runs `DELETE FROM unmask_event WHERE date_created < now - N days`
	// idempotently every 24h.  No omitempty: 0 is the zero value, so omitempty
	// would drop it on Save and Load would re-default it -- silently deleting
	// the history the operator chose to keep forever.
	EventsRetentionDays int `yaml:"events_retention_days"`
	// AuditLogRetentionDays: how long the admin-action log is kept
	// (unmask_user_audit: login / settings save / user + ban mutations, the
	// daemon's own install / update entries), in days.  0 (the default)
	// keeps it: the log is small -- a settings save, the largest entry, is
	// two copies of this file -- and it is the record that answers "since
	// when" months later.  Pruned by the same 24h goroutine as events when
	// set.  Replaces audit_retention_days (default 90) from 0.1.52: the old
	// key is ignored, so every install keeps its log from then on.
	// No omitempty (same 0-must-round-trip reason as EventsRetentionDays).
	AuditLogRetentionDays int `yaml:"audit_log_retention_days"`
	// NoticeRetentionDays: the same for the admin's notification list
	// (unmask_notice): 0 (the default) keeps it.  The list is bounded by
	// how it is written -- an hour of bans is one row -- so it stays small.
	NoticeRetentionDays int `yaml:"notice_retention_days"`
	// AskHistoryRetentionDays: the same for the ask page's history
	// (unmask_ai_chat): 0 (the default) keeps a turn until the operator
	// deletes it.  A turn is a few KB -- the question, the answer, the tool
	// trace -- and the record is the operator's own, so size is no reason to
	// drop it; the answers do quote addresses and user agents, which is what
	// a number here is for.  (Pruned at 90 days up to 0.1.53-rc3.)
	AskHistoryRetentionDays int `yaml:"ask_history_retention_days"`
	// EventsBatchSize: how many raw events to batch per write. Default 100.
	// Once accumulated, run a bulk INSERT (= N rows in one transaction).
	// On high-traffic sites (= >100 events/sec) this reduces DB writes to 1/N.
	EventsBatchSize int `yaml:"events_batch_size,omitempty"`
	// EventsBatchIntervalMs: max latency for raw event writes (milliseconds).
	// Default 1000. At idle, the remaining events flush at this interval.
	// The hunt page live tail shows "up to N ms delay". Smaller = lower
	// latency / more writes.
	EventsBatchIntervalMs int `yaml:"events_batch_interval_ms,omitempty"`

	// masked names, by its place in config.yml, each secret that is empty here
	// because the file holds a mask in its place and this host has no value for
	// it (kept_secrets.go).  Replaced whole, never written to.
	masked []string `yaml:"-"`
}

// SMTP: optional outbound mail relay. Empty Host = disabled (= all mail
// features skipped). When configured, alert notifications (= in parallel
// with the existing webhook) and password-reset links can be sent.
//
// Authentication is plain (= AUTH PLAIN / LOGIN). Major SMTP relays
// (Gmail / SES / SendGrid / Mailgun) work by entering the app password /
// API key as Username/Password.
//
// StartTLS: true for submission on port 587 etc. (= recommended). Port 465
// (implicit TLS) is a different path, but modern SMTP relays are fine with
// 587+STARTTLS.
type SMTP struct {
	Host               string `yaml:"host,omitempty"`
	Port               int    `yaml:"port,omitempty"`
	Username           string `yaml:"username,omitempty"`
	Password           string `yaml:"password,omitempty"`
	FromAddress        string `yaml:"from_address,omitempty"`
	FromName           string `yaml:"from_name,omitempty"`
	StartTLS           bool   `yaml:"starttls,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"` // for SMTP relays using self-signed certs
}

// StartTLSShown is the STARTTLS box of the settings page: ticked until a relay
// is named, since a relay is set up with it unless somebody says otherwise.
// One that is set up keeps what was saved.
func (s SMTP) StartTLSShown() bool { return s.StartTLS || s.Host == "" }

// CommunityBans: shared BAN feed (= submit / subscribe mechanism for the
// unmask.sh central hub).
//
// Overview:
//   - When submit_enabled is true, the BAN button on the hunt page, with
//     "share" checked, POSTs ip / ja4 / reason / comment to unmask.sh.
//   - When subscribe_mode is fetch / fetch_apply, feed_url is pulled hourly
//     and /etc/unmask/community-bans-*.map (= 3 files) is regenerated. It
//     feeds into `$community_bans_hit` in nginx-rendered.conf; on hit the
//     response is fixed to CAPTCHA (= cannot block).
//   - The token is obtained from the register endpoint on first startup and
//     persisted in settings. It's sent as a header on submit
//     (= for auth / rate-limit / reputation).
//
// privacy:
//   - Submit is **opt-in** (= default false). Terms are stated on LP /feed/.
//   - While terms_accepted_at is 0, submit_enabled is forced to false.
//
// enforcement policy:
//   - Feed entries are always CAPTCHA (= regardless of the central server's
//     judgment, the client does not BAN). Accepts false positives + reduces
//     legal liability.
type CommunityBans struct {
	SubmitEnabled bool `yaml:"submit_enabled"`
	// SubscribeMode: "off" (= no pull, maps cleared), "fetch" (= pull for the
	// browse list only, no enforcement, no auto-apply), "fetch_apply" (= pull
	// + write nginx maps + auto-apply).  "" treated as off.
	SubscribeMode string `yaml:"subscribe_mode,omitempty"`
	Token         string `yaml:"token,omitempty"`
	// HN: handle name returned by the hub at register time, derived from the
	// raw token (= "swift-otter-a3f7" style).  Cached here so the admin UI
	// can show it without a hub round-trip.  HNOverride (= empty by default)
	// lets the operator pick a custom display name; the hub keeps the
	// derived HN as the canonical identity, override is presentation-only.
	HN         string `yaml:"hn,omitempty"`
	HNOverride string `yaml:"hn_override,omitempty"`
	// No omitempty: defaults to true, so an operator who opts out (false) would
	// otherwise have it dropped on Save and reverted to true on Load --
	// re-publishing the reporter country against their privacy choice.
	PublishCountry bool `yaml:"publish_country"`
	// PublishLiveness: send this install's token with the hourly feed pull, so
	// the hub can count how many installs are actually running.  Without it a
	// pull is anonymous and the hub cannot tell a deployment that has
	// subscribed for months from a registration abandoned a second later --
	// the token row's last_seen_at only moves at register and at submit.
	//
	// What the hub learns is one timestamp per install, against a pseudonymous
	// token it already issued.  Disclosed in the feed privacy document from
	// v1.1; opting out here returns the pull to being anonymous and costs the
	// operator nothing else.
	//
	// No omitempty, for the same reason as PublishCountry above: an opt-out of
	// false would be dropped on Save and read back as the default true.
	PublishLiveness      bool   `yaml:"publish_liveness"`
	RegisterURL          string `yaml:"register_url,omitempty"`
	SubmitURL            string `yaml:"submit_url,omitempty"`
	FeedURL              string `yaml:"feed_url,omitempty"`
	AggregateURL         string `yaml:"aggregate_url,omitempty"`
	LastPulledAt         int64  `yaml:"last_pulled_at,omitempty"`
	Entries              int    `yaml:"entries,omitempty"`
	TermsAcceptedAt      int64  `yaml:"terms_accepted_at,omitempty"`
	TermsAcceptedVersion int    `yaml:"terms_accepted_version,omitempty"`
	// MapDir: output dir for community-bans-{ipja4,ja4,ip}.map. Empty = Nginx.OutputDir.
	MapDir string `yaml:"map_dir,omitempty"`

	// Action: what a feed hit does, in the same vocabulary every other axis
	// uses (pow_only / captcha_only / pow_then_captcha / deny).  Empty =
	// DefaultCommunityBansAction.
	//
	// captcha_only is the default because the feed is other people's evidence:
	// a hit is strong enough to stop a solver-equipped bot, and a CAPTCHA
	// still lets a mis-reported human through under their own power.  "deny"
	// is available for operators who trust the feed enough to close the door.
	Action string `yaml:"action,omitempty"`

	// LocalMutes: install-local opt-out list.  Each entry mutes one hub feed
	// row so it is dropped before WriteMapFiles, even when subscribe_mode =
	// fetch_apply.  Key shape mirrors community_bans entry identity:
	//   "ip_only:<ip>"          (= no JA4)
	//   "ja4_only:<ja4>"        (= no IP)
	//   "ip_ja4:<ip>|<ja4>"     (= both -- pipe-separated)
	// The "共有 BAN" tab toggles entries in / out of this list; the hub copy
	// is untouched (= mute is a local override, not a hub action).
	LocalMutes []string `yaml:"local_mutes,omitempty"`

	// OperatorEndpoint: base URL for the hub-operator API (= the endpoints
	// behind GET/PATCH /api/feed/operator/*).  Only the operator running the
	// hub itself sets this; left empty on every other install (= the operator
	// review screen stays hidden).
	OperatorEndpoint string `yaml:"operator_endpoint,omitempty"`
	// OperatorTokenFile: path to a file containing the bearer token that
	// authorizes the hub-operator API.  Read on each request so rotating the
	// token does not require an admin restart.  Empty disables the screen.
	OperatorTokenFile string `yaml:"operator_token_file,omitempty"`
}

// DefaultCommunityBans*: unmask.sh hub URLs. Overridable (= for running a
// private hub or pointing test environments at a different endpoint).
const (
	DefaultCommunityBansRegisterURL = "https://unmask.sh/api/feed/register"
	DefaultCommunityBansSubmitURL   = "https://unmask.sh/api/feed/submit"
	// FeedURL is the single hub endpoint that ships promoted + reports-only
	// entries together.  WriteMapFiles filters Promoted=true before writing
	// the nginx map files so non-promoted entries stay browse-only.  Local
	// enforcement is map-only (= no copy into unmask_ban); the "共有 BAN"
	// tab is the sole UI for browsing what the hub published.
	DefaultCommunityBansFeedURL      = "https://unmask.sh/api/feed/list.json"
	DefaultCommunityBansAggregateURL = "https://unmask.sh/api/feed/aggregate"
)

// DefaultVersionCheckURL: the unmask.sh endpoint the admin overview polls for
// the latest release + changelog.  Overridable via Settings.VersionCheckURL.
const DefaultVersionCheckURL = "https://unmask.sh/api/version"

// VersionCheckURLResolved returns the effective update-check URL: the default
// when the field is empty, "" when explicitly turned off (so the admin makes no
// outbound call), else the operator's override.
// UABlacklistChain: the chain a black-listed UA actually walks into when the
// matched row / preset pinned none of its own -- the ua-filter tab's picker,
// and failing that the install's default chain.
//
// One resolver because there were three answers.  The native serve path and
// the CAPTCHA-grade calculation both fell through to the install default,
// the admin UI displayed that same value on every row, and the forward-auth
// axis alone kept a hardcoded captcha_only from before the picker existed --
// so the same black-listed visitor met a straight CAPTCHA behind a load
// balancer and a PoW-then-CAPTCHA on the module, with the UI describing only
// the latter.
func (s Settings) UABlacklistChain() string {
	if act := strings.TrimSpace(s.Nginx.ChallengeTargets.DefaultAction); IsValidRateChallengeMode(act) {
		return act
	}
	return s.RateLimit.Default.ResolvedChallengeMode()
}

// JA4DefaultChain: the chain a bot-verdict fingerprint runs when neither its
// preset nor its row pins one -- the ja4-verdicts tab's own default, and
// failing that the install's default chain.  The fallback
// nginxconf.EffectiveJA4BotChain takes, and what the settings UI names as the
// chain a row's "inherit" resolves to.
func (s Settings) JA4DefaultChain() string {
	if act := strings.TrimSpace(s.Nginx.JA4Verdicts.DefaultAction); IsValidRateChallengeMode(act) {
		return act
	}
	return s.RateLimit.Default.ResolvedChallengeMode()
}

// HoneypotDefaultChain: the chain a tripped honeypot serves when neither its
// preset nor its row pins one -- the honeypot tab's own default, and failing
// that the install's default chain, which is where the native serve starts.
// What the settings UI names as the chain a row's "inherit" resolves to, and
// as what the tab's unset default acts as.
func (s Settings) HoneypotDefaultChain() string {
	if act := strings.TrimSpace(s.Nginx.Honeypot.DefaultAction); IsValidRateChallengeMode(act) {
		return act
	}
	return s.RateLimit.Default.ResolvedChallengeMode()
}

// BanAction is what a ban that names no action of its own does, by the source
// that placed it.  A trap's is the chain the honeypot tab names for its unset
// default: the ban fell back to pow_then_captcha whatever that said.
func (s Settings) BanAction(source string) string {
	return s.Nginx.Bans.ResolveAction(source, s.HoneypotDefaultChain())
}

func (s Settings) VersionCheckURLResolved() string {
	if s.VersionCheckDisabled {
		return ""
	}
	if strings.TrimSpace(s.VersionCheckURL) == "" {
		return DefaultVersionCheckURL
	}
	return strings.TrimSpace(s.VersionCheckURL)
}

// DefaultCommunityBansAction: what a community-feed hit does when the
// operator has not picked an action.  The chain, like every other unset axis
// -- it ends in the same CAPTCHA, and the proof-of-work leg in front of it is
// how an operator judges a feed they did not compile themselves: an entry
// whose traffic cannot even run the JavaScript is a different report from one
// that clears the work and stops at the CAPTCHA.  See CommunityBans.Action.
const DefaultCommunityBansAction = RateChallengePoWThenCaptcha

// ResolvedAction returns the effective action for a feed hit: the operator's
// pick when it is a valid chain mode, else DefaultCommunityBansAction.
//
// This is the single resolver -- render.go bakes it into the nginx conf, and
// ServeChallenge reads it live -- so the two can never disagree about what a
// hit costs the visitor.
func (c CommunityBans) ResolvedAction() string {
	a := strings.TrimSpace(c.Action)
	if a == "" || !IsValidRateChallengeMode(a) {
		return DefaultCommunityBansAction
	}
	return a
}

// Subscribe mode values.
const (
	SubscribeOff        = "off"         // no pull; maps cleared so enforcement stops
	SubscribeFetch      = "fetch"       // pull for the browse list only (no enforce, no auto-apply)
	SubscribeFetchApply = "fetch_apply" // pull + nginx map enforce + auto-apply
)

// ResolvedSubscribeMode: canonical mode string.  Empty / unknown → off.
func (s CommunityBans) ResolvedSubscribeMode() string {
	switch s.SubscribeMode {
	case SubscribeFetch, SubscribeFetchApply, SubscribeOff:
		return s.SubscribeMode
	}
	return SubscribeOff
}

// SubscribeActive: true when the hub feed should be pulled (= fetch or
// fetch_apply).  Gates "should we pull / register".
func (s CommunityBans) SubscribeActive() bool {
	return s.ResolvedSubscribeMode() != SubscribeOff
}

// ApplyActive: true when pulled entries should drive nginx map enforcement +
// auto-apply (= fetch_apply only).  "fetch" pulls for browsing but never
// enforces.
func (s CommunityBans) ApplyActive() bool {
	return s.ResolvedSubscribeMode() == SubscribeFetchApply
}

// ResolvedRegisterURL: returns the default when empty.
func (s CommunityBans) ResolvedRegisterURL() string {
	if s.RegisterURL == "" {
		return DefaultCommunityBansRegisterURL
	}
	return s.RegisterURL
}

// ResolvedSubmitURL: returns the default when empty.
func (s CommunityBans) ResolvedSubmitURL() string {
	if s.SubmitURL == "" {
		return DefaultCommunityBansSubmitURL
	}
	return s.SubmitURL
}

// ResolvedFeedURL: returns the default when empty.
func (s CommunityBans) ResolvedFeedURL() string {
	if s.FeedURL == "" {
		return DefaultCommunityBansFeedURL
	}
	return s.FeedURL
}

// ResolvedAggregateURL: returns the default when empty.  This endpoint is used
// by the bans-page detail expand to fetch all submissions / votes / comments
// for an (ip, ja4) pair without going through the local banlist cache.
func (s CommunityBans) ResolvedAggregateURL() string {
	if s.AggregateURL == "" {
		return DefaultCommunityBansAggregateURL
	}
	return s.AggregateURL
}

// CurrentCommunityBansTermsVersion: bump this any time the user-facing privacy
// or terms wording changes materially.  Operators whose TermsAcceptedVersion
// is below this value need to re-accept before SubmitActive() returns true.
//
// The initial public release shipped at 1.  Raised to 2 on 2026-09-22 with
// privacy v1.1, which documents what a subscribing install now sends: the
// hourly feed pull carries the install's own token so the hub can count
// running deployments (PublishLiveness above, opt-out in the same tab).
// Everything an acceptor agreed to at v1 still holds; v1.1 adds a section
// rather than changing one.
const CurrentCommunityBansTermsVersion = 2

// SubmitActive: submission is allowed only when submit_enabled && terms
// accepted at the current version.  Operators on a stale version see a
// banner + the submit_enabled checkbox refusing to take effect until they
// re-accept.
func (s CommunityBans) SubmitActive() bool {
	return s.SubmitEnabled && s.TermsAcceptedAt > 0 && s.TermsAcceptedVersion >= CurrentCommunityBansTermsVersion
}

// SpeaksToHub: this install reports or fetches.  With both off the daemon
// says nothing to the hub by itself.
func (s CommunityBans) SpeaksToHub() bool { return s.SubmitActive() || s.SubscribeActive() }

// TermsStale: TermsAccepted is non-zero but predates the current version
// (= the operator accepted an older wording and has not yet seen the new
// one).  Used by the settings UI to surface a "please re-accept" banner
// without forcing the operator to flip submit_enabled off and on again.
func (s CommunityBans) TermsStale() bool {
	return s.TermsAcceptedAt > 0 && s.TermsAcceptedVersion < CurrentCommunityBansTermsVersion
}

// Notifications: alert notifications over two channels (webhook + mail).
type Notifications struct {
	Disabled            bool   `yaml:"disabled,omitempty"` // master switch: mutes both channels
	URL                 string `yaml:"url,omitempty"`
	Format              string `yaml:"format,omitempty"`                 // "slack" | "discord" | "generic"
	SiteLabel           string `yaml:"site_label,omitempty"`             // optional label shown in notifications; __hostname__ expands to the host id
	BanEvents           bool   `yaml:"ban_events,omitempty"`             // notify on honeypot / manual ban
	ChallengeBurst      bool   `yaml:"challenge_burst,omitempty"`        // notify on a challenge burst: 10x the hour before (notifier/burst.go)
	BurstThresholdPer5m int    `yaml:"burst_threshold_per_5m,omitempty"` // the fewest challenges in 5 minutes that can be a burst, 1 or more from the settings page (a 0 cannot be saved; one that reaches the notifier turns the notification off)
	// Per-channel pauses: mute one transport without destroying its settings
	// (the alternative was blanking the webhook URL / SMTP host to stop it).
	// MailDisabled mutes alert mail ONLY — password-reset mail still rides the
	// SMTP transport, so muting alerts cannot lock an operator out.
	WebhookDisabled bool `yaml:"webhook_disabled,omitempty"`
	MailDisabled    bool `yaml:"mail_disabled,omitempty"`
	// MailTo: explicit alert-mail recipients (MailToResolved).  When set it
	// IS the recipient list; when empty, alerts fall back to the admin users'
	// emails — so the account contact and the alert destination can be
	// separated (a mailing list, a shared alerts@ box) without registering a
	// pseudo-user to carry the address.
	MailTo string `yaml:"mail_to,omitempty"`
	// Lang: the language of the over-block alert for a recipient whose own
	// is not known -- an address in MailTo that is no account's, or an
	// account that has not used the admin yet.  "en" (default) or "ja".  An
	// account gets it in the language it last saw the admin in.  Other alert
	// mail is English.
	Lang string `yaml:"lang,omitempty"`
	// CriticalURL: a second webhook, for the alerts whose severity reaches
	// CriticalMinSeverity -- "crit" (the default: the over-block breaker) or
	// "warn" (the challenge burst and link previews stopped as well); the
	// rest go to URL.  Empty: URL takes every alert.  The pause is shared;
	// the payload format is CriticalFormat, Format when that is empty (the
	// two hooks may be different services).  A credential like URL
	// (secretFieldList).
	CriticalURL         string `yaml:"critical_url,omitempty"`
	CriticalMinSeverity string `yaml:"critical_min_severity,omitempty"`
	CriticalFormat      string `yaml:"critical_format,omitempty"` // "slack" | "discord" | "generic"; "" = Format
}

// LangResolved returns Lang when it is a language the mail is written in,
// and "en" otherwise.
func (n Notifications) LangResolved() string {
	switch n.Lang {
	case "ja", "en":
		return n.Lang
	}
	return "en"
}

// CriticalMinSeverityResolved is the lowest severity the critical webhook
// takes: "warn" when set so, "crit" otherwise.
func (n Notifications) CriticalMinSeverityResolved() string {
	if n.CriticalMinSeverity == "warn" {
		return "warn"
	}
	return "crit"
}

// CriticalFormatResolved is the payload format of the critical webhook: its
// own when it names one, else the first hook's, "slack" when that is empty
// too (the format select's first entry).
func (n Notifications) CriticalFormatResolved() string {
	switch n.CriticalFormat {
	case "slack", "discord", "generic":
		return n.CriticalFormat
	}
	switch n.Format {
	case "discord", "generic":
		return n.Format
	}
	return "slack"
}

// MailToResolved splits MailTo into addresses: at a comma, a semicolon or
// white space, as mail programs take a list.  Split at commas alone,
// "a@example.com; b@example.com" was one recipient no relay takes.  Empty
// means "fall back to the admin users' emails".
func (n Notifications) MailToResolved() []string {
	return strings.FieldsFunc(n.MailTo, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
}

// HostPlaceholder in notifications.site_label and smtp.from_name expands to
// the install's host id (server.host_id, falling back to the OS hostname) when
// the notifier / mailer config is assembled.  It lets a fleet share one
// literal config fragment instead of baking each machine's name in — and it
// deliberately expands to the HOST ID, not the raw hostname, so an alert's
// label matches the events.host column the operator would filter on.
const HostPlaceholder = "__hostname__"

// ExpandHostPlaceholder replaces every HostPlaceholder in s with hostID.
func ExpandHostPlaceholder(s, hostID string) string {
	return strings.ReplaceAll(s, HostPlaceholder, hostID)
}

// RateLimitConfig: rate-limit settings. Introduced in v0.1 (= 2026-05-10).
//
// Behavior: the render emits `limit_req_zone` + `limit_req` in server { } +
// `error_page 429 = @unmask_rate_challenge;`.  Users just paste the unmask
// block into server { } and rate-limit is wired up.
//
// Zone resolution order:
//  1. Scan Zones in index order. Adopt the first zone whose PathPatterns
//     prefix-matches.
//  2. If none match, adopt the Default zone.
//
// challenge_mode (= behavior for clients over the threshold):
//   - "captcha_only"      : straight to CAPTCHA (= compat with v0.1 behavior)
//   - "pow_only"          : PoW only. Lightweight, but robust bots pass through
//   - "pow_then_captcha"  : escalate to CAPTCHA on PoW failure. Chain in late v0.1.
//   - "deny"              : no challenge; immediately 403 block (= for API /
//     paths dedicated to known bots)
//
// v2 layout (= multi-site, post-step-b): per-site scalar overrides were
// dropped because every per-site rate variation can be expressed by adding
// a RateZone with a Site column instead.  Default carries the install-wide
// fallback (= the rate every site sees unless a more-specific zone
// matches).  Zones is a flat list; rows scope themselves with PathPatterns
// + Site, in that order from most-specific to least-specific match.
type RateLimitConfig struct {
	// Default: install-wide fallback rate.  Applied when no zone matches.
	Default RateLimitValues `yaml:"default"`
	// Zones: rate-limit rule rows.  Each carries its own RPM / burst / window
	// / mode + optional PathPatterns + Site filter.  Order matters for the
	// match: the first zone whose PathPatterns and Site both match wins.
	Zones []RateZone `yaml:"zones,omitempty"`
	// IPLimit / JA4Limit / IPJA4Limit: the per-axis default limits behind
	// the settings UI's three always-visible rows (IP / JA4 / IP+JA4).  Each
	// enabled axis runs as an independent parallel counter on every path.
	// The PRIMARY axis (first enabled in the order ip > ip+ja4 > ja4) is
	// stored in Key + Default -- the pre-axis-row representation -- and its
	// struct here stays zero, so configs written before the rows existed
	// load unchanged and older binaries keep reading the primary correctly.
	// Only non-primary rows (and rows switched off with tuned values worth
	// keeping) occupy these structs.  JA4 is off by default: a JA4 bucket is
	// shared by every user of one browser build, so enabling it is an
	// explicit operator decision, paired with a high threshold.
	IPLimit    AxisLimitConfig `yaml:"ip_limit,omitempty"`
	JA4Limit   AxisLimitConfig `yaml:"ja4_limit,omitempty"`
	IPJA4Limit AxisLimitConfig `yaml:"ipja4_limit,omitempty"`
	// Reuse: the pass-cookie reuse cap.  Every limit above counts only
	// requests WITHOUT a valid _bv (a deny zone aside), so a client that
	// solved the challenge once is never counted again for as long as its
	// cookie lives -- on every node that shares the secret.  This one counts
	// only requests WITH a valid _bv, per client address, at volumes no
	// person reaches.  On unless disabled.
	Reuse ReuseLimitConfig `yaml:"reuse,omitempty"`
	// PassBudget: the proof-of-work pass budget.  Reuse counts the requests
	// a pass is used for; this counts the passes themselves, per address and
	// fingerprint, and bans a client that solves far more often in a day
	// than a person does.  On unless disabled.
	PassBudget PassBudgetConfig `yaml:"pass_budget,omitempty"`
	// Key: which fingerprint to count requests against.
	//   "ip"     : $binary_remote_addr only (= default; behaves like classic limit_req)
	//   "ja4"    : $effective_ja4 only (= one bucket per TLS fingerprint; catches
	//              botnets that rotate through many IPs but share a JA4)
	//   "ip+ja4" : "ip|ja4" compound (= narrowest. Two distinct browsers behind
	//              one NAT IP are counted separately)
	// Empty -> "ip" default.
	Key string `yaml:"key,omitempty"`
	// Deny-page design (theme / copy preset / colors) moved to BrandingValues
	// (DenyRate*) so it follows the per-site appearance record like the logo.
	// PresetsBackfilledAt: unix seconds when the install last had its
	// built-in preset zones backfilled.  Lets BackfillRateLimitPresets()
	// run exactly once per preset family; an operator who deletes a preset
	// after a backfill does NOT see it reappear on the next admin restart.
	PresetsBackfilledAt int64 `yaml:"presets_backfilled_at,omitempty"`
}

// builtInRateLimitPresets returns the zones that BackfillRateLimitPresets
// installs on a one-time basis.  Adding a new preset family later is a
// matter of appending to this slice + bumping the stamp comparison in the
// backfill helper; existing rows are never touched, so an operator's
// edits survive.
func builtInRateLimitPresets() []RateZone {
	// Empty on purpose.  The one preset that ever shipped here --
	// unmask_admin_login, 5r/m captcha_only over /unmask/admin/login +
	// /unmask/admin/forgot-password (AUTH-5) -- turned out to be decorative:
	// the /unmask/admin/ protected path hands everyone who can reach those
	// endpoints a _bv cookie, and challenge-mode zones deliberately exempt
	// _bv holders from counting, so the zone never fired for exactly the
	// traffic it was meant to throttle.  The guard now lives where it works:
	// the handlers' own per-IP loginThrottle (login-failure lockout +
	// forgot-password request cap), which no cookie exempts.  Installs that
	// already carried the zone keep it -- backfill never rewrites operator-
	// visible rows -- it just is not seeded anymore.
	return []RateZone{}
}

// BackfillRateLimitPresets adds the built-in preset zones to an existing
// install exactly once.  The "exactly once" guarantee uses
// PresetsBackfilledAt as the marker -- a zero stamp means the install
// has never been backfilled; a non-zero stamp leaves Zones untouched no
// matter what the operator has done in the meantime.
//
// Match is by zone Name so a preset that has been renamed locally also
// counts as "present" (= the operator owns it now).  Returns true when a
// backfill actually changed Zones; callers persist the result and bump
// the stamp.
func (c *RateLimitConfig) BackfillRateLimitPresets(now int64) bool {
	if c.PresetsBackfilledAt > 0 {
		return false
	}
	c.PresetsBackfilledAt = now
	have := make(map[string]bool, len(c.Zones))
	for _, z := range c.Zones {
		have[z.Name] = true
	}
	for _, p := range builtInRateLimitPresets() {
		if have[p.Name] {
			continue
		}
		c.Zones = append(c.Zones, p)
	}
	// Always return true once stamping happens.  Even when every preset
	// zone was already present (= defaults() seeded them on a fresh
	// install), the caller still needs to persist the stamp so the next
	// restart skips this work; otherwise the function would re-enter
	// every boot, walk the list, and decide "no, nothing to do" each
	// time the admin starts.
	return true
}

// RateLimitValues: install-wide scalar parameters reused by both the
// Default block and as the value-type returned by RateZone.AsValues so
// downstream callers stay agnostic of "default vs zone match".  No per-site
// overrides at this level; per-site differences live in the zone Site
// column instead.
type RateLimitValues struct {
	// Name: nginx `limit_req_zone` zone name (alnum + "_").  Default may be
	// empty; render falls back to "unmask_rate".
	Name string `yaml:"name,omitempty"`
	// RequestsPerMin / Burst: the actual rate-limit pair.
	RequestsPerMin int `yaml:"requests_per_min"`
	Burst          int `yaml:"burst"`
	// ChallengeMode: behaviour for clients over the threshold.  Empty -> the
	// "pow_then_captcha" recommended chain.
	ChallengeMode string `yaml:"challenge_mode,omitempty"`
}

// ResolveZones: zones visible to the given site.  An empty Site applies to
// every host; a non-empty Site filters to exact match.  Order preserved so
// PathPatterns priority + admin UI ordering both survive.
func (c RateLimitConfig) ResolveZones(site string) []RateZone {
	out := make([]RateZone, 0, len(c.Zones))
	for _, z := range c.Zones {
		if z.Disabled {
			continue
		}
		if z.Site == "" || z.Site == site {
			out = append(out, z)
		}
	}
	return out
}

// ResolvedChallengeMode: empty / invalid -> pow_then_captcha.
func (v RateLimitValues) ResolvedChallengeMode() string {
	if !IsValidRateChallengeMode(v.ChallengeMode) {
		return RateChallengePoWThenCaptcha
	}
	return v.ChallengeMode
}

// AxisLimitConfig: one per-axis default limit (an IP / JA4 / IP+JA4 row of
// the default card).  JA4LimitConfig is the name it shipped under when only
// the JA4 companion existed.
type AxisLimitConfig struct {
	Enabled        bool   `yaml:"enabled,omitempty"`
	RequestsPerMin int    `yaml:"requests_per_min,omitempty"`
	Burst          int    `yaml:"burst,omitempty"`
	ChallengeMode  string `yaml:"challenge_mode,omitempty"` // empty = inherit the primary row's mode
}

// JA4LimitConfig: retained alias for the pre-axis-row name.
type JA4LimitConfig = AxisLimitConfig

// ReuseLimitConfig: the pass-cookie reuse cap (RateLimitConfig.Reuse).
//
// It renders as limit_req zones that count only requests carrying a valid
// _bv, in two tiers.  Per pass (PassRequests, PassMinutes): the plugin names
// the pass that verified ($unmask_bv_id -- one pass is one browser on one
// network), and one pass holds PassRequests requests, refilling at that many
// every PassMinutes minutes.  The window is the operator's to set: an hour
// catches the scraper that keeps at it, a few minutes the one that comes in
// bursts.  Per address (PerDay, Burst): a token bucket that holds Burst
// requests and refills at PerDay a day (nginx takes the rate per minute, so
// both tiers' refills are rounded up to a whole number a minute, and a pass's
// figure is at least its minutes).  Over either, the request goes to
// the challenge route like any rate-limit hit, and the daemon serves a
// CAPTCHA on every request while the client stays over (captcha_only), or
// the deny page (deny).  The per-pass tier is the precise one -- the people
// behind an office proxy or a carrier NAT each have their own budget, and a
// solved CAPTCHA is a new pass with a budget of its own -- and the per-address
// tier is what keeps a client from going round it: a PoW pass gives no way
// past that one, and neither does a new one, so the address's day is bounded
// however many passes it mints -- which is also why a short window on the
// first tier needs no long one beside it.  The seeds sit far above what a
// person does in an hour or a day, and far below what a scraper that keeps
// reusing one pass does.
//
// On by default -- a tightening added in ReuseAddedIn, so an install on the
// "review" upgrade policy holds it until the upgrade is acknowledged
// (nginxconf.ReuseCapActive); the per-pass tier came in ReusePassAddedIn and
// is held on its own until that release is (nginxconf.ReusePassActive).
type ReuseLimitConfig struct {
	Disabled     bool   `yaml:"disabled,omitempty"`
	PerDay       int    `yaml:"per_day,omitempty"`       // 0 -> ReuseSeedPerDay
	Burst        int    `yaml:"burst,omitempty"`         // 0 -> ReuseSeedBurst
	PassRequests int    `yaml:"pass_requests,omitempty"` // 0 -> ReusePassSeedRequests
	PassMinutes  int    `yaml:"pass_minutes,omitempty"`  // 0 -> ReusePassSeedMinutes
	Action       string `yaml:"action,omitempty"`        // captcha_only (default) | deny
}

// ReuseSeedPerDay / ReuseSeedBurst: the per-address defaults, far above what
// a person does (see ReuseLimitConfig).  ReuseMinPerDay: nginx's smallest
// rate, one request a minute.  ReuseZoneName: the zone it renders as,
// reserved like the axis rows' names; the per-pass and the solved-CAPTCHA
// tiers render as ReuseZoneName + "_pass" / "_captcha".  ReuseAddedIn: the
// release that turned the cap on, for the upgrade review.
//
// ReusePassSeedRequests / ReusePassSeedMinutes: the per-pass default, 500
// requests every 60 minutes.  One browser on one network takes a page a few
// seconds apart at the fastest, with the assets and scripts behind each page
// largely bypassed; 500 an hour is minutes of that without a pause, and a
// scraper driving one pass is past it inside the hour.  ReusePassMaxMinutes:
// a day -- past that the address tier's daily figure is the one that speaks.
// The figure has no floor of its own: nginx's smallest rate is one request a
// minute, so it is at least the window's minutes (PassWindowErr).
// ReusePassAddedIn: the release that added the tier.
const (
	ReuseAddedIn    = "v0.1.49"
	ReuseSeedPerDay = 10000
	ReuseSeedBurst  = 2000
	ReuseMinPerDay  = 1440
	ReuseMaxPerDay  = 10000000
	ReuseMaxBurst   = 1000000
	ReuseZoneName   = "unmask_reuse"

	ReusePassAddedIn      = "v0.1.53"
	ReusePassSeedRequests = 500
	ReusePassSeedMinutes  = 60
	ReusePassMaxRequests  = 1000000
	ReusePassMaxMinutes   = 1440
	// NamedRescueZoneName: the name-only crawler budget zone
	// (SearchBotsConfig.NameOnlyRatePerMinResolved).
	NamedRescueZoneName = "unmask_named_rate"
)

// IsZero lets yaml.v3 honour omitempty: an install that never touched the
// cap -- on, at the seeds, captcha_only -- writes no reuse key.
func (c ReuseLimitConfig) IsZero() bool { return c == ReuseLimitConfig{} }

// ResolvedPerDay / ResolvedBurst: the stored value, or the seed when unset.
func (c ReuseLimitConfig) ResolvedPerDay() int {
	if c.PerDay <= 0 {
		return ReuseSeedPerDay
	}
	return c.PerDay
}

func (c ReuseLimitConfig) ResolvedBurst() int {
	if c.Burst <= 0 {
		return ReuseSeedBurst
	}
	return c.Burst
}

// ResolvedAction: deny when set so, else captcha_only -- the only two that
// mean anything to a client that already holds a pass (a PoW would hand it a
// new one).
func (c ReuseLimitConfig) ResolvedAction() string {
	if c.Action == RateChallengeDeny {
		return RateChallengeDeny
	}
	return RateChallengeCaptchaOnly
}

// RatePerMin: PerDay as nginx's per-minute rate, rounded up, at least 1.
func (c ReuseLimitConfig) RatePerMin() int {
	n := (c.ResolvedPerDay() + 1439) / 1440
	if n < 1 {
		n = 1
	}
	return n
}

// ResolvedPassRequests: the per-pass budget, or the seed when unset.  It is
// both the burst one pass holds and what the window refills.
func (c ReuseLimitConfig) ResolvedPassRequests() int {
	if c.PassRequests <= 0 {
		return ReusePassSeedRequests
	}
	return c.PassRequests
}

// ResolvedPassMinutes: the window the per-pass budget refills over, or the
// seed when unset.
func (c ReuseLimitConfig) ResolvedPassMinutes() int {
	if c.PassMinutes <= 0 {
		return ReusePassSeedMinutes
	}
	return c.PassMinutes
}

// PassRatePerMin: the per-pass budget as nginx's per-minute rate -- the
// figure over the window's minutes, rounded up, at least 1.
func (c ReuseLimitConfig) PassRatePerMin() int {
	m := c.ResolvedPassMinutes()
	n := (c.ResolvedPassRequests() + m - 1) / m
	if n < 1 {
		n = 1
	}
	return n
}

// PassWindowErr: why the per-pass figure and window cannot stand together,
// nil when they can.  nginx refills a zone by whole requests a minute and one
// is the least it takes, so a figure below the window's minutes would refill
// faster than it says: 30 requests every 60 minutes would render as one a
// minute, 60 an hour.  Blank fields count at their seeds.
func (c ReuseLimitConfig) PassWindowErr() error {
	if n, m := c.ResolvedPassRequests(), c.ResolvedPassMinutes(); n < m {
		return fmt.Errorf("the per-pass figure (%d) must be at least its window's minutes (%d): nginx refills one request a minute at the least", n, m)
	}
	return nil
}

// PassBudgetConfig: the proof-of-work pass budget (RateLimitConfig.PassBudget).
//
// The reuse cap counts the requests a pass is used for.  This counts the
// passes themselves: how many times one client -- an address and a TLS
// fingerprint -- solves the proof-of-work in a day.  A person solves it once
// per cookie lifetime on each network they use; a client that solves it on
// every page, carrying no cookie from one to the next, solves hundreds of
// times a day, and the reuse cap never sees it reuse anything.  Over the
// budget the client is banned for BanHours (source rate_limit_abuse, the
// address and the fingerprint together) under Action: captcha_only by
// default, which shows the client a CAPTCHA on every request for as long as
// the ban lasts (solving it lifts nothing: the ban list is read ahead of the
// pass); deny for the deny page.  Counted from the passes the daemon sees,
// each once: the ones the
// challenge page reports (pass_trace.go) and the ones the access log shows
// an address presenting (pass_budget.go, ObservePass) -- so a client that
// mints its cookies itself and reports nothing is counted by the passes it
// uses.  An address on the bypass list, a crawler verified by its range and
// an address inside a relay's range are never counted, and a CAPTCHA pass
// counts like a proof-of-work pass.  The seed sits
// above what a shared address produces -- an office or carrier NAT whose
// users run one browser build share a key, and each solves once per cookie
// lifetime -- and far below a page-by-page solver.
//
// On by default -- a tightening added in PassBudgetAddedIn, held on the
// "review" upgrade policy until acknowledged (nginxconf.PassBudgetActive).
type PassBudgetConfig struct {
	Disabled bool   `yaml:"disabled,omitempty"`
	PerDay   int    `yaml:"per_day,omitempty"`   // 0 -> PassBudgetSeedPerDay
	Action   string `yaml:"action,omitempty"`    // captcha_only (default) | deny
	BanHours int    `yaml:"ban_hours,omitempty"` // 0 -> PassBudgetSeedBanHours
}

// PassBudgetSeedPerDay / PassBudgetSeedBanHours: the defaults (see
// PassBudgetConfig).  PassBudgetAddedIn: the release that turned it on, for
// the upgrade review.
const (
	PassBudgetAddedIn      = "v0.1.53"
	PassBudgetSeedPerDay   = 500
	PassBudgetMinPerDay    = 20
	PassBudgetMaxPerDay    = 1000000
	PassBudgetSeedBanHours = 24
	PassBudgetMaxBanHours  = 24 * 30
)

// IsZero lets yaml.v3 honour omitempty: an untouched budget writes no key.
func (c PassBudgetConfig) IsZero() bool { return c == PassBudgetConfig{} }

// ResolvedPerDay / ResolvedBanHours: the stored value, or the seed when unset.
func (c PassBudgetConfig) ResolvedPerDay() int {
	if c.PerDay <= 0 {
		return PassBudgetSeedPerDay
	}
	return c.PerDay
}

func (c PassBudgetConfig) ResolvedBanHours() int {
	if c.BanHours <= 0 {
		return PassBudgetSeedBanHours
	}
	return c.BanHours
}

// ResolvedAction: deny when set so, else captcha_only -- as the reuse cap's,
// the two that mean anything to a client that solves the proof-of-work.
func (c PassBudgetConfig) ResolvedAction() string {
	if c.Action == RateChallengeDeny {
		return RateChallengeDeny
	}
	return RateChallengeCaptchaOnly
}

// IsValidReuseAction: the actions the reuse cap accepts.
func IsValidReuseAction(a string) bool {
	return a == RateChallengeCaptchaOnly || a == RateChallengeDeny
}

// IsZero lets yaml.v3 honour the field's omitempty: an untouched companion
// (never enabled, never tuned) writes no ja4_limit key at all, so a no-op
// save keeps the config byte-identical.
func (j AxisLimitConfig) IsZero() bool {
	return j == AxisLimitConfig{}
}

// JA4LimitZoneName / IPLimitZoneName / IPJA4LimitZoneName: reserved nginx
// zone names the non-primary axis rows render as.  The zone form refuses
// operator zones with these names.
const (
	JA4LimitZoneName   = "unmask_rate_ja4"
	IPLimitZoneName    = "unmask_rate_ip"
	IPJA4LimitZoneName = "unmask_rate_ipja4"
)

// AxisZoneName: the reserved zone name a NON-primary axis row renders as.
// (The primary row renders as the classic default zone, normally
// "unmask_rate".)
func AxisZoneName(kind string) string {
	switch kind {
	case RateLimitKeyJA4:
		return JA4LimitZoneName
	case RateLimitKeyIPAndJA4:
		return IPJA4LimitZoneName
	default:
		return IPLimitZoneName
	}
}

// AxisSeed*: the placeholder thresholds an axis row adopts when enabled with
// its fields left blank.  JA4 seeds high: one bucket covers every user of a
// browser build, so the default must not bite crowds.
func AxisSeedRPM(kind string) int {
	if kind == RateLimitKeyJA4 {
		return 600
	}
	return 100
}

// RateZoneNameTaken reports whether name is one of the zones unmask renders by
// itself: nginx refuses a second zone of the name ("is already bound to key").
// The default zone's own name is a setting (RateLimitConfig.Default.Name).
func RateZoneNameTaken(name string) bool {
	switch name {
	case JA4LimitZoneName, IPLimitZoneName, IPJA4LimitZoneName,
		ReuseZoneName, ReuseZoneName + "_captcha", ReuseZoneName + "_pass",
		NamedRescueZoneName:
		return true
	}
	return numberedZoneRE.MatchString(name)
}

// numberedZoneRE: the zones of the throttling country, network and custom
// rules, one per rule.
var numberedZoneRE = regexp.MustCompile(`^(?:georate|asnrate|crrate)_[0-9]+$`)

func AxisSeedBurst(kind string) int {
	if kind == RateLimitKeyJA4 {
		return 100
	}
	return 50
}

// AxisRow: one row of the default card's axis table, resolved from the
// legacy (Key + Default) representation plus the per-axis structs.  Display
// fields (Label / Field) ride along for the template.
type AxisRow struct {
	Kind    string // RateLimitKeyIP / ...JA4 / ...IPAndJA4
	Field   string // form-field fragment: "ip" / "ja4" / "ipja4"
	Label   string // "IP" / "JA4" / "IP+JA4"
	Primary bool   // stored in Key+Default; its mode is what "" inherits

	On             bool
	RequestsPerMin int
	Burst          int
	ChallengeMode  string
}

// BurstInForce is the burst nginx is given for the row: the stored figure, or
// where that is 0 (left out of config.yml) the row's default.  nginx takes no
// burst of 0.
func (r AxisRow) BurstInForce() int {
	switch {
	case r.Burst > 0:
		return r.Burst
	case r.Primary:
		return AxisSeedBurst(RateLimitKeyIP)
	}
	return AxisSeedBurst(r.Kind)
}

// ZoneBurst is the burst nginx is given for a named zone: the zone's own, or
// where that is 0 (left out of config.yml) the one of the default card's
// primary row.  The page shows this figure and takes none of 0: the row said
// "0" while nginx let fifty requests through at once.
func (rl RateLimitConfig) ZoneBurst(z RateZone) int {
	if z.Burst > 0 {
		return z.Burst
	}
	for _, row := range rl.DefaultAxisRows() {
		if row.Primary {
			return row.BurstInForce()
		}
	}
	return AxisSeedBurst(RateLimitKeyIP)
}

// DefaultAxisRows resolves the three axis rows in display order (IP, JA4,
// IP+JA4).  The Key axis starts as an enabled row carrying Default's values;
// a non-zero per-axis struct then defines its row outright (normally only
// non-primary rows have one -- see the field comment).  If everything ends up
// off (hand-edited config), the Key axis is forced back on so the default
// zone never vanishes.  Primary = first enabled in ip > ip+ja4 > ja4 order.
func (rl RateLimitConfig) DefaultAxisRows() []AxisRow {
	rows := []AxisRow{
		{Kind: RateLimitKeyIP, Field: "ip", Label: "IP"},
		{Kind: RateLimitKeyJA4, Field: "ja4", Label: "JA4"},
		{Kind: RateLimitKeyIPAndJA4, Field: "ipja4", Label: "IP+JA4"},
	}
	idx := map[string]int{RateLimitKeyIP: 0, RateLimitKeyJA4: 1, RateLimitKeyIPAndJA4: 2}
	primaryKind := rl.ResolvedKey()
	r := &rows[idx[primaryKind]]
	r.On = true
	r.RequestsPerMin = rl.Default.RequestsPerMin
	r.Burst = rl.Default.Burst
	r.ChallengeMode = rl.Default.ChallengeMode
	for kind, st := range map[string]AxisLimitConfig{
		RateLimitKeyIP:       rl.IPLimit,
		RateLimitKeyJA4:      rl.JA4Limit,
		RateLimitKeyIPAndJA4: rl.IPJA4Limit,
	} {
		if st.IsZero() {
			continue
		}
		r := &rows[idx[kind]]
		r.On = st.Enabled
		r.RequestsPerMin = st.RequestsPerMin
		r.Burst = st.Burst
		r.ChallengeMode = st.ChallengeMode
	}
	anyOn := false
	for i := range rows {
		anyOn = anyOn || rows[i].On
	}
	if !anyOn {
		r := &rows[idx[primaryKind]]
		r.On = true
		if r.RequestsPerMin == 0 {
			r.RequestsPerMin = rl.Default.RequestsPerMin
		}
	}
	for _, kind := range []string{RateLimitKeyIP, RateLimitKeyIPAndJA4, RateLimitKeyJA4} {
		if rows[idx[kind]].On {
			rows[idx[kind]].Primary = true
			break
		}
	}
	return rows
}

// Active reports whether the companion actually enforces: enabled with a
// usable threshold (a zero rpm would render an nginx rate of 0r/m).
func (j AxisLimitConfig) Active() bool {
	return j.Enabled && j.RequestsPerMin > 0
}

// Rate-limit key kinds.
const (
	RateLimitKeyIP       = "ip"
	RateLimitKeyJA4      = "ja4"
	RateLimitKeyIPAndJA4 = "ip+ja4"
)

// IsValidRateLimitKey: validate the key kind submitted via form / yaml.
func IsValidRateLimitKey(k string) bool {
	switch k {
	case RateLimitKeyIP, RateLimitKeyJA4, RateLimitKeyIPAndJA4:
		return true
	}
	return false
}

// ResolvedKey: returns the configured Key, defaulting to "ip" when empty.
func (rl RateLimitConfig) ResolvedKey() string {
	if rl.Key == "" {
		return RateLimitKeyIP
	}
	return rl.Key
}

// ZoneKeyResolved: the counter-key kind one zone actually counts against --
// its own Key when set (and valid), the install-wide key otherwise.
func (rl RateLimitConfig) ZoneKeyResolved(z RateZone) string {
	if IsValidRateLimitKey(z.Key) {
		return z.Key
	}
	return rl.ResolvedKey()
}

// ZoneMode: what a named zone answers over its limit -- its own mode when it
// has one, the default card's primary row's otherwise ("follows the IP row"
// on the page).
func (rl RateLimitConfig) ZoneMode(z RateZone) string {
	if IsValidRateChallengeMode(z.ChallengeMode) {
		return z.ChallengeMode
	}
	return rl.Default.ResolvedChallengeMode()
}

// ResolvedRateZone: one enforcement row for a request -- the zone's values
// (its mode resolved) plus its resolved counter-key kind.
type ResolvedRateZone struct {
	RateLimitValues
	Key string
	// Everywhere: it counts on every path of every site -- a row of the
	// default card, or a named zone that names neither.
	Everywhere bool
}

// ResolveZonesAll returns every enforcement row that applies to (path, site):
// enabled custom zones in config order, then the Default -- ALL of them, not
// first-match.  This mirrors protect.inc, which stacks one limit_req per
// zone, and nginx counts the request in each.
//
// also: the request's URI in the other forms it is known in.  A zone's
// patterns are held against every form, as the native render holds them
// against the URI as the client sent it and against the path nginx routes
// the request by (http.inc, the _sent and _routed maps): the request is on a
// zone's paths when a pattern matches any of them.  Held against the URI as
// sent alone, "/wp-login%2Ephp" was on no zone's paths, and was served as
// /wp-login.php.
func (rl RateLimitConfig) ResolveZonesAll(path, site string, also ...string) []ResolvedRateZone {
	out := make([]ResolvedRateZone, 0, len(rl.Zones)+1)
	for _, z := range rl.Zones {
		if z.Disabled {
			continue
		}
		// The row's site as nginx keys the zone on it, whole and in
		// brackets, against the request's as the daemon keeps one.
		if z.Site != "" && RequestSite(z.Site) != site {
			continue
		}
		if !z.MatchPath(path) && !z.matchAnyPath(also) {
			continue
		}
		out = append(out, ResolvedRateZone{
			RateLimitValues: RateLimitValues{
				Name:           z.Name,
				RequestsPerMin: z.RequestsPerMin,
				Burst:          z.Burst,
				ChallengeMode:  rl.ZoneMode(z),
			},
			Key:        rl.ZoneKeyResolved(z),
			Everywhere: z.Site == "" && len(z.PathPatterns) == 0,
		})
	}
	rows := rl.DefaultAxisRows()
	defName := rl.Default.Name
	if defName == "" {
		defName = "unmask_rate" // same fallback the native render applies
	}
	var primaryMode string
	for _, row := range rows {
		if row.Primary {
			primaryMode = row.ChallengeMode
		}
	}
	// Primary first (attribution prefers the familiar default-zone name),
	// then the other enabled axes in display order.
	for _, primaryPass := range []bool{true, false} {
		for _, row := range rows {
			if !row.On || row.Primary != primaryPass {
				continue
			}
			name := AxisZoneName(row.Kind)
			mode := row.ChallengeMode
			if row.Primary {
				name = defName
			} else if mode == "" {
				mode = primaryMode // inherit the primary row's chain
			}
			rpm := row.RequestsPerMin
			if rpm <= 0 {
				rpm = AxisSeedRPM(row.Kind) // hand-edited enable without a rate
			}
			out = append(out, ResolvedRateZone{
				RateLimitValues: RateLimitValues{
					Name:           name,
					RequestsPerMin: rpm,
					Burst:          row.Burst,
					ChallengeMode:  mode,
				},
				Key:        row.Kind,
				Everywhere: true,
			})
		}
	}
	return out
}

// Deny-page theme values (= the allowlist).  "auto" follows the visitor's OS.
const (
	DenyThemeAuto  = "auto"
	DenyThemeLight = "light"
	DenyThemeDark  = "dark"
)

// IsValidDenyTheme reports whether s is a known deny-page theme.
func IsValidDenyTheme(s string) bool {
	switch s {
	case DenyThemeAuto, DenyThemeLight, DenyThemeDark:
		return true
	}
	return false
}

// RateZone: definition of one named rate-limit zone.  It is a limit of its
// own beside the default card's: a request counts in every zone whose paths
// and site it falls in, and in the default rows as well (ResolveZonesAll), so
// a zone cannot give its paths more room than the default.
//
// Name: nginx `limit_req_zone` name syntax (= alnum + "_").
// PathPatterns: regular expressions (MatchPath); a match against any one puts
// the request in the zone, and an empty list is every path.
//
// ChallengeMode: empty → the default card's primary row's (ZoneMode).
type RateZone struct {
	Name           string   `yaml:"name,omitempty"`
	RequestsPerMin int      `yaml:"requests_per_min"`
	Burst          int      `yaml:"burst"`
	PathPatterns   []string `yaml:"path_patterns,omitempty"`
	ChallengeMode  string   `yaml:"challenge_mode,omitempty"`
	// Site: optional Host filter for this zone.  "" applies to every site;
	// a host string (= normalised via siteFromRequest) limits the zone to
	// requests landing on that vhost: nginx counts no other site's requests
	// in it (the render keys the zone on $host), and the daemon reads its
	// mode for no other site's.
	Site string `yaml:"site,omitempty"`
	// Disabled: keep the row (thresholds, paths, mode) but stop enforcing it.
	// The same "switch it off without losing what you tuned" affordance the
	// other rule lists carry -- an operator testing whether a zone is causing
	// a report should not have to delete it and retype it afterwards.  Every
	// evaluation path skips a disabled zone: the native render (the zone is
	// not emitted at all), the daemon's zone resolver (ResolveZonesAll), and
	// the deny-overlap detection that drives the compose warning.
	Disabled bool `yaml:"disabled,omitempty"`
	// Key: per-zone counter-key kind ("ip" / "ja4" / "ip+ja4").  Empty =
	// inherit the install-wide RateLimit.Key, so nothing counts against JA4
	// unless a zone explicitly opts in.  A JA4-keyed zone shares one counter
	// across every client with the same TLS fingerprint (= all users of one
	// browser build), which is what catches a botnet rotating through many
	// IPs -- and why such a zone belongs with high thresholds and a
	// challenge-mode action rather than deny.
	Key string `yaml:"key,omitempty"`
}

// Challenge-mode constants for rate-limit.
const (
	RateChallengeCaptchaOnly    = "captcha_only"
	RateChallengePoWOnly        = "pow_only"
	RateChallengePoWThenCaptcha = "pow_then_captcha"
	RateChallengeDeny           = "deny"
)

// IsValidRateChallengeMode: validates challenge_mode values from form/yaml.
func IsValidRateChallengeMode(mode string) bool {
	switch mode {
	case RateChallengeCaptchaOnly, RateChallengePoWOnly, RateChallengePoWThenCaptcha, RateChallengeDeny:
		return true
	}
	return false
}

// MatchPath: whether any of the zone's PathPatterns matches the path.
//
// Patterns are REGULAR EXPRESSIONS, case-insensitive, unanchored -- the same
// grammar and the same case rule as the other block-side path lists
// (protected paths, honeypot), and what the native render emits with "~*".
// They used to be literal prefixes here while native interpolated them into a
// regex, which was one config meaning two things per deploy mode; aligning on
// the literal reading fixed that first, and this second step drops the odd one
// out so every path field in the product shares one grammar.  An operator who
// wants a prefix anchors it (^/api/), exactly as on the other tabs.
//
// Empty PathPatterns → true (= applies to all paths / for the Default zone).
// An unparsable pattern never matches: the settings form rejects those on
// save, so reaching here with one means a hand-edited config, and silently
// applying a rate limit nobody can read is worse than not applying it.
func (z RateZone) MatchPath(path string) bool {
	if len(z.PathPatterns) == 0 {
		return true
	}
	for _, p := range z.PathPatterns {
		if p == "" {
			continue
		}
		re := cachedPathRe(p)
		if re != nil && re.MatchString(path) {
			return true
		}
	}
	return false
}

// matchAnyPath: whether the zone names paths and one of them matches any of
// forms (MatchPath's own answer for a zone without patterns is its first
// argument's).
func (z RateZone) matchAnyPath(forms []string) bool {
	if len(z.PathPatterns) == 0 {
		return false
	}
	for _, f := range forms {
		if f != "" && z.MatchPath(f) {
			return true
		}
	}
	return false
}

// cachedPathRe compiles a case-insensitive path pattern once per distinct
// string.  MatchPath sits on the request path (ResolveZonesAll runs on every
// rate-limit route hit), so a compile per call would be a per-request cost on
// a hot path; nil for a pattern that does not compile.
var (
	pathReMu    sync.Mutex
	pathReCache = map[string]*regexp.Regexp{}
)

func cachedPathRe(pat string) *regexp.Regexp {
	pathReMu.Lock()
	defer pathReMu.Unlock()
	if re, ok := pathReCache[pat]; ok {
		return re
	}
	re, err := regexp.Compile("(?i)" + PatternRegex(pat))
	if err != nil {
		re = nil
	}
	// Bounded: patterns come from the config, so the set is small and stable;
	// the guard is for a pathological hand-edited file, not normal use.
	if len(pathReCache) > 1024 {
		pathReCache = map[string]*regexp.Regexp{}
	}
	pathReCache[pat] = re
	return re
}

// DefaultBanFilePath is nginx.honeypot.ban_file_path when config.yml names
// none.  The module's run-time bypass list is written beside it
// (nginxconf.BypassRuntimePath), so a test suite that renders and saves
// settings the way the daemon does points this into a directory of its
// own: run as root, it would otherwise replace the lists a running nginx
// reads.
var DefaultBanFilePath = "/var/lib/unmask/nginx/banned.txt"

// DefaultOutputDir is nginx.output_dir when config.yml names none.  A variable
// for the same reason: a suite that saves settings renders there.
var DefaultOutputDir = "/var/lib/unmask/nginx"

func defaults() Settings {
	return Settings{
		EventsRetentionDays:   7,
		EventsBatchSize:       100,
		EventsBatchIntervalMs: 1000,
		// Notifications / SMTP carry their effective defaults here because the
		// consumers read the fields directly (no Resolved* indirection), and
		// the settings tabs display + persist exactly these values.
		Notifications: Notifications{Format: "slack", BurstThresholdPer5m: 50},
		SMTP:          SMTP{Port: 587},
		DB: DB{
			Driver:     "sqlite",
			SQLitePath: "/var/lib/unmask/unmask.sqlite",
			MariaDB: MariaDB{
				Host: "127.0.0.1", Port: 3306,
				User: "unmask", Database: "unmask",
			},
		},
		Challenge: ChallengeConfig{
			Default: ChallengeValues{
				PowCookieValidSeconds:     86400 * 7,  // 7 days — automatic proof, refresh more often
				CaptchaCookieValidSeconds: 86400 * 14, // 14 days — human-effort proof, keep longer
				DebugRateLimitPer5Min:     20,
				CaptchaProvider: Captcha{
					Provider:              "builtin",
					BuiltinScoreThreshold: DefaultBuiltinScoreThreshold,
					RecaptchaMinScore:     0.5,
				},
			},
		},
		Branding: Branding{
			Default: BrandingValues{
				// Default copy preset is "friendly" — strictly better than
				// the old "Verifying your browser…" baseline that triggered
				// "is my browser infected?" confusion in real users.  Logo /
				// site name / footer stay blank until the operator fills them
				// in via the branding panel.
				CopyPreset: BrandingPresetFriendly,
				// Must be a member of the handler-side challengeThemes
				// allowlist ("default" was not: the theme/appearance save
				// snapped it to auto, mutating a fresh install's stored value
				// on the very first save).
				Theme: "auto",
			},
		},
		RateLimit: RateLimitConfig{
			// The Default record applies to every site that has no entry in
			// RateLimit.Sites.  100r/m + burst 50.  Challenge mode is
			// pow_then_captcha (= recommended chain): stall with PoW + verify
			// with CAPTCHA.  Legitimate users typically only need PoW.
			Default: RateLimitValues{
				Name:           "unmask_rate",
				RequestsPerMin: 100,
				Burst:          50,
				ChallengeMode:  RateChallengePoWThenCaptcha,
			},
			// Preset zones are seeded via BackfillRateLimitPresets on the first
			// admin start (= idempotent, stamp guarded).  Keeping defaults()
			// zone list empty lets e2e config.yml load without the preset
			// triggering Save() side-effects in fresh-install code paths.
		},
		Global: GlobalConfig{
			// Known browsers get a transparent first-visit PoW by default
			// (pow_only).  Even a real-browser UA can be a bot that mimics a
			// browser JA4 + UA closely enough to pass the axes, so out of the
			// box every no-match request is gated with a PoW a script can't
			// solve -- defense in depth behind the JA4 axis.  One solve sets the
			// _bv cookie and the rest of its validity window sails through, so a
			// genuine user only feels it on the first visit.
			// known_browser_action: pass lets every browser UA through with
			// zero friction, one with a block verdict from its JA4 included.
			// Unknown UAs likewise PoW.
			//
			// Both by an empty value, which is what the page calls "not set"
			// and says follows the default from version to version.
			// KnownBrowserAction had "pow_only" written here: whichever tab
			// was saved next put it into config.yml as the operator's choice.
			KnownBrowserAction: "",
			UnknownUAAction:    "",
			// Header integrity on by default.  A UA claiming Chrome / Edge /
			// Opera that carries no Sec-CH-UA over HTTPS is contradicting
			// itself -- a real Chromium always sends client hints there -- and
			// the population it catches is almost purely non-human: over a day
			// on two production sites, a vanishingly small share of the
			// challenges it served ran the page's JS at all, and hardly any
			// visitor completed one.  That is a lower
			// false-positive rate than the stale-browser tier next to it.
			// Forging a User-Agent is a one-liner; sending the whole coherent
			// header set a browser sends is not, and this axis charges for the
			// difference.  It is clamped to a challenge (never a hard block),
			// so the cost of the rare miss -- a TLS-intercepting proxy that
			// strips the header -- is one solvable screen, not a lockout.
			HeaderIntegrity: true,
		},
		Server: Server{
			Bind:     "127.0.0.1",
			Port:     9477,
			BasePath: basePath,
		},
		NginxLog: NginxLog{
			Enabled:    true,
			SocketPath: "/run/unmask/log.sock",
		},
		// IPGeo default points at the unmask-scoped install path that
		// `unmask install-ipgeo` writes to.  The file is NOT bundled
		// (= DB-IP Lite is dl on demand); if it doesn't exist, ipgeo.Reader
		// quietly stays in "no DB" mode and the geo axis short-circuits to
		// silent.  Once install-ipgeo runs, admin's next reload picks it up.
		IPGeo: IPGeo{
			MMDBPath: "/var/lib/unmask/ipgeo/dbip-country.mmdb",
			// ASN DB is optional but defaults to the DB-IP managed path so
			// the network tab's ASN radio pre-selects "DB-IP".  Users who
			// pick "none" get this cleared on save.
			MMDBASNPath:   "/var/lib/unmask/ipgeo/dbip-asn.mmdb",
			AutoFetch:     true,
			AutoUpdate:    true,
			AutoUpdateASN: true,
		},
		CommunityBans: CommunityBans{
			SubmitEnabled: false,
			// Subscribe + auto-apply the shared feed out of the box (secure by
			// default, in line with the challenge-by-default posture).  The
			// enforcement surface is guarded: only promoted (judged, high-score)
			// entries are written to the nginx maps, and whitelisted-crawler IPs
			// (Googlebot / Bingbot / GPTBot ranges, internal LBs) are stripped
			// before enforcement (the search-engine-accident guard), so the
			// classic "blocked a search bot" failure can't happen here.
			// Submitting (sharing this install's own bans) stays opt-in behind
			// the terms acceptance; only the consume side defaults on.
			SubscribeMode:   SubscribeFetchApply,
			PublishCountry:  true, // reporter-side country code on by default so the feed shows a global picture; opt-out remains available in the settings UI
			PublishLiveness: true, // ditto for the pull's token: on by default so the hub can count running installs at all, opt-out in the same tab
			RegisterURL:     DefaultCommunityBansRegisterURL,
			SubmitURL:       DefaultCommunityBansSubmitURL,
			FeedURL:         DefaultCommunityBansFeedURL,
			AggregateURL:    DefaultCommunityBansAggregateURL,
		},
		Nginx: Nginx{
			// /var/lib/ rather than /etc/ because everything below this point
			// is admin-rendered (= DO NOT EDIT) -- /etc/ is reserved for the
			// hand-edited config.yml per FHS.  Future apache support will live
			// at /var/lib/unmask/apache/ alongside /var/lib/unmask/nginx/.
			OutputDir: DefaultOutputDir,
			// UpstreamAddr stays empty so buildUpstreamServer derives the
			// upstream from server.bind (TCP or unix:).  An operator deploys
			// admin and nginx in separate network namespaces (= docker
			// compose, k8s) can set it explicitly to e.g. "unmask:9477".
			SeenVersion: "v0.1", // baseline for new-preset NEW-badge gating
			// AdminAllowedIPs defaults to empty = NO IP restriction on the
			// admin UI (login + CSRF + login rate-limit still apply).  The
			// wizard intentionally leaves it empty — an auto-guessed CIDR
			// would lock a roaming operator out of the UI needed to fix it —
			// so restricting it is a documented post-setup operator step
			// (settings → nginx).  Enforcement lives in
			// handlers.AdminIPAllowMiddleware, not in the rendered nginx conf.
			AdminAllowedIPs:  nil,
			MetricsAllowFrom: nil,
			// The crawler IP-range presets that shipped up to 0.1.63 are ON by
			// default -- this is the "search bot rescue" safety net required by
			// the CLAUDE.md design principle: always let search bots through.
			// Operators uncheck a row in the UI to drop its ID from this list.
			//
			// A preset of a later release does not go in here.  A config.yml
			// without this key, one that was never saved in the admin, takes
			// the list from here at every upgrade as well, and a new ID would
			// pass the addresses of a crawler that its operator stops by name.
			// The UA filter turns such a list on, on a fresh install as on any
			// other, where it passes every name behind it
			// (nginxconf/autobypass.go).
			//
			// "datadog-synthetics", "ahrefs", "uptimerobot", "pingdom" and
			// "google-agent" are left out on purpose: what comes from those
			// addresses is what the vendor's customers and users asked for
			// (nginxconf/iprange.go).  Each list backs its vendor's name
			// without bypassing anything (nginxconf/uagate.go), and
			// bypasses only where the operator checks the row.
			BypassIPEnabledPresets: []string{
				"google-common", "google-special", "google-user-triggered",
				"bing", "duckduckbot", "duckassistbot",
				"applebot", "amazonbot",
				"openai-gptbot", "openai-searchbot", "openai-chatgpt-user", "openai-adsbot",
				"perplexitybot", "perplexity-user",
				"claude",
				"chrome-prefetch-proxy",
			},
			ChallengeTargets: ChallengeTargetsConfig{
				// The out-of-the-box "challenge every visitor" posture lives
				// in the Global axis (empty KnownBrowserAction and
				// UnknownUAAction = pow_only), NOT here: this list only names
				// UAs challenged unconditionally.  Search / AI bots are
				// reliably bypassed via the other path (= SearchBots +
				// official IP range two-tier rescue), so SEO incidents don't
				// occur.
				//
				// Only presets that still exist may be listed: the ua-filter
				// save rebuilds this list from nginxconf.ChallengeTargetGroups
				// (currently just "empty"), so retired IDs (cli / python_libs
				// / ...) would be dropped on the first save anyway.
				DisabledPresets: []string{"empty"},
			},
			Honeypot: HoneypotConfig{
				// All presets OFF by default. Treating a real path on an
				// existing site (e.g., /wp-login.php in active use) as a
				// honeypot would CAPTCHA legitimate users, so the user
				// explicitly enables only groups they've confirmed are
				// "paths we never touch in our environment".
				DisabledPresets: []string{
					"wordpress", "secrets", "cms-admin", "shell", "cgi-tomcat", "scan-paths",
				},
				BanFilePath: DefaultBanFilePath,
				// DefaultAction left empty -> inherits the same fallback as
				// the rate-limit default (pow_then_captcha).  Keeps the
				// chain choice consistent across axes.
				BanDurationSec: 86400, // 24h
			},
			ProtectedPaths: ProtectedPathsConfig{
				// "unmask" preset enabled by default: gates /unmask/admin/
				// (default mode pow_then_captcha) layered on top of the IP
				// allow-list.  Path is fixed by unmask itself, no site-layout risk.
				// "common-admin" stays opt-in because its patterns (= /wp-admin/
				// etc.) depend on what the protected site actually serves.
				EnabledPresets: []string{"unmask"},
			},
		},
	}
}

// ResolvePath: resolves in order of the -config arg / UNMASK_CONFIG /
// default paths and returns the result. Empty string = no config file
// (= runs with default values).
func ResolvePath(path string) string {
	if path != "" {
		return path
	}
	if p := os.Getenv("UNMASK_CONFIG"); p != "" {
		return p
	}
	for _, p := range defaultPaths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// RawBVSecretPresent reports whether the config FILE at path sets a non-empty
// secret.bv_secret, BEFORE Load()'s random fill-in.  doctor uses it to flag a
// config that omits the secret: Load would otherwise fabricate a per-process
// key (different in every process), so render-nginx and the daemon disagree
// and the challenge loops forever — while a post-Load check sees a 24-char
// value and reports a false green.  A missing / unreadable / unparsable file
// returns false (= treat as "not set"); doctor's own config-load check reports
// the read error separately.
func RawBVSecretPresent(path string) bool {
	return rawSecretPresent(path, func(s Secret) string { return s.BVSecret })
}

// RawAdminSecretPresent reports whether the config FILE at path sets a
// non-empty secret.admin_secret, BEFORE Load()'s sidecar fill-in -- so doctor
// can say where the admin key lives (config.yml, or the sidecar Load keeps).
func RawAdminSecretPresent(path string) bool {
	return rawSecretPresent(path, func(s Secret) string { return s.AdminSecret })
}

// rawSecretPresent: the probe behind RawBVSecretPresent and
// RawAdminSecretPresent -- the secret block of the file as written, with
// nothing filled in.
func rawSecretPresent(path string, pick func(Secret) string) bool {
	raw, err := os.ReadFile(ResolvePath(path))
	if err != nil {
		return false
	}
	var probe struct {
		Secret Secret `yaml:"secret"`
	}
	if yaml.Unmarshal(raw, &probe) != nil {
		return false
	}
	return strings.TrimSpace(pick(probe.Secret)) != ""
}

// Load reads the config file (path or auto-detected) and overlays it on top
// of defaults. If no config file is found, defaults are returned.  Where the
// file holds a mask in place of a secret, the value is taken from this host's
// own copy (kept_secrets.go).
//
// Unset secrets are filled with per-session random values (= they change on
// every startup, so production should write them in config. This is for the
// "starts up and just works" experience).
func Load(path string) (Settings, error) { return load(path, nil) }

// LoadOver is Load for a process that has settings already: where the file
// holds a secret as the mask of an exported settings file (MaskedSecrets),
// have's value stands.
func LoadOver(path string, have Settings) (Settings, error) { return load(path, have.secretValues()) }

// load is both.  have: the secrets of the process that asks, by their place in
// config.yml.  nil: it has none, and this host's own copy of them is read
// (kept_secrets.go), where the file holds a mask.
func load(path string, have map[string]string) (Settings, error) {
	s := defaults()
	resolved := ResolvePath(path)
	if resolved != "" {
		raw, err := os.ReadFile(resolved)
		if err != nil {
			return s, fmt.Errorf("read %s: %w", resolved, err)
		}
		if err := yaml.Unmarshal(raw, &s); err != nil {
			return s, fmt.Errorf("parse %s: %w", resolved, err)
		}
		// The settings export, put in place of a config.yml: its secrets are
		// masked, and the mask is in the public source.  Read as the values
		// they were, it signed the pass cookies with a string anyone can look
		// up, and nothing said so.
		if maskedSecrets(&s) != nil {
			siteKeys(s.Challenge.Sites) // the names their places are asked for by
			if have == nil {
				have = keptSecretValues(resolved)
			}
			s = s.refill(have)
		}
		// Strict re-parse into a throwaway, purely to surface keys the loader
		// silently ignored: a misplaced challenge knob (flat under `challenge:`
		// instead of `challenge.default:`) or a typo'd field would otherwise be
		// dropped without a trace.  Warn, never fail -- unknown keys from older
		// versions must still load (feedback_no_user_rescue).
		probeDec := yaml.NewDecoder(strings.NewReader(string(raw)))
		probeDec.KnownFields(true)
		var probe Settings
		if perr := probeDec.Decode(&probe); perr != nil {
			if msg := withoutKeysWarnedElsewhere(withoutRelocatedAppearanceKeys(perr.Error())); msg != "" {
				log.Printf("unmask: config %s has unrecognized or misplaced keys (ignored, defaults used): %s", resolved, msg)
			}
		}
		// Files written before the challenge page's appearance moved to the
		// branding record still carry theme / colors / credit under challenge.
		relocateLegacyAppearance(&s, raw)
		warnRemovedChallengeAll(resolved, raw)
		warnRemovedGlobalPassthrough(resolved, raw)
		warnRemovedUpstreamLists(resolved, raw)
		warnRemovedAuditRetention(resolved, raw)
		warnRemovedReusePassPerHour(resolved, raw)
		warnRemovedForwardAuthKeys(resolved, raw)
		warnReusePassWindow(resolved, s)
		warnPowDifficultyRange(resolved, s)
		warnCaptchaKeys(resolved, s)
		warnPatternIssues(resolved, s)
	}
	switch strings.TrimSpace(s.Secret.SigHash) {
	case "", "sha1", "sha256", "sha256-128":
	default:
		log.Printf("unmask: secret.sig_hash %q is not a form the daemon knows (sha1, sha256 or sha256-128); signing with sha1", s.Secret.SigHash)
	}
	if s.Secret.BVSecret == "" {
		// Neither config.yml nor config-init supplied a key.  A per-process
		// random key makes render-nginx and the daemon sign / verify _bv with
		// different keys, looping every visitor; instead persist one to a
		// sidecar so every process that loads this config converges on it (DB-5).
		sec, persisted := loadOrCreateBVSecret()
		s.Secret.BVSecret = sec
		if persisted {
			log.Printf("unmask: secret.bv_secret was unset in %q — using an auto-generated key persisted to %s so render-nginx and the daemon share it. To silence this, set secret.bv_secret in config.yml to that same key (nothing has to be rendered or reloaded for it).", resolved, BVSecretSidecarPath())
		} else {
			log.Printf("unmask: WARNING: secret.bv_secret is not set in %q and the auto-generated key could NOT be persisted (%s unwritable) — render-nginx and the daemon will sign _bv with different keys and every visitor loops on the challenge. Set secret.bv_secret in config.yml to a random string (`openssl rand -hex 24` prints one), then run `unmask render-nginx` and reload nginx.", resolved, BVSecretSidecarPath())
		}
	}
	if s.Secret.CaptchaSecretBase == "" {
		// No sidecar for this one: generated, and kept for the process
		// (processSecrets), until a settings save writes it into config.yml.
		s.Secret.CaptchaSecretBase = processSecret("captcha:" + resolved)
	}
	if s.Secret.AdminSecret == "" {
		// The admin's own key (sessions, CSRF): config.yml, else a sidecar
		// that only the daemon host holds -- the file is never rendered, so
		// no nginx node has it.  A sidecar that cannot be read or written
		// leaves a per-process key: sessions then end with the process.
		sec, persisted, created := loadOrCreateSidecarSecret(AdminSecretSidecarPath())
		s.Secret.AdminSecret = sec
		switch {
		case created:
			log.Printf("unmask: secret.admin_secret was unset in %q -- generated the admin session key and persisted it to %s (the daemon's own key; it is never written into the nginx config). Set secret.admin_secret to carry it in config.yml instead.", resolved, AdminSecretSidecarPath())
		case !persisted:
			log.Printf("unmask: WARNING: secret.admin_secret is not set in %q and a generated key could NOT be persisted (%s unreadable or unwritable) -- the admin's sessions and CSRF tokens are signed with a key this process alone holds, so every operator is signed out when it restarts. Set secret.admin_secret in config.yml to a random string (`openssl rand -hex 24` prints one).", resolved, AdminSecretSidecarPath())
		}
	}
	if was := normalizeBasePath(&s); was != "" {
		log.Printf("unmask: config %s sets server.base_path to %q, and %s is used: the nginx side and the challenge page ask the daemon for %s/ only.  Remove the line.", resolved, was, basePath, basePath)
	}
	normalizeSiteNames(&s)
	normalizeDBDriver(&s)
	s.Gateway.Normalize()
	BackfillExtraVerdictIDs(&s)
	readCustomRules(s.Nginx.CustomRules)
	// Rate-limit preset backfill, stamp persisted to a sibling file so
	// the "do not reappear after operator delete" guarantee survives a
	// restart.  yaml.Marshal-backed Save() can't be used (= clobbers
	// intentionally-sparse config.yml overrides like the honeypot URL
	// preset list -- see feedback_settings_load_no_save), so the stamp
	// is its own one-line file under the runtime state dir.
	rateLimitPresetBackfill(&s.RateLimit, time.Now().Unix())
	return s, nil
}

// presetBackfillStampFile is where the one-shot stamp lives.  Kept
// next to the runtime state (= /var/lib/unmask) rather than under /etc
// so the file is mode-600 writable by the admin uid without sudo and
// the operator's config dir stays read-only-by-policy.  A variable for
// the tests, which have no /var/lib/unmask to write.
var presetBackfillStampFile = "/var/lib/unmask/preset-backfill.stamp"

// presetBackfillStampPath returns where the one-shot stamp lives.
func presetBackfillStampPath() string {
	return presetBackfillStampFile
}

// presetBackfillKept is the stamp this process gave an install whose stamp
// file it could neither read nor write, kept so that every Load gives the
// same one.  Each used to take the second it ran in: two loads of one
// config.yml a second apart then differed by that key alone, and the config
// watch, which re-reads a file that was touched and asks whether the
// settings changed, took the touch for a change -- it replaced the live
// settings, rendered, and wrote the audit row.  (Where the file is written,
// the next Load reads it and this is never asked.)
var presetBackfillKept atomic.Int64

// rateLimitPresetBackfill runs the in-memory backfill exactly once per
// install, gated on a stamp file.  On first invocation it appends the
// built-in preset zones, writes the timestamp, and returns; subsequent
// starts read the stamp + skip both the append and the file write so
// an operator who deleted the preset zone in the UI sees no resurrection.
//
// A failed read / write is non-fatal: the worst case is that the
// backfill re-runs next start, which is idempotent (= dedup by zone
// name) and harmless.  Within the process the stamp is the one given
// first (presetBackfillKept).
func rateLimitPresetBackfill(rl *RateLimitConfig, now int64) {
	stampPath := presetBackfillStampPath()
	if data, err := os.ReadFile(stampPath); err == nil {
		ts := strings.TrimSpace(string(data))
		if ts != "" {
			// Mirror the stamp into the in-memory struct so the UI
			// "last backfilled" display stays accurate even though
			// the yaml never persisted it.
			if v, perr := strconv.ParseInt(ts, 10, 64); perr == nil {
				rl.PresetsBackfilledAt = v
				return
			}
		}
	}
	// First start (= no stamp file).  Run the backfill, persist the
	// timestamp.  BackfillRateLimitPresets sets PresetsBackfilledAt on
	// the struct itself; we copy that value into the stamp file.
	if kept := presetBackfillKept.Load(); kept > 0 {
		now = kept
	}
	if !rl.BackfillRateLimitPresets(now) {
		return
	}
	presetBackfillKept.CompareAndSwap(0, rl.PresetsBackfilledAt)
	if err := os.MkdirAll(filepath.Dir(stampPath), 0o755); err == nil {
		_ = os.WriteFile(stampPath, []byte(strconv.FormatInt(rl.PresetsBackfilledAt, 10)+"\n"), 0o644)
	}
}

// BVSecretSidecarPath returns where an auto-generated _bv HMAC key is persisted
// so render-nginx (CLI) and the daemon -- separate processes that each call
// Load -- converge on ONE key instead of each inventing its own and looping
// every visitor (DB-5).  Lives next to runtime state (= writable by the admin
// uid without sudo) and is mode-0600 because it is a signing secret (NOT 0644
// like the preset stamp -- a world-readable bv_secret leaks the _bv key).
func BVSecretSidecarPath() string {
	return "/var/lib/unmask/bv_secret"
}

// AdminSecretSidecarPath returns where a generated admin key (Secret.AdminSecret)
// is persisted when config.yml omits secret.admin_secret: beside the runtime
// state, mode 0600, like the _bv key's sidecar.  This file stays on the daemon
// host -- nothing renders it -- which is the point of the key: the nginx
// nodes verify passes with bv_secret and never need it.
func AdminSecretSidecarPath() string {
	return "/var/lib/unmask/admin_secret"
}

// SigHashNote names the nginx module that the form of the cookies' signature
// needs, "" where any will do.  It is for the daemon's log at the start: an
// install made since 0.1.58 signs with sha256-128, and there each command of
// the operator's opened with it while Load said it.
func (s Secret) SigHashNote() string {
	switch strings.TrimSpace(s.SigHash) {
	case "sha256":
		return "secret.sig_hash is sha256: cookies and proof-of-work seeds are signed with HMAC-SHA256, which only the 0.1.53 module or newer verifies -- every nginx serving these sites must run it (unmask doctor checks)"
	case "sha256-128":
		return "secret.sig_hash is sha256-128: cookies carry a 128-bit HMAC-SHA256 signature, which only the 0.1.58 module or newer verifies -- every nginx serving these sites must run it (unmask doctor checks)"
	}
	return ""
}

// loadOrCreateBVSecret returns a persisted _bv key for the case where config.yml
// omits one.  It reads the sidecar if present so every process shares the same
// key; on first call it generates one and writes it 0600.  A read/write failure
// falls back to a per-process key (= the pre-DB-5 behavior) and reports
// persisted=false so the caller can warn that the loop is still possible.
func loadOrCreateBVSecret() (secret string, persisted bool) {
	secret, persisted, _ = loadOrCreateSidecarSecret(BVSecretSidecarPath())
	return secret, persisted
}

// loadOrCreateSidecarSecret reads the secret persisted at p, or generates one
// and writes it there 0600 (created=true).  A read/write failure hands back a
// per-process key with persisted=false, for the caller to say what that key
// cannot do.  Shared by the _bv key and the admin key: one shape, two files.
func loadOrCreateSidecarSecret(p string) (secret string, persisted, created bool) {
	if data, err := os.ReadFile(p); err == nil {
		if sec := strings.TrimSpace(string(data)); sec != "" {
			return sec, true, false
		}
	}
	// One value per process, written or not (processSecrets): a key that
	// cannot be persisted must not also change at the next load.
	sec := processSecret("sidecar:" + p)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err == nil {
		if err := os.WriteFile(p, []byte(sec+"\n"), 0o600); err == nil {
			return sec, true, true
		}
	}
	return sec, false, false
}

// BrowserCookieMaxAgeSeconds is the fixed Max-Age set on _bv cookies sent
// to browsers.  Decoupled from the server-side validity window so that
// changes to PowCookieValidSeconds / CaptchaCookieValidSeconds take effect on
// the very next request without waiting for in-flight cookies to expire.
// 365 days = "practically permanent"; server-side `today - day` check is the
// real gate.
const BrowserCookieMaxAgeSeconds = 365 * 86400

// CookieMaxAgeSeconds: seconds passed to the cookie's Max-Age.  Fixed at
// BrowserCookieMaxAgeSeconds (= server validity window decides effective TTL).
func (c ChallengeValues) CookieMaxAgeSeconds() int { return BrowserCookieMaxAgeSeconds }

// PowCookieValidSecondsResolved: PowCookieValidSeconds if set, else 7 days.
func (c ChallengeValues) PowCookieValidSecondsResolved() int {
	if c.PowCookieValidSeconds > 0 {
		return c.PowCookieValidSeconds
	}
	return 86400 * 7
}

// CaptchaCookieValidSecondsResolved: CaptchaCookieValidSeconds if set, else 14 days.
func (c ChallengeValues) CaptchaCookieValidSecondsResolved() int {
	if c.CaptchaCookieValidSeconds > 0 {
		return c.CaptchaCookieValidSeconds
	}
	return 86400 * 14
}

// BackfillExtraVerdictIDs: auto-numbering for ID-based linking. For existing
// extra rules with ID==0 (= old config / just-added rows), assigns sequential
// IDs starting at 100. Uses max(existing ID) + 1 to avoid collisions (= same
// logic as AssignExtraID, mirrored inside settings to avoid an nginxconf
// dependency).
//
// An ID is one rule's: the event log keeps it, and the statistics turn it back
// into a name and an action. Where two rules carry the same one, the first
// keeps it and the other is numbered like a new rule.
//
// No side effects (= the caller decides whether to Save). Called both after
// startup Load and from the settings save path.
func BackfillExtraVerdictIDs(s *Settings) {
	if s == nil {
		return
	}
	extras := s.Nginx.JA4Verdicts.Extra
	maxID := 99
	for _, e := range extras {
		if e.ID > maxID {
			maxID = e.ID
		}
	}
	taken := make(map[int]bool, len(extras))
	for i := range extras {
		if extras[i].ID == 0 || taken[extras[i].ID] {
			maxID++
			extras[i].ID = maxID
		}
		taken[extras[i].ID] = true
	}
}

// AIAdvisorConfig: the optional LLM layer of the ban advisor (Phase 2 of the
// advisor design).  OFF by default and inert without a key -- the deterministic
// candidate engine is what every install gets.  When it is on, unmask sends a
// SUMMARY bundle (candidate rows plus their evidence, never raw logs) to the
// operator's chosen provider and shows the returned prioritisation and
// reasoning next to the candidates.  The model only ever comments: applying a
// ban stays a human click, and a returned target that is not in the bundle we
// sent is discarded, so a user agent carrying instructions cannot conjure one.
type AIAdvisorConfig struct {
	Enabled bool `yaml:"enabled,omitempty"`
	// Provider: "anthropic" (Claude API), "openai" (OpenAI itself, on its
	// Responses API, or any OpenAI-compatible chat-completions server named
	// in Endpoint) or "ollama" (a local model -- nothing leaves the host).
	// Empty behaves as "anthropic".
	Provider string `yaml:"provider,omitempty"`
	// Endpoint overrides the provider's default base URL.  Required for
	// ollama / self-hosted OpenAI-compatible servers.
	Endpoint string `yaml:"endpoint,omitempty"`
	// APIKey is a credential: redacted by WithSecretsRedacted, write-only in
	// the settings UI.  Empty for a local ollama.
	APIKey string `yaml:"api_key,omitempty"`
	Model  string `yaml:"model,omitempty"`
	// Effort: the reasoning effort sent with every question and every
	// advisor review ("" = the model's own default).  Anthropic takes low /
	// medium / high / xhigh / max as output_config.effort, an
	// OpenAI-compatible endpoint low / medium / high as reasoning_effort
	// (reasoning.effort on OpenAI's own Responses API), Ollama nothing; a
	// model known to take none is sent none.  The ask and advisor pages let
	// the operator pick one over this.
	Effort string `yaml:"effort,omitempty"`
	// NotifyEnabled turns on the scheduled pass: the deterministic engine runs
	// on its own every NotifyIntervalHours and the existing alert channels
	// (webhook / mail, Settings > notifications) carry a digest of candidates
	// that are NEW since the last one.  Independent of Enabled -- the schedule
	// is worth having without a key, and deliberately does NOT call the model:
	// a recurring background job should not spend the operator's tokens while
	// nobody is watching.  The reasoning is added when they open the page.
	NotifyEnabled bool `yaml:"notify_enabled,omitempty"`
	// NotifyIntervalHours: how often the scheduled pass runs.  0 -> 24.
	NotifyIntervalHours int `yaml:"notify_interval_hours,omitempty"`
	// NotifyMinScore: only candidates scoring at least this much are worth
	// waking someone for.  0 -> 6, which is two independent signals (e.g.
	// challenge hammering AND scanner paths) rather than one.
	NotifyMinScore int `yaml:"notify_min_score,omitempty"`
}

// NotifyActive reports whether the scheduled digest pass should run.
func (c AIAdvisorConfig) NotifyActive() bool { return c.NotifyEnabled }

func (c AIAdvisorConfig) ResolvedNotifyInterval() time.Duration {
	h := c.NotifyIntervalHours
	if h < 1 || h > 24*14 {
		h = 24
	}
	return time.Duration(h) * time.Hour
}

func (c AIAdvisorConfig) ResolvedNotifyMinScore() int {
	if c.NotifyMinScore < 1 {
		return 6
	}
	return c.NotifyMinScore
}

// Active reports whether the LLM layer should run: opted in, and configured
// enough to reach a provider.  A local model needs the switch alone: without
// an endpoint it is asked at Ollama's own address on this host.
func (c AIAdvisorConfig) Active() bool {
	return c.Enabled && (c.APIKey != "" || c.ResolvedProvider() == "ollama")
}

func (c AIAdvisorConfig) ResolvedProvider() string {
	switch c.Provider {
	case "openai", "ollama", "anthropic":
		return c.Provider
	default:
		return "anthropic"
	}
}

// ResolvedModel: the operator's choice, else a sensible per-provider default.
// A default moves only with a release, since cost and answers move with it;
// it has to be a model every account may use, and one the provider is not
// about to shut down (gpt-6-luna followed gpt-4o-mini, which ends 2027-01-14).
func (c AIAdvisorConfig) ResolvedModel() string {
	if c.Model != "" {
		return c.Model
	}
	switch c.ResolvedProvider() {
	case "ollama":
		return "llama3.1"
	case "openai":
		return "gpt-6-luna"
	default:
		return "claude-opus-5-5"
	}
}

// redactedSecret stands in for a secret in a redacted copy (WithSecretsRedacted).
// WithSecretsFrom recognises it, so a redacted snapshot can be re-applied
// without the marker overwriting the real key.
const redactedSecret = "***REDACTED***"

// secretFieldList: every credential a Settings carries outside the challenge
// records, each with its place in config.yml.  With challengeSecretFieldList
// the ONE list that masking a copy, filling it again and naming what is in it
// all read (eachSecret, mapSecrets, IsSecretField), so a field added to one
// cannot be missed by another.
//
// What counts: admin_secret is what the admin session-signing and CSRF keys
// are derived from (session.go, csrf.go), so a copy of it lets an admin-role
// reader forge a superadmin session; bv_secret signs the _bv cookies and the
// proof-of-work seeds, so a copy of it mints bypass cookies for every site
// (until 0.1.54 the session key derived from it too); the rest are
// credentials for other systems (the DB, the
// mail relay, the hub, the model provider), where a chat webhook URL is the
// credential (anyone holding it can post to the channel) and the test-page
// password gates pages the operator chose to expose.  Public site keys, key
// file PATHS and the hub's token-file path are not secrets and stay.
var secretFieldList = []struct {
	path string
	ptr  func(*Settings) *string
}{
	{"secret.bv_secret", func(s *Settings) *string { return &s.Secret.BVSecret }},
	{"secret.captcha_secret_base", func(s *Settings) *string { return &s.Secret.CaptchaSecretBase }},
	{"secret.admin_secret", func(s *Settings) *string { return &s.Secret.AdminSecret }},
	{"db.mariadb.password", func(s *Settings) *string { return &s.DB.MariaDB.Password }},
	{"smtp.password", func(s *Settings) *string { return &s.SMTP.Password }},
	{"community_bans.token", func(s *Settings) *string { return &s.CommunityBans.Token }},
	{"ai_advisor.api_key", func(s *Settings) *string { return &s.AIAdvisor.APIKey }},
	{"notifications.url", func(s *Settings) *string { return &s.Notifications.URL }},
	{"notifications.critical_url", func(s *Settings) *string { return &s.Notifications.CriticalURL }},
}

// challengeSecretFieldList: the credentials of one challenge record -- the
// CAPTCHA provider's secret keys (the site keys are public, they are in the
// page) and the test-page password -- with their paths under the record.
var challengeSecretFieldList = []struct {
	path string
	ptr  func(*ChallengeValues) *string
}{
	{"captcha.turnstile_secret_key", func(v *ChallengeValues) *string { return &v.CaptchaProvider.TurnstileSecretKey }},
	{"captcha.hcaptcha_secret_key", func(v *ChallengeValues) *string { return &v.CaptchaProvider.HCaptchaSecretKey }},
	{"captcha.recaptcha_secret_key", func(v *ChallengeValues) *string { return &v.CaptchaProvider.RecaptchaSecretKey }},
	{testPagesPassword, func(v *ChallengeValues) *string { return &v.PublicTestPagesPassword }},
}

// eachSecret calls fn with every credential s carries: its yaml path and its
// value, the per-site challenge records included, in one order.
func eachSecret(s *Settings, fn func(path, value string)) {
	for _, f := range secretFieldList {
		fn(f.path, *f.ptr(s))
	}
	record := func(prefix string, v ChallengeValues) {
		for _, f := range challengeSecretFieldList {
			fn(prefix+f.path, *f.ptr(&v))
		}
	}
	record("challenge.default.", s.Challenge.Default)
	for _, site := range slices.Sorted(maps.Keys(s.Challenge.Sites)) {
		record("challenge.sites."+site+".", s.Challenge.Sites[site])
	}
}

// IsSecretMask reports whether v is what a redacted copy of the settings (the
// export, an audit row) shows in place of a secret.  It is no secret.
func IsSecretMask(v string) bool { return v == redactedSecret }

// MaskedSecrets names, by yaml path, the secrets the config FILE at path
// holds as that mask: it is an exported settings file, put in place as it
// was.  nil without one, and for a file that cannot be read or parsed.
func MaskedSecrets(path string) []string {
	raw, err := os.ReadFile(ResolvePath(path))
	if err != nil || !strings.Contains(string(raw), redactedSecret) {
		return nil
	}
	var s Settings
	if yaml.Unmarshal(raw, &s) != nil {
		return nil
	}
	siteKeys(s.Challenge.Sites)
	return maskedSecrets(&s)
}

func maskedSecrets(s *Settings) (paths []string) {
	eachSecret(s, func(path, value string) {
		if IsSecretMask(value) {
			paths = append(paths, path)
		}
	})
	return paths
}

// IsSecretField reports whether a settings field holds a credential, by
// its yaml path ("notifications.url"; a challenge record's under
// "challenge.default." or "challenge.sites.<site>.") or by the field's own
// name alone ("url"), for a caller that knows a form field and not its
// section.  The same table WithSecretsRedacted blanks, so what the settings
// export hides, the assistant's outline of a tab hides too: until 0.1.53
// the outline had a list of its own, which the webhook URL was not on, and
// the URL -- the credential for posting to the channel -- went to the
// model with the tab.
func IsSecretField(path string) bool {
	path = strings.ToLower(strings.TrimSpace(path))
	if path == "" {
		return false
	}
	match := func(full string) bool {
		if path == full {
			return true
		}
		if i := strings.LastIndexByte(full, '.'); i >= 0 && path == full[i+1:] {
			return true
		}
		return false
	}
	for _, f := range secretFieldList {
		if match(f.path) {
			return true
		}
	}
	for _, f := range challengeSecretFieldList {
		if match(f.path) || strings.HasSuffix(path, "."+f.path) {
			return true
		}
	}
	return false
}

// mapChallengeSites returns a copy of sites with fn applied to each record.
// The map is the one thing a value copy of Settings shares with the
// original, so it is rebuilt rather than written through; nil stays nil so
// the yaml of an install without site records does not change.
func mapChallengeSites(sites map[string]ChallengeValues, fn func(name string, v *ChallengeValues)) map[string]ChallengeValues {
	if sites == nil {
		return nil
	}
	out := make(map[string]ChallengeValues, len(sites))
	for name, v := range sites {
		fn(name, &v)
		out[name] = v
	}
	return out
}

// WithSecretsRedacted returns a copy with every secret (secretFieldList and
// the challenge records') replaced by redactedSecret, for the
// settings EXPORT, the audit rows and anything else that leaves the process
// or outlives the value.  An empty secret stays empty, so the copy still
// says which credentials are configured; one that is empty because it was
// left masked (MaskedLeft) is a mask here as well.  Only scalar string fields are
// written and the site map is rebuilt, so the receiver's copy fully
// isolates the original.
//
// The settings UI masks the same credentials where it shows a field for
// them (the SMTP password, the hub token, the AI key and the CAPTCHA secret
// keys render blank / as a placeholder; bv_secret, captcha_secret_base and
// the DB password have no field).  The webhook URL and the test-page
// password are the exception: the operator edits them in place, and an
// admin-role viewer of the live tab can already change them -- what this
// copy guards against is a key leaving in a file or sitting in a retained
// audit row past its rotation.
func (s Settings) WithSecretsRedacted() Settings {
	return s.WithMasksLeft().mapSecrets(func(_ string, p *string) {
		if *p != "" {
			*p = redactedSecret
		}
	})
}

// WithSecretsFrom returns a copy of s in which every secret that holds the
// redaction marker is replaced by live's value for the same field: the
// inverse of WithSecretsRedacted for the audit-restore path, which re-applies
// a stored snapshot as the live settings and would otherwise write the
// marker over a real key.  A secret the snapshot holds in the clear (a row
// written before the redaction) or empty is applied as it is.  One that live
// has no value for -- a site whose record is gone from live -- is left masked
// (MaskedLeft): the record still names its provider, and the key is the
// operator's to enter again.
func (s Settings) WithSecretsFrom(live Settings) Settings { return s.refill(live.secretValues()) }

// MarshalYAML serializes a Settings as the canonical yaml form (= the same
// representation Save writes to disk minus the header comment).  Used by the
// audit / diff path to capture before/after snapshots.
func MarshalYAML(s Settings) (string, error) {
	body, err := yaml.Marshal(&s)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// LoadFromYAML parses a yaml string into Settings.  Counterpart of MarshalYAML
// for the audit-rollback path.  Starts from defaults() so missing fields stay
// at sane defaults (matches the Load() contract).
// normalizeDBDriver: "mysql" is accepted as an alias for "mariadb" -- one
// wire protocol, one Go driver, and every internal comparison keys on the
// canonical value.  Normalized at load so a hand-written config using the
// name the operator's server actually goes by just works.
func normalizeDBDriver(s *Settings) {
	if strings.EqualFold(strings.TrimSpace(string(s.DB.Driver)), "mysql") {
		s.DB.Driver = "mariadb"
	}
}

// basePath is where the daemon answers.  Not a choice: the rendered conf, the
// snippets a site includes and challenge.js name it, some ninety times.
const basePath = "/unmask"

// normalizeBasePath puts that path where a config names another, and returns
// what stood there.  With another one the daemon's routes alone moved: every
// visitor who needed a challenge, and the admin through nginx, got "404 page
// not found", while the daemon answered the doctor.
func normalizeBasePath(s *Settings) (was string) {
	if strings.TrimRight(strings.TrimSpace(s.Server.BasePath), "/") != basePath {
		was = s.Server.BasePath
		if was == "" {
			was = "(empty)"
		}
	}
	s.Server.BasePath = basePath
	return was
}

func LoadFromYAML(body string) (Settings, error) {
	s := defaults()
	if err := yaml.Unmarshal([]byte(body), &s); err != nil {
		return Settings{}, err
	}
	relocateLegacyAppearance(&s, []byte(body))
	normalizeBasePath(&s)
	normalizeSiteNames(&s)
	normalizeDBDriver(&s)
	s.Gateway.Normalize()
	readCustomRules(s.Nginx.CustomRules)
	return s, nil
}

// settingsTopLevelKeys: the yaml names of every Settings field, from the
// struct tags.  Static reflection, NOT the marshal output — an omitempty
// section that happens to be empty must still count as "ours", or a stale
// copy of it in the file would be preserved alongside and duplicate the key.
func settingsTopLevelKeys() map[string]bool {
	t := reflect.TypeOf(Settings{})
	out := make(map[string]bool, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := strings.Split(f.Tag.Get("yaml"), ",")[0]
		if name == "" {
			name = strings.ToLower(f.Name) // yaml.v3 default naming
		}
		if name != "-" {
			out[name] = true
		}
	}
	return out
}

// carryComments moves the comments of the config file at path onto tree, the
// freshly encoded settings: a key's head, line and foot comments onto the key
// of the same name at the same depth, a sequence element's onto the element
// at the same index while the sequence kept its length.  A key the new tree
// does not have (a removed or empty field) takes its comments with it.  The
// block before the first key, which yaml.v3 holds on the document rather than
// on a key, is returned for the caller to put back; the header an earlier
// Save wrote, saying the comments were lost, is replaced by saveHeader.
// commented says whether the file began with a comment at all -- when it did
// not, the caller adds saveHeader.  A file that cannot be read or parsed
// carries nothing.
func carryComments(path string, tree *yaml.Node) (head string, commented bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return "", false
	}
	copyNodeComments(doc.Content[0], tree)
	head = doc.HeadComment
	if strings.Contains(head, "Comments authored right after install are lost") {
		head = strings.TrimSuffix(saveHeader, "\n")
	}
	return head, strings.HasPrefix(strings.TrimSpace(string(raw)), "#")
}

// copyNodeComments copies old's comments onto nu where the two trees agree
// in shape: the node's own three, then its children -- mapping entries by
// key, sequence elements by index while the lengths agree.
func copyNodeComments(old, nu *yaml.Node) {
	if old == nil || nu == nil || old.Kind != nu.Kind {
		return
	}
	if nu.HeadComment == "" {
		nu.HeadComment = old.HeadComment
	}
	if nu.LineComment == "" {
		nu.LineComment = old.LineComment
	}
	if nu.FootComment == "" {
		nu.FootComment = old.FootComment
	}
	switch nu.Kind {
	case yaml.MappingNode:
		was := make(map[string][2]*yaml.Node, len(old.Content)/2)
		for i := 0; i+1 < len(old.Content); i += 2 {
			was[old.Content[i].Value] = [2]*yaml.Node{old.Content[i], old.Content[i+1]}
		}
		for i := 0; i+1 < len(nu.Content); i += 2 {
			if kv, ok := was[nu.Content[i].Value]; ok {
				copyNodeComments(kv[0], nu.Content[i])
				copyNodeComments(kv[1], nu.Content[i+1])
			}
		}
	case yaml.SequenceNode:
		if len(old.Content) == len(nu.Content) {
			for i := range nu.Content {
				copyNodeComments(old.Content[i], nu.Content[i])
			}
		}
	}
}

// preservedUnknownYAML extracts the top-level mappings in the file at path
// that Settings does not know about — sections owned by OTHER programs
// sharing the config file (unmask.sh's feed_server block was silently eaten
// by a Save and only surfaced when the host restarted: the 2026-07-21
// incident).  Returned as re-marshaled yaml (comments survive — parsed as
// yaml.Node), nil when there is nothing to preserve.
func preservedUnknownYAML(path string) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil
	}
	known := settingsTopLevelKeys()
	keep := &yaml.Node{Kind: yaml.MappingNode}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if known[root.Content[i].Value] {
			continue
		}
		keep.Content = append(keep.Content, root.Content[i], root.Content[i+1])
	}
	if len(keep.Content) == 0 {
		return nil
	}
	adoptAnchors(keep, map[*yaml.Node]bool{})
	b, err := yaml.Marshal(keep)
	if err != nil {
		return nil
	}
	return b
}

// adoptAnchors makes a kept section stand on its own.  It may refer to an
// anchor of one of unmask's sections, which are written anew without it: the
// first reference takes the value, anchor and all, and the later ones refer to
// that.  Kept as a reference, it made a file that no longer loads.  have holds
// the values with an anchor that stand in the section already.
func adoptAnchors(n *yaml.Node, have map[*yaml.Node]bool) {
	if n.Kind == yaml.AliasNode {
		if have[n.Alias] {
			return
		}
		have[n.Alias] = true
		*n = *n.Alias
	} else if n.Anchor != "" {
		have[n] = true
	}
	for _, c := range n.Content {
		adoptAnchors(c, have)
	}
}

// Save writes the settings to path.  The comments of the file already there
// are kept (carryComments): on every key that is written again, by name and
// at every depth, so what config-init wrote and what the operator noted
// beside a value survive a save from the web UI.  Until 0.1.54 a save
// dropped every comment and prepended a header saying so.
//
// The write: a temp file in the same dir (os.CreateTemp, 0600 -- secrets
// are included), fsync, rename over path (POSIX atomic), fsync of the dir
// so the rename itself is on disk.  Under the config file's lock
// (lockConfig): until 0.1.53 the temp name was fixed ("<path>.tmp") and
// nothing serialized the writers, so the daemon's save and the CLI's
// upgrade-review could write the same temp file at once.
func Save(s Settings, path string) error {
	if path == "" {
		return fmt.Errorf("save: path is empty")
	}
	unlock, err := lockConfig(path)
	if err != nil {
		return err
	}
	defer unlock()
	return saveLocked(s, path)
}

// Update applies fn to the settings in path and saves them, under the lock
// for the whole read-modify-write: a writer that loads, changes and saves
// without it -- the CLI's upgrade-review beside the daemon's save -- drops
// whatever the other wrote in between.
func Update(path string, fn func(*Settings) error) error {
	if path == "" {
		return fmt.Errorf("update: path is empty")
	}
	_, err := Mutate(path, fn)
	return err
}

// Mutate is Update that hands back what it saved, for a caller that
// publishes the saved copy as the live settings (the daemon's one write
// path).  A failed load comes back as "load: ...", a failed save (the lock
// included) as "save: ...", and fn's own error as it was given, with
// nothing saved; on any failure the settings returned are what was loaded,
// or the defaults.
//
// Until 0.1.54 the daemon took the lock inside Save only, so the CLI's
// Update could run between the daemon's load and its save, and one of the
// two writes was lost.
//
// fn sees a secret this host has no value for as the file has it, masked
// (kept_secrets.go): given back so, by a form that shows it, it stays; emptied
// or replaced, it is the operator's.
func Mutate(path string, fn func(*Settings) error) (Settings, error) { return mutate(path, nil, fn) }

// MutateOver is Mutate for a process that has settings already (LoadOver): a
// secret the file holds masked is have's, for fn and in the file saved.
func MutateOver(path string, have Settings, fn func(*Settings) error) (Settings, error) {
	return mutate(path, have.secretValues(), fn)
}

func mutate(path string, have map[string]string, fn func(*Settings) error) (Settings, error) {
	apply := func(s Settings) (Settings, error) {
		next := s.WithMasksLeft()
		if err := fn(&next); err != nil {
			return s, err
		}
		return next.refill(nil), nil
	}
	if path == "" {
		// Nothing to lock: load what the environment names, let fn answer
		// for itself, and fail the save as Save does.
		s, err := load(path, have)
		if err != nil {
			return s, fmt.Errorf("load: %w", err)
		}
		if s, err = apply(s); err != nil {
			return s, err
		}
		if err := Save(s, path); err != nil {
			return s, fmt.Errorf("save: %w", err)
		}
		return s, nil
	}
	unlock, err := lockConfig(path)
	if err != nil {
		return defaults(), fmt.Errorf("save: %w", err)
	}
	defer unlock()
	s, err := load(path, have)
	if err != nil {
		return s, fmt.Errorf("load: %w", err)
	}
	if s, err = apply(s); err != nil {
		return s, err
	}
	if err := saveLocked(s, path); err != nil {
		return s, fmt.Errorf("save: %w", err)
	}
	return s, nil
}

// lockConfig takes the config file's write lock -- flock(LOCK_EX) on
// "<path>.lock", an empty file beside the config that stays; not the config
// itself, which the rename replaces under the holder's feet -- and returns
// what releases it.  Across processes (the daemon, the CLI) and within one:
// every call opens its own descriptor, so a second Save waits for the first.
func lockConfig(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open %s.lock: %w", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock %s.lock: %w", path, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// saveHeader opens a config file the web UI writes for the first time -- one
// that began with no comment.  A file that has comments keeps its own; the
// header an earlier Save wrote, which said the comments were lost, is
// replaced by this one.
const saveHeader = "# unmask config (= managed by the unmask web UI; the comments in this file are kept on save)\n" +
	"# Bootstrap values (= db/secret/server/...) are not web-editable; write them by hand.\n"

// saveLocked is Save's write; the caller holds the lock.
func saveLocked(s Settings, path string) error {
	// What this host has no value for is the mask in the file, not empty.
	s = s.WithMasksLeft()
	// An explicit false on a Default record is the same as unset (nothing sits
	// above Default to inherit from), and persisting it would rewrite the file
	// on every save.
	normalizeDefaults(&s)
	var tree yaml.Node
	if err := tree.Encode(&s); err != nil {
		return fmt.Errorf("marshal yaml: %w", err)
	}
	head, commented := carryComments(path, &tree)
	if maskedSecrets(&s) == nil {
		// An export with the passwords in it is none any more.  With no blank
		// line after its header, yaml.v3 has that on the first key.
		for _, c := range []*string{&head, &tree.Content[0].HeadComment} {
			*c = strings.Replace(*c, strings.TrimSpace(ExportHeader), strings.TrimSpace(saveHeader), 1)
		}
	}
	doc := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{&tree}, HeadComment: head}
	body, err := yaml.Marshal(&doc)
	if err != nil {
		return fmt.Errorf("marshal yaml: %w", err)
	}
	if !commented {
		body = append([]byte(saveHeader+"\n"), body...)
	}
	// Top-level sections this struct does not know about are other programs'
	// property (or a future unmask's) — carry them over verbatim instead of
	// silently dropping them.
	if extra := preservedUnknownYAML(path); len(extra) > 0 {
		body = append(body, []byte("\n# ---- sections below are not managed by unmask (preserved as-is on save) ----\n")...)
		body = append(body, extra...)
	}

	// Read back before it takes the place of the file: with one that does not
	// load, every later save is refused and the daemon does not start again.
	if err := yaml.Unmarshal(body, new(yaml.Node)); err != nil {
		return fmt.Errorf("the file as it would be written does not read back: %w", err)
	}

	// config.yml may be a link, into a working copy or to where a tool keeps
	// it: the file it leads to is the one written.  Renamed over the link,
	// that one stayed as it was, and the two went apart without a word.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return replaceFile(path, body, func(f *os.File) {
		// A group that was given the file to read keeps it (never the others:
		// the secrets are in here).
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o040 != 0 {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && f.Chown(-1, int(st.Gid)) == nil {
				_ = f.Chmod(0o640)
			}
		}
	})
}

// replaceFile puts body in the place of the file at path in one step: a temp
// file beside it (0600), flushed, renamed over it.  prep, where there is one,
// has the temp file before anything is in it.
func replaceFile(path string, body []byte, prep func(*os.File)) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp") // 0600
	if err != nil {
		return fmt.Errorf("open temp: %w", err)
	}
	tmp := f.Name()
	if prep != nil {
		prep(f)
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("fsync: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	// The rename lives in the dir's entries: without this a crash right
	// after could come back with the old file, or none.  Best effort -- the
	// data is on disk either way.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ParseAdminPublicURL normalizes an admin_public_url: "scheme://host" with
// an optional base path and no trailing slash, or "" for an empty value.
// Refused: a scheme other than http / https, no host, credentials, a query
// or fragment, and a path ending in /admin -- the daemon appends that itself,
// and the links would otherwise land on /admin/admin/.
func ParseAdminPublicURL(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	u, err := url.Parse(v)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Opaque != "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("admin_public_url %q: want scheme://host[/base]", v)
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	if path == "/admin" || strings.HasSuffix(path, "/admin") {
		return "", fmt.Errorf("admin_public_url %q: give the address without /admin", v)
	}
	return u.Scheme + "://" + u.Host + path, nil
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

// DefaultNameOnlyRatePerMin: the name-only crawler budget when the operator set
// none.  A genuine link-preview or search fetcher takes a handful of pages from
// one address; a scanner wearing a crawler's name takes hundreds.
const DefaultNameOnlyRatePerMin = 30

// NameOnlyRatePerMinResolved returns the per-address budget for requests
// passed on a crawler's name alone, in requests a minute: the default when
// unset, 0 when the operator turned it off (any negative value reads as off).
func (c SearchBotsConfig) NameOnlyRatePerMinResolved() int {
	if c.NameOnlyRatePerMin == nil {
		return DefaultNameOnlyRatePerMin
	}
	if *c.NameOnlyRatePerMin < 0 {
		return 0
	}
	return *c.NameOnlyRatePerMin
}
