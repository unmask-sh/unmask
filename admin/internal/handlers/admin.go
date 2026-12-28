// dashboard / admin endpoints.
package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	stdhtml "html"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/assets"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// tzCookieName is the cookie written by the TZ picker.  nil value = browser auto.
const tzCookieName = "unmask_tz"

// resolveTZ reads the TZ from the cookie.  Whatever IANA tz name the picker UI
// wrote is used directly.  Empty ("browser-auto" selected) returns "" and the
// template / JS side resolves with Intl auto.
//
// The picker JS writes the cookie via encodeURIComponent(), so "Asia/Tokyo"
// arrives as "Asia%2FTokyo" — decodeCookieValue undoes that.  Without the
// decode the '%' fails the allowlist below and the operator silently falls
// back to UTC.
func resolveTZ(r *http.Request) string {
	if r == nil {
		return ""
	}
	c, err := r.Cookie(tzCookieName)
	if err != nil || c == nil {
		return ""
	}
	v := decodeCookieValue(c.Value)
	if v == "browser" || v == "auto" {
		return ""
	}
	// safety: cookie value is expected to be an IANA tz name (e.g. "Asia/Tokyo").  Accept only alnum + / + _ + -.
	for _, ch := range v {
		if (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') &&
			(ch < '0' || ch > '9') && ch != '/' && ch != '_' && ch != '-' && ch != '+' {
			return ""
		}
	}
	return v
}

// resolveLocation maps the cookie TZ to a *time.Location for server-side day
// bucketing of dashboard / stats queries.  Empty cookie or unknown name falls
// back to time.UTC (= raw storage TZ), so a broken cookie value does not
// crash chart rendering -- it just renders in UTC.  The template / JS side
// keeps using resolveTZ() as the display TZ for individual <time data-ts>.
func resolveLocation(r *http.Request) *time.Location {
	name := resolveTZ(r)
	if name == "" {
		return time.UTC
	}
	if loc, err := time.LoadLocation(name); err == nil && loc != nil {
		return loc
	}
	return time.UTC
}

// parseCustomRange resolves a custom-range request's from/to calendar dates
// (YYYY-MM-DD, interpreted in the operator's TZ) to a UTC window in unix
// seconds: [from 00:00:00, to 23:59:59].  Returns 0,0 when either date is
// missing or unparseable, which the caller treats as "fall back to a preset".
func parseCustomRange(fromStr, toStr string, loc *time.Location) (int64, int64) {
	from, err1 := time.ParseInLocation("2006-01-02", strings.TrimSpace(fromStr), loc)
	to, err2 := time.ParseInLocation("2006-01-02", strings.TrimSpace(toStr), loc)
	if err1 != nil || err2 != nil {
		return 0, 0
	}
	// The day after, less a second: the day of a clock change has 23 or 25
	// hours.
	return from.Unix(), to.AddDate(0, 0, 1).Add(-time.Second).Unix()
}

var (
	dashboardTmpl     *template.Template
	dashboardTmplOnce sync.Once
	dashboardTmplErr  error
)

func loadDashboardTemplate() (*template.Template, error) {
	dashboardTmplOnce.Do(func() {
		funcs := template.FuncMap{
			// assetv: cache-buster for the shared static assets
			// (popover-pin.css / .js).  They are served with max-age caching
			// and were linked bare, so after a binary swap every browser kept
			// the previous build's copy for up to an hour -- new page HTML
			// driving old JS/CSS, which is how a fix can be deployed and a
			// fresh reload still shows the old behaviour.  Same stamp
			// challenge.js already uses (process start), so one restart moves
			// every asset forward together.
			"assetv": func() int64 { return buildVersionStamp },
			// nonceAttr: the response's script nonce as a <script> attribute
			// (csp_nonce.go).  `<script{{ nonceAttr . }}>`.
			"nonceAttr": nonceAttr,
			// dict builds a map from alternating key/value args, for passing a
			// small bundle of named values into a {{ template }} partial.
			// json: a value as JSON for an inline <script type="application/json">.
			"json": func(v any) template.JS {
				b, err := json.Marshal(v)
				if err != nil {
					return "null"
				}
				return template.JS(b)
			},
			"dict": func(kv ...any) map[string]any {
				m := make(map[string]any, len(kv)/2)
				for i := 0; i+1 < len(kv); i += 2 {
					k, _ := kv[i].(string)
					m[k] = kv[i+1]
				}
				return m
			},
			// hostingProviders: the catalog of hosting companies, for a page
			// that has them picked from a list.
			"hostingProviders": func() []settings.HostingProvider { return settings.HostingProviders },
			"hasPrefix":        strings.HasPrefix,
			"replace":          strings.ReplaceAll,
			"lower":            strings.ToLower,
			"percent": func(x float64) string {
				return fmt.Sprintf("%.1f%%", x*100)
			},
			"score": func(x float64) string {
				return fmt.Sprintf("%.2f", x)
			},
			"add": func(a, b int) int { return a + b },
			"sub": func(a, b int) int { return a - b },
			"mul": func(a, b int) int { return a * b },
			"min": func(a, b int) int {
				if a < b {
					return a
				}
				return b
			},
			"max": func(a, b int) int {
				if a > b {
					return a
				}
				return b
			},
			// paginationPages: full numbered pager helper.
			//
			// Returns the sequence of page numbers to render in the pager, with
			// 0 acting as an "..." (ellipsis) marker.  Inspired by the parent
			// repo's PageNavigator (= current ± round window + first/last outer
			// blocks, joined with ellipses where there are gaps).
			//
			//   current    -- 1-indexed current page (1..total)
			//   total      -- total pages (>= 1)
			//   round      -- pages to show on each side of current (e.g. 2 → ±2)
			//   outer      -- pages to anchor at the head and the tail (e.g. 1)
			//
			// Empty / nil for total <= 0.  Single-page case returns [1].
			"paginationPages": func(current, total, round, outer int) []int {
				if total <= 0 {
					return nil
				}
				if round < 0 {
					round = 0
				}
				if outer < 0 {
					outer = 0
				}
				present := make(map[int]bool, 2*round+2*outer+1)
				add := func(p int) {
					if p >= 1 && p <= total {
						present[p] = true
					}
				}
				// First outer block (= expand when current is near the start).
				headBlock := outer
				if round > current {
					headBlock = round * 3
				}
				for p := 1; p <= headBlock; p++ {
					add(p)
				}
				// Tail outer block (= expand when current is near the end).
				tailFrom := total - outer + 1
				if total-round < current {
					tailFrom = total - round*2 + 1
				}
				for p := tailFrom; p <= total; p++ {
					add(p)
				}
				// Current window.
				for p := current - round; p <= current+round; p++ {
					add(p)
				}
				keys := make([]int, 0, len(present))
				for k := range present {
					keys = append(keys, k)
				}
				sort.Ints(keys)
				out := make([]int, 0, len(keys)*2)
				var last int
				for _, k := range keys {
					if last > 0 && k > last+1 {
						out = append(out, 0) // ellipsis sentinel
					}
					out = append(out, k)
					last = k
				}
				return out
			},
			// Render an integer with thousands separators (1234 -> "1,234").  Same format as the parent project.
			"comma": func(n int) string {
				s := fmt.Sprintf("%d", n)
				neg := false
				if strings.HasPrefix(s, "-") {
					neg = true
					s = s[1:]
				}
				out := ""
				for i, c := range s {
					if i > 0 && (len(s)-i)%3 == 0 {
						out += ","
					}
					out += string(c)
				}
				if neg {
					out = "-" + out
				}
				return out
			},
			// Ratio formatter: returns "-" when load=0 (or denom=0).
			//
			// Never rounds to a figure the row it sits in contradicts.  A pass
			// rate of 10,005/10,009 is 99.96%, which "%.1f" prints as "100.0%"
			// -- beside a Challenged column reading 4, that is a table arguing
			// with itself, and the reader trusts the smaller number.  The floor
			// case is the same shape and already handled elsewhere (pctLabel's
			// "<0.1%"): a rate that rounds to 0.0% next to a non-zero count
			// reads as broken.  So the endpoints are reserved for the exact
			// values and anything short of them is shown as approaching.
			"rate": func(num, denom int) string {
				if denom <= 0 {
					return "-"
				}
				pct := float64(num) / float64(denom) * 100
				switch {
				case num >= denom:
					return "100.0%"
				case pct >= 99.95:
					return ">99.9%"
				case num > 0 && pct < 0.05:
					return "<0.1%"
				}
				return fmt.Sprintf("%.1f%%", pct)
			},
			// Bypass HTML escaping (used to embed <code> etc. in descriptions).
			// safeHTML: its argument as HTML the escaper leaves alone -- a
			// catalog string the template vouches for, or tf's result, which
			// is HTML already (template_escape.go).
			"safeHTML": safeHTMLAny,
			// pctOf: share of a total, for the composition bar's segment widths.
			// Returns a plain number so the template can put it straight into a
			// width; a zero total is 0 rather than a divide by zero.
			"pctOf": func(n, total int) string {
				if total <= 0 || n <= 0 {
					return "0"
				}
				return strconv.FormatFloat(float64(n)/float64(total)*100, 'f', 4, 64)
			},
			// pctLabel: the same share, rounded for reading.  A share that is
			// present but rounds to 0.0 shows as "<0.1%" -- a legend entry
			// reading 0.0% beside a non-zero count looks like a broken figure.
			// ruleRowState centralises the rejected-save row decoration every
			// rule-list template needs: whether this row opens for editing
			// (it was changed) and whether it is the one the error points at.
			// Before this the same nested {{ if }} chain was pasted into a
			// dozen inline blocks; one tested helper replaces all of them.
			"ruleRowState": func(value, field, errField, errValue, errMsg string, focus map[string]bool) ruleRowSt {
				st := ruleRowSt{}
				if focus[value] {
					st.editing = true
				}
				if errMsg != "" && field == errField {
					if errValue != "" {
						st.Err = value == errValue
					} else {
						st.Err = focus[value] // whole-field error: mark the changed rows
					}
				}
				var cls string
				if st.editing {
					cls += " editing"
				}
				if st.Err {
					cls += " rule-row-error"
				}
				st.Class = cls
				return st
			},
			"pctLabel": func(n, total int) string {
				if total <= 0 || n <= 0 {
					return "0%"
				}
				p := float64(n) / float64(total) * 100
				if p < 0.05 {
					return "<0.1%"
				}
				return strconv.FormatFloat(p, 'f', 1, 64) + "%"
			},
			// uaSummary condenses a browser UA to "<platform> · <browser> <major>"
			// for the events table; "" for anything that is not a recognisable
			// browser, so the caller keeps the raw string (see classify.UASummary
			// for why bots deliberately do not summarise).  Lives here rather
			// than on events.Row so the events package stays independent of
			// classify.
			"uaSummary": classify.UASummary,
			// patText / patLiteral: a stored pattern may declare itself literal
			// with a marker.  The row shows the text the operator typed and says
			// separately how it is read -- the marker itself is plumbing.
			"patText":    settings.PatternText,
			"patLiteral": settings.IsLiteralPattern,
			"patMode":    func(p string) string { return string(settings.PatternModeOf(p)) },
			// secretMask: the value of a field that shows a secret in place is
			// the mask of one this host does not have (settings.MaskedSecret).
			"secretMask": settings.IsSecretMask,
			// Every row says how it is read, including the regex ones: with a new
			// row defaulting to "contains", a blank badge would mark the unusual
			// case as the ordinary one.
			"patModeLabel": func(lang i18n.Lang, p string) string {
				return patModeName(lang, string(settings.PatternModeOf(p)))
			},
			// patModeName: the same label for a mode, where a preset's chip
			// speaks for all of its patterns.
			"patModeName": patModeName,
			// uaCrawler: is this UA a listed crawler?  The hunt log marks
			// those rows -- a crawler in the CHALLENGE log is one that did
			// not pass verification, which is what an operator hunting
			// spoofs is scanning for.
			// uaRuleToken: what the hunt ranking proposes as a black-list
			// pattern for this UA -- the name it calls itself, or "" when it
			// only claims to be a browser.
			"uaRuleToken":    classify.UARuleToken,
			"uaPlatformIcon": classify.UAPlatformIcon,
			"uaBrowserColor": classify.UABrowserColor,
			"uaBrowserIcon":  classify.UABrowserIcon,
			"uaSummaryPlat": func(sum string) string {
				p, _ := classify.UASummaryParts(sum)
				return p
			},
			// axisSeed*: placeholder thresholds for the default card's axis
			// rows (adopted verbatim when a row is enabled with blank fields).
			"axisSeedRPM":   settings.AxisSeedRPM,
			"axisSeedBurst": settings.AxisSeedBurst,
			// reuseSeed*: the reuse cap's placeholders (adopted when it is
			// enabled with blank fields).
			"reuseSeedPerDay":       func() int { return settings.ReuseSeedPerDay },
			"reuseSeedBurst":        func() int { return settings.ReuseSeedBurst },
			"reusePassSeedRequests": func() int { return settings.ReusePassSeedRequests },
			"reusePassSeedMinutes":  func() int { return settings.ReusePassSeedMinutes },
			"reusePassMaxRequests":  func() int { return settings.ReusePassMaxRequests },
			"reusePassMaxMinutes":   func() int { return settings.ReusePassMaxMinutes },
			// The proof-of-work pass budget's seeds, as placeholders.
			"passBudgetSeedPerDay":   func() int { return settings.PassBudgetSeedPerDay },
			"passBudgetSeedBanHours": func() int { return settings.PassBudgetSeedBanHours },
			"uaSummaryBrowser": func(sum string) string {
				_, b := classify.UASummaryParts(sum)
				return b
			},
			// uaOld: the mark a UA cell puts on a browser that is far behind
			// its current release ("−41"), or one that no longer ships
			// ("EOL"); "" for the rest.  uaOldNote says the same in a
			// sentence, for the cell's popover.  See uaOldBadge.
			"uaOld":     uaOldBadge,
			"uaOldNote": uaOldNote,
			// uaBotKind: "" (not a bot) | "listed" | "self".
			//
			// The two are worth telling apart.  A LISTED crawler is one whose
			// vendor is known and, for the big ones, publishes egress ranges
			// -- so a listed name sitting in the challenge log means the
			// request failed that verification, which is the spoof signal.  A
			// SELF-declared bot is simply a client that says it is one: there
			// is no list, no ranges and nothing it could have failed, so
			// marking it the same way would claim a verification that never
			// existed.
			"uaBotKind": func(ua string) string {
				if c, _ := classify.LookupCrawler(ua); c != "" && c != "other" {
					return "listed"
				}
				if classify.SelfDeclaredBot(ua) != "" {
					return "self"
				}
				return ""
			},
			// toJSON marshals a value for embedding in a <script> block or as a
			// JS literal.  Returned as template.JS so it lands as a literal
			// rather than being re-quoted into a JS string; that is safe here
			// because encoding/json escapes <, > and & inside strings, so a
			// value containing "</script>" cannot close the element.
			"toJSON": func(v any) template.JS {
				b, err := json.Marshal(v)
				if err != nil {
					return template.JS("null")
				}
				return template.JS(b)
			},
			// htmlEscapeText: EXTRA-escape a value destined for a data-* attribute
			// that JS later reads via .dataset (which HTML-decodes) and injects
			// with innerHTML.  Without this double-escape the decode+raw-inject
			// re-animates markup = stored XSS (= the community-bans feed .Reasoning
			// popover).  text/template's own attribute escaping is one layer; this
			// adds the second so the decoded value renders as literal text.
			"htmlEscapeText": stdhtml.EscapeString,
			// ccImg converts ISO 3166-1 alpha-2 into the <x> portion of /static/flags/<x>.png.
			//   "JP"    -> "jp" (lowercase)
			//   ""      -> "unknown" (IP-geo miss; falls back to unknown.png)
			//   non-2ch -> "unknown"
			"ccImg": func(cc string) string {
				if len(cc) != 2 {
					return "unknown"
				}
				return strings.ToLower(cc)
			},
			// ccLabel: alt / title for the img.  Empty / invalid -> "??".
			"ccLabel": func(cc string) string {
				if len(cc) != 2 {
					return "??"
				}
				return cc
			},
			// Short aliases for calling i18n.T / i18n.Tf from templates.
			//   {{ t .Lang "nav.sites" }}
			//   {{ tf .Lang "dashboard.range_text" .Range .StartedAt }}
			"t": func(lang i18n.Lang, key string) string {
				return i18n.T(lang, key)
			},
			// ago: "2 時間前" / "2h ago" for a unix timestamp; "" for zero.
			"ago": func(lang i18n.Lang, ts int64) string {
				if ts <= 0 {
					return ""
				}
				return i18n.Ago(lang, time.Since(time.Unix(ts, 0)))
			},
			// tf: a message with its arguments formatted in, string arguments
			// escaped, as HTML -- safe under safeHTML and without it.  tfText
			// is the same for a script or an attribute, where the contextual
			// escaper does the escaping (template_escape.go).
			"tf":     tfHTML,
			"tfText": tfText,
			// rateStr: a nullable rate pointer -> its string, "" when nil
			// (inherit).  Lets the geo tab render GeoRule.RatePerMin directly
			// (the ASN tab pre-flattens rows Go-side; geo ranges the config).
			"rateStr": rateStr,
			// helpJSON: for dashboard help-popover.  Returns dict "help.*" as JSON.
			// html/template auto-escapes strings inside <script> as JS literals,
			// double-quoting them (= "{\"...\":\"...\"}").  Wrap as template.JS to
			// emit the raw JSON literal.  safeHTML would still be treated as a JS
			// string literal inside <script>.
			"helpJSON": func(lang i18n.Lang) template.JS {
				return template.JS(i18n.HelpJSON(lang))
			},
			// reverse returns a new slice that reverses the given one (used when the
			// chart wants ascending data but the adjacent table should show
			// descending).  The original slice is not modified.
			"reverse": func(s any) any {
				v := reflect.ValueOf(s)
				if v.Kind() != reflect.Slice {
					return s
				}
				n := v.Len()
				out := reflect.MakeSlice(v.Type(), n, n)
				for i := 0; i < n; i++ {
					out.Index(n - 1 - i).Set(v.Index(i))
				}
				return out.Interface()
			},
			// weekday returns a short locale-aware day-of-week label for a
			// "YYYY-MM-DD" date string.  Bad input -> "".  Falls back to the
			// English short form when the language is unknown.
			"weekday": func(date string, lang i18n.Lang) string {
				t, err := time.Parse("2006-01-02", date)
				if err != nil {
					return ""
				}
				ja := []string{"日", "月", "火", "水", "木", "金", "土"}
				en := []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
				if lang == "ja" {
					return ja[t.Weekday()]
				}
				return en[t.Weekday()]
			},
			// firstN returns the first n elements of slice s (= caps a table to
			// a few rows without trimming the underlying data). Non-slice / n<0
			// returns s unchanged; n past the end is clamped.
			// clip: shorten a value for display, leaving the full string to the
			// cellpop popover (data-full-value).  Rune-based, so a multi-byte
			// value is never cut mid-character.
			"clip": func(n int, s string) string {
				r := []rune(s)
				if n < 1 || len(r) <= n {
					return s
				}
				return string(r[:n]) + "\u2026"
			},
			"firstN": func(n int, s any) any {
				v := reflect.ValueOf(s)
				if v.Kind() != reflect.Slice || n < 0 {
					return s
				}
				if n > v.Len() {
					n = v.Len()
				}
				return v.Slice(0, n).Interface()
			},
		}
		sub, err := fs.Sub(assets.Templates, "templates")
		if err != nil {
			dashboardTmplErr = err
			return
		}
		dashboardTmpl, dashboardTmplErr = template.New("dashboard.html").
			Funcs(funcs).ParseFS(sub, "*.html")
	})
	return dashboardTmpl, dashboardTmplErr
}

// sessionCtxKey is the key used to inject SessionPayload into r.Context().
type sessionCtxKey struct{}

// SessionFromContext returns the current user (role / id) inside a handler.  nil when not authenticated.
func SessionFromContext(r *http.Request) *SessionPayload {
	v, _ := r.Context().Value(sessionCtxKey{}).(*SessionPayload)
	return v
}

// AuthMiddleware handles authentication / authorization for admin endpoints.
//
// If the session cookie HMAC is valid, inject SessionPayload into the context and call next.
// Otherwise:
//   - HTML paths     -> 302 to /admin/login
//   - API paths (/admin/api/...) -> 401 JSON
//
// `admin_token` auth has been removed; only the internal user DB + login form remains.
func (h *Handler) AuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Security headers on every admin response.  X-Frame-Options + CSP
		// frame-ancestors stop the admin UI being framed (clickjacking of
		// state-changing actions); nosniff + Referrer-Policy are safe hardening.
		// The policy's script-src runs only the scripts that carry this
		// response's nonce, so one injected through an escaping mistake does
		// not run (csp_nonce.go).
		r, nonce := withCSPNonce(r)
		setAdminSecurityHeaders(w, nonce, h.basePath())
		// Admin pages are per-operator, data-driven, and redeployed often.  With
		// no Cache-Control the browser applies heuristic caching and serves a
		// stale dashboard after a redeploy (the inline <style>/markup that make
		// up a page ride in its HTML, so a cached page hides every UI change).
		// Default every admin response to no-store; handlers that serve cacheable
		// bytes (preview images, short-poll JSON) override it with their own Set.
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		// During the install wizard, redirect every admin path to /admin/setup/.
		if needed, _ := h.SetupNeeded(r); needed {
			http.Redirect(w, r, h.cfg().Server.BasePath+"/admin/setup/", http.StatusFound)
			return
		}
		// Check the remote IP against the admin_allowed_ips list (enforced at the
		// handler layer so deployments that don't include the rendered nginx conf
		// still get the restriction).
		ip := adminClientIP(r, h.snapshotSettings())
		if allowIPs := settings.EnabledValues(h.cfg().Nginx.AdminAllowedIPs, h.cfg().Nginx.AdminAllowedIPsDisabled); !ipAllowed(ip, allowIPs) {
			log.Printf("admin IP denied: ip=%s path=%s allow_from=%v"+adminLockoutHint, LogSafe(ip), LogSafe(r.URL.Path), LogSafeAll(allowIPs), "admin_allowed_ips")
			adminForbidden(w)
			return
		}
		// And the Host against admin_allowed_hosts, as the login gate does
		// (AdminIPAllowMiddleware): the list is described as the names the
		// admin UI is exposed under, and until 0.1.53 only the pages before
		// a session existed read it -- a session cookie reached every page
		// under any name nginx proxies through.
		host := adminClientHost(r, h.snapshotSettings())
		if allowHosts := settings.EnabledValues(h.cfg().Nginx.AdminAllowedHosts, h.cfg().Nginx.AdminAllowedHostsDisabled); !hostAllowed(host, allowHosts) {
			log.Printf("admin host denied: host=%s path=%s allowed_hosts=%v"+adminLockoutHint, LogSafe(host), LogSafe(r.URL.Path), LogSafeAll(allowHosts), "admin_allowed_hosts")
			adminForbidden(w)
			return
		}
		// A daemon that waits for its database (db_wait.go) can check no
		// session and draw no page.  Said here, past the allowlists, so an
		// address they turn away learns nothing of it.
		if h.dbWaiting() {
			h.serveDBWaiting(w, r)
			return
		}
		// Carry the resolved client address to the audit log.  Done here rather
		// than at each of Record's ~30 call sites: this is the one place that
		// already knows the real address behind the proxy, and a call site added
		// later inherits it instead of quietly logging an action from nowhere.
		r = r.WithContext(user.WithClientIP(r.Context(), ip))
		secret := h.adminSecret()
		cookiePath := adminCookiePath(h.cfg().Server.BasePath)
		if c, err := r.Cookie(sessionCookieName); err == nil {
			if pay := verifySessionCookie(secret, c.Value); pay != nil {
				// Re-check the account against the database so a deleted,
				// suspended or demoted account, or one whose password was
				// changed, loses access on its next request instead of riding
				// its cookie for up to 30 days; the payload takes the CURRENT
				// role.  When the database does not answer, the request is
				// refused and the cookie kept (sessionAccount).
				switch verdict, u := h.sessionAccount(r, pay); verdict {
				case sessionRevoked:
					sec := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
					http.SetCookie(w, clearSessionCookie(cookiePath, sec))
					h.askToSignIn(w, r)
					return
				case sessionUnchecked:
					h.respondSessionUnchecked(w, r)
					return
				default:
					if u != nil {
						h.rememberUILang(r, u)
					}
				}
				// Sliding extension on each request: refresh when remaining lifetime drops below half of TTL.
				secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
				// The session cookie the client holds after this response:
				// the one it sent, or the refreshed one.
				sessionValue := c.Value
				// The refreshed cookie keeps the stamp: sessionAccount has just
				// found it in the account's row.
				if sessionNeedsRefresh(pay) {
					fresh := issueSessionCookie(secret, cookiePath, pay.UserID, pay.Role, secure, pay.Remember, pay.Stamp)
					http.SetCookie(w, fresh)
					sessionValue = fresh.Value
				}
				// The CSRF token is derived from that session cookie
				// (csrf.go), so it is known here without a round trip: the
				// page renders its forms with it (withIssuedCSRFToken), and
				// the JS-readable cookie that carries it for the shim is
				// issued whenever the request's does not hold it -- a
				// session from before the cookie existed, a cookie that
				// expired alone (it used to be minted at login only, while
				// the session slid on), a session refreshed just now.  Never
				// a self-redirect to "pick the cookie up": a client that does
				// not return it -- Chrome withholds SameSite=Strict cookies
				// for an entire cross-site-initiated redirect chain, and did
				// so here while the cookie was still Strict -- turns that
				// into an infinite 303 loop (ERR_TOO_MANY_REDIRECTS on
				// /unmask/admin/, web1-jp 2026-07-10).  A POST whose form was
				// rendered under an older session's token still 403s (= the
				// operator reloads and retries).
				tok := csrfTokenFor(secret, sessionValue)
				if cc, cerr := r.Cookie(csrfCookieName); cerr != nil || cc.Value != tok {
					http.SetCookie(w, issueCSRFCookie(tok, cookiePath, secure, pay.Remember))
				}
				r = withIssuedCSRFToken(r, tok)
				// CSRF: every state-changing method that flows through
				// AuthMiddleware (= POST / PUT / PATCH / DELETE) must
				// carry the token derived from the session cookie it was
				// sent with (verifyCSRF).  GET / HEAD / OPTIONS pass through
				// untouched -- they don't mutate state; the protection is
				// the echoed token (a value cross-origin JS cannot read or
				// compute), not the cookie's SameSite mode (Lax, matching
				// the session).
				if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
					if err := r.ParseForm(); err != nil {
						http.Error(w, "form parse error", http.StatusBadRequest)
						return
					}
					if !verifyCSRF(secret, r) {
						if strings.HasPrefix(r.URL.Path, h.cfg().Server.BasePath+"/admin/api/") {
							writeJSON(w, http.StatusForbidden, map[string]any{"ok": 0, "error": "csrf"})
							return
						}
						http.Error(w, "csrf token mismatch (= reload the page and retry)", http.StatusForbidden)
						return
					}
					// A schema update holds the database's write lock: a
					// change that rewrites rows would wait out the busy
					// timeout and fail.  Say so instead (schema_update.go);
					// the rest goes through.
					if h.DB.WritesHeld() && h.schemaWriteRefused(r) {
						h.respondWritesHeld(w, r)
						return
					}
				}
				ctx := context.WithValue(r.Context(), sessionCtxKey{}, pay)
				next(w, r.WithContext(ctx))
				return
			}
		}
		h.askToSignIn(w, r)
	}
}

// askToSignIn answers a request that has no session (any more).  A page
// somebody opened goes to the login form, and from there back to the page.
//
// A form's post goes there as well, and the form says that what was asked for
// has not been done: the way back is the page the form was on, where the
// address posted to is none that opens (405), and the settings' own landed on
// their first tab as if they had been saved.
//
// A page's script gets a 401.  Sent to the login form it had that page's HTML
// with a 200, and put it into the dashboard and under the bell in place of
// the figures, its styles with it; and the switch that leaves a shared ban
// out reads any redirect as saved.
func (h *Handler) askToSignIn(w http.ResponseWriter, r *http.Request) {
	base := h.basePath()
	if strings.HasPrefix(r.URL.Path, base+"/admin/api/") {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": 0, "error": "unauthorized"})
		return
	}
	if fromPageScript(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": i18n.T(i18n.Resolve(r), "login.ended")})
		return
	}
	login := base + "/admin/login?"
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		ret := r.URL.Path
		if r.URL.RawQuery != "" {
			ret += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, login+"return="+loginReturnParam(ret), http.StatusFound)
		return
	}
	// The admin's pages send their whole address to the admin itself
	// (Referrer-Policy: same-origin).
	ret := ""
	if from, err := url.Parse(r.Referer()); err == nil && strings.HasPrefix(from.Path, base+"/admin/") {
		ret = from.RequestURI()
	}
	http.Redirect(w, r, login+"err=undone&return="+loginReturnParam(ret), http.StatusFound)
}

// fromPageScript tells a fetch by one of the admin's pages from a page being
// opened or a form being sent.  The browser says which it is (Sec-Fetch-Mode),
// but on https and localhost alone; elsewhere the scripts' requests are known
// by what they ask for, and a post by not taking a page for an answer.
func fromPageScript(r *http.Request) bool {
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode != "navigate"
	}
	accept := r.Header.Get("Accept")
	if r.URL.Query().Has("partial") || strings.HasPrefix(accept, "application/json") {
		return true
	}
	return r.Method != http.MethodGet && r.Method != http.MethodHead && accept != "" && !strings.Contains(accept, "text/html")
}

// loginReturnParam is ret as the redirects to the login form carry it in
// their query, or "" for one whose escaped form is too long for a Location
// (locationMax, less the rest of the address): signed in, the visitor then
// lands on the admin's front page instead of the page asked for.  The path
// is the request's own, and escaping can triple it: a page asked for with a
// 2 KB query made a redirect nginx's buffer could not hold.
func loginReturnParam(ret string) string {
	e := url.QueryEscape(ret)
	if len(e) > locationMax-128 {
		return ""
	}
	return e
}

// RequireRole is middleware that returns 403 unless the session role >= min.
//   - "superadmin" : superadmin only
//   - "admin"      : admin / superadmin
//   - "viewer"     : anyone authenticated
//
// Used after AuthMiddleware.  Reads SessionPayload out of the context and checks.
func (h *Handler) RequireRole(min string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pay := SessionFromContext(r)
		if pay == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !roleAtLeast(pay.Role, min) {
			http.Error(w, "forbidden (insufficient role)", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// loginBodyMax: the most a login POST may carry (AdminLoginPost).
const loginBodyMax = 64 << 10

// isSuperadmin: the request's session is a superadmin's.
func isSuperadmin(r *http.Request) bool {
	pay := SessionFromContext(r)
	return pay != nil && roleAtLeast(pay.Role, user.RoleSuperadmin)
}

// roleAtLeast reports whether role >= min.  superadmin > admin > viewer.
func roleAtLeast(role, min string) bool {
	rank := map[string]int{"viewer": 1, "admin": 2, "superadmin": 3}
	rMin, ok := rank[min]
	if !ok {
		// An unknown/empty min must DENY, not allow everyone: rank[""]==0 would
		// otherwise make every role "at least" it.  Current callers all pass a
		// real role, so this is defense-in-depth against a future miswire.
		return false
	}
	return rank[role] >= rMin
}

// flashCookiePrefix is the prefix for flash cookies ("unmask_flash_<key>").
// Avoids putting long messages in the query string; passed via a short-lived
// cookie and consumed on the next GET.
const flashCookiePrefix = "unmask_flash_"

// setFlash writes a flash message to a cookie just before a redirect.  Expires
// after 60 seconds (safety net for cases where the next GET never happens;
// normally readFlash deletes it on the next GET).
func setFlash(w http.ResponseWriter, r *http.Request, basePath, key, msg string) {
	http.SetCookie(w, &http.Cookie{
		Name:     flashCookiePrefix + key,
		Value:    url.QueryEscape(msg),
		Path:     basePath + "/admin/",
		MaxAge:   60,
		HttpOnly: false,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteLaxMode,
	})
}

// readFlash extracts the message from the cookie and **immediately deletes it**
// (shown once).  Returns "" if missing / unreadable.
func readFlash(w http.ResponseWriter, r *http.Request, basePath, key string) string {
	c, err := r.Cookie(flashCookiePrefix + key)
	if err != nil {
		return ""
	}
	// Issue a deletion cookie (MaxAge=-1).
	http.SetCookie(w, &http.Cookie{
		Name:     flashCookiePrefix + key,
		Value:    "",
		Path:     basePath + "/admin/",
		MaxAge:   -1,
		HttpOnly: false,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteLaxMode,
	})
	v, err := url.QueryUnescape(c.Value)
	if err != nil {
		return ""
	}
	return v
}

// adminCSPBase is the part of the admin's Content-Security-Policy that needs
// no nonce: no framing by any origin, no <base> retargeting, no plugins, and
// forms that submit only to this origin.  A route that must be framed by the
// settings page relaxes frame-ancestors to 'self' and keeps the rest (see the
// preview handlers).
const adminCSPBase = "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'"

// adminCSPFetch is where a page of the admin's own loads from: this origin,
// and nothing the policy does not name.  The pages take their images (the
// icon, the flags, a site's logo), their one stylesheet, their API and the
// previews they frame from here; a logo the operator has just picked is
// shown from a data: URL before it is uploaded.  The templates carry their
// styles inline, in <style> and in style attributes, so 'unsafe-inline'
// stays for styles -- and for styles alone (cspScriptSrc).
//
// The policy used to name scripts and frames and leave the rest open.
// Markup injected through an escaping mistake does not run, the script
// directive sees to that, but an image, a stylesheet or a font is a request,
// and its address carries whatever was put in it: with nothing said, what a
// page shows could be sent to any origin that way.
//
// Not part of adminCSPBase: that is also what a page that is not the admin's
// keeps on an admin route (keepAdminCSPWithoutScripts), and such a page
// loads what its own operator gave it.
const adminCSPFetch = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'"

// adminCSP is the admin surface's Content-Security-Policy for one response:
// adminCSPBase, where the page loads from (adminCSPFetch), the script
// directive for the response's nonce (csp_nonce.go) and where the browser
// reports what it refused (csp_report.go).  report-uri comes last, so that
// nothing an operator could put in base_path can cut a directive short.
func adminCSP(nonce, basePath string) string {
	return adminCSPBase + "; " + adminCSPFetch + "; " + cspScriptSrc(nonce) + "; report-uri " + basePath + "/admin/csp-report"
}

// setAdminSecurityHeaders: the headers every admin response carries --
// authenticated pages (AuthMiddleware), the ones before a session exists
// (login, password reset: AdminIPAllowMiddleware) and the install wizard
// (AdminHeadersMiddleware).  The login page is the one most worth framing or
// retargeting, and it used to carry none.  nonce is the response's script
// nonce (withCSPNonce).
func setAdminSecurityHeaders(w http.ResponseWriter, nonce, basePath string) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", adminCSP(nonce, basePath))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
}

// keepAdminCSPWithoutScripts is for a page an admin route serves that is not
// the admin's own: the admin's script directive names a nonce that page's
// scripts do not carry.  The response keeps the rest of the policy.  One
// that carries no policy -- the same handler on a public route -- stays
// without.
func keepAdminCSPWithoutScripts(w http.ResponseWriter) {
	if w.Header().Get("Content-Security-Policy") != "" {
		w.Header().Set("Content-Security-Policy", adminCSPBase)
	}
}

// AdminHeadersMiddleware gives the install wizard's routes the headers and
// the script nonce the two gates give every other admin page.  The wizard
// sits outside both gates -- there is no user to sign in, and an allowlist
// must not lock the installer out -- so nothing else sets them there.
func (h *Handler) AdminHeadersMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r, nonce := withCSPNonce(r)
		setAdminSecurityHeaders(w, nonce, h.basePath())
		next(w, r)
	}
}

// AdminIPAllowMiddleware enforces both remote-IP and Host-header access
// control on /admin/*.
//
// Configuration:
//   - settings.Nginx.AdminAllowedIPs — IP / CIDR list (e.g. "192.168.0.0/24").
//   - settings.Nginx.AdminAllowedHosts — Host-header list (e.g. "admin.example.com").
//   - Either list empty = allow all.  That IS the shipped default: the install
//     wizard deliberately does not write AdminAllowedIPs (an auto-guessed CIDR
//     would lock a roaming operator out of the very UI needed to fix it, with
//     config.yml editing as the only recovery), so until the operator fills it
//     in under settings → nginx, the admin UI is gated by login + CSRF + the
//     per-IP login rate-limit only.  AdminAllowedHosts is opt-in for the
//     "single nginx serves many domains but only one should expose the admin
//     UI" pattern.
//
// The rendered nginx server.conf emits the equivalent IP allow / deny, but
// existing integrated deployments that don't include the rendered conf
// won't see it.  Enforcing this at the handler layer guarantees a consistent
// restriction independent of nginx config.  The Host check is handler-only
// (= nginx still proxies every /unmask/* path; the admin decides what to
// expose).
//
// Not applied during the install wizard (/admin/setup/) so the initial install
// can't lock you out before any IP / Host is configured.  Applied to
// /admin/login to prevent brute force from unauthorized IPs.
func (h *Handler) AdminIPAllowMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The response's script nonce rides the request from here: the pages
		// before a session (login, reset) read it off the context.
		r, nonce := withCSPNonce(r)
		setAdminSecurityHeaders(w, nonce, h.basePath())
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		// Bypass during the install wizard (setup token guards it separately).
		if needed, _ := h.SetupNeeded(r); needed {
			next(w, r)
			return
		}
		ip := adminClientIP(r, h.snapshotSettings())
		if allowIPs := settings.EnabledValues(h.cfg().Nginx.AdminAllowedIPs, h.cfg().Nginx.AdminAllowedIPsDisabled); !ipAllowed(ip, allowIPs) {
			log.Printf("admin IP denied: ip=%s path=%s allow_from=%v"+adminLockoutHint, LogSafe(ip), LogSafe(r.URL.Path), LogSafeAll(allowIPs), "admin_allowed_ips")
			adminForbidden(w)
			return
		}
		host := adminClientHost(r, h.snapshotSettings())
		if allowHosts := settings.EnabledValues(h.cfg().Nginx.AdminAllowedHosts, h.cfg().Nginx.AdminAllowedHostsDisabled); !hostAllowed(host, allowHosts) {
			log.Printf("admin host denied: host=%s path=%s allowed_hosts=%v"+adminLockoutHint, LogSafe(host), LogSafe(r.URL.Path), LogSafeAll(allowHosts), "admin_allowed_hosts")
			adminForbidden(w)
			return
		}
		// Login and password-reset attempts are audited before any session
		// exists, and a failed login is precisely the row whose origin matters.
		next(w, r.WithContext(user.WithClientIP(r.Context(), ip)))
	}
}

// adminLockoutHint ends the denial log lines of both admin middlewares, IP and
// Host alike (%s = the setting that admits the entry).  The operator who locked
// themselves out reads the journal, and that is where the way back in belongs:
// the response body goes to the party that was turned away.
const adminLockoutHint = " (locked out? add the entry under Settings -> Network from an allowed origin, or to %s in /etc/unmask/config.yml and restart unmask)"

// adminForbidden answers a request the admin allowlists reject.  The body is a
// bare 403 on purpose: whoever reads it is, by definition, not allowed in.  The
// earlier wording named the address the daemon had taken the visitor for and the
// setting that admits it -- the echoed address let anyone test which forwarded
// header the daemon trusts by watching it change -- and the allowed list itself
// was never shown.  The log line above carries the address, the path, the list
// and the hint; the install docs say what a 403 here means.
func adminForbidden(w http.ResponseWriter) {
	http.Error(w, "Forbidden", http.StatusForbidden)
}

// ruleRowSt is what ruleRowState hands a rule-list template for one row:
// Class is the space-prefixed extra classes for the row div (" editing",
// " rule-row-error"), Err says whether to print the inline message beneath it.
type ruleRowSt struct {
	Class   string
	Err     bool
	editing bool
}

// hostAllowed reports whether the Host header matches any entry in allowList.
// Comparison is case-insensitive and any trailing port (= ":443" etc.) is
// stripped before matching.  Empty allowList means allow all (= the default;
// avoids lockout from misconfiguration on first install).
//
// IPv6 literals come in as "[::1]:443" / "[::1]" — strip ":port" only when
// the host isn't already bracketed at the end.
func hostAllowed(host string, allowList []string) bool {
	if len(allowList) == 0 {
		return true
	}
	host = strings.TrimSpace(host)
	// Strip the trailing port if present.  For an IPv6 "[::1]:443" host the
	// port lives after the closing ']'.  For "[::1]" alone there is no port.
	if strings.HasPrefix(host, "[") {
		if i := strings.LastIndex(host, "]"); i > 0 {
			if i+1 < len(host) && host[i+1] == ':' {
				host = host[:i+1]
			}
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	host = strings.ToLower(host)
	for _, entry := range allowList {
		if hostMatchesPattern(host, strings.TrimSpace(entry)) {
			return true
		}
	}
	return false
}

// hostMatchesPattern matches one allowlist entry against an already-normalised
// (lower-cased, port-stripped) host, honouring the same exact/contains/regex
// convention the rest of the settings lists use (settings.PatternModeOf): a
// bare value is a regex, "exact:" and "contains:" change the reading.  The
// widget that edits this field shows a mode toggle, so an entry saved as a
// regex has to be read as one here -- until this existed the toggle was inert
// and only a plain literal ever matched.
//
// The one deliberate difference from the shared convention: a regex here is
// FULLY ANCHORED.  Everywhere else the lists are challenge / deny targets,
// where matching more traffic only means more scrutiny; this list is an ALLOW
// list guarding the admin UI, where matching more means granting more access.
// An unanchored "web\d+-[a-z]+" would admit "web1-jp.attacker.com"; anchored,
// it admits exactly the hostnames it spells out.
func hostMatchesPattern(host, entry string) bool {
	if entry == "" {
		return false
	}
	switch settings.PatternModeOf(entry) {
	case settings.ModeExact, settings.ModeContains:
		// Exact host.  A legacy "contains:" entry is read as exact rather than
		// substring: the UI no longer offers contains here because a substring
		// match on an allowlist admits example.com.attacker.com, so we fail closed.
		return strings.EqualFold(host, settings.PatternText(entry))
	case settings.ModeSubdomain:
		// The host itself or any subdomain of it, anchored: example.com matches
		// example.com and x.example.com, never example.com.attacker.com.
		d := strings.ToLower(settings.PatternText(entry))
		h := strings.ToLower(host)
		return h == d || strings.HasSuffix(h, "."+d)
	default: // regex
		re, err := regexp.Compile("(?i)^(?:" + entry + ")$")
		if err != nil {
			// A pattern that does not compile matches nothing -- an allow list
			// fails closed.  Save-time validation rejects these, so a stored
			// one is only reachable via a hand-edited config.
			return false
		}
		return re.MatchString(host)
	}
}

// ipAllowed reports whether ip matches any entry in allowList.  Supports both
// exact and CIDR.  Empty allowList means allow all (= the default; avoids
// lockout from misconfiguration on first install).
func ipAllowed(ip string, allowList []string) bool {
	if len(allowList) == 0 {
		return true
	}
	// A unix-socket connection has no IP, so adminClientIP resolves to "" (a
	// socket peer isn't a trusted proxy, so X-Real-IP isn't trusted either).
	// Honor an explicit allow-all (/0) list for that EMPTY peer, so socket-mode
	// admin doesn't 403 despite an "allow all" list.  Only "" is waived here --
	// a genuinely invalid IP like "zzz" must still be rejected below, and a
	// non-/0 list still rejects "" (a specific-IP allowlist can't be satisfied
	// over a socket; use the socket file's 0660 group for that instead).
	if ip == "" && adminIPsAllowAll(allowList) {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, entry := range allowList {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		// CIDR (contains "/") uses ParseCIDR.  Exact IP uses ParseIP.
		if strings.Contains(entry, "/") {
			_, cidr, err := net.ParseCIDR(entry)
			if err == nil && cidr.Contains(parsed) {
				return true
			}
			continue
		}
		if e := net.ParseIP(entry); e != nil && e.Equal(parsed) {
			return true
		}
	}
	return false
}

// addMeToData injects the common header data used by every admin page render:
// "Me" / "MeName" / "BasePath" / "CSRFToken" (consumed by the user_menu partial
// and every POST form) plus the host / site picker data consumed by the
// header_tools partial.  When unauthenticated (e.g. login page) Me / MeName
// are skipped; BasePath / CSRFToken / picker data are always set.
// navActive names the top nav entry a request path is under, for the
// partial's "active" mark: the live view is the dashboard's, a site's
// statistics and what AI read are the statistics', and the three BAN pages
// (the list, the advisor's candidates, the community feed) are the one BAN
// entry.  A page with no entry -- the audit log, the notices, the profile,
// Ask AI, the user management -- gives "".  The base path is skipped by
// looking for /admin/.
func navActive(path string) string {
	i := strings.Index(path, "/admin/")
	if i < 0 {
		return ""
	}
	p := path[i:]
	switch {
	case p == "/admin/" || strings.HasPrefix(p, "/admin/live/"):
		return "dashboard"
	case strings.HasPrefix(p, "/admin/stats/"), strings.HasPrefix(p, "/admin/ai-reads/"):
		return "stats"
	case strings.HasPrefix(p, "/admin/hunt/"):
		return "hunt"
	case strings.HasPrefix(p, "/admin/bans/"), strings.HasPrefix(p, "/admin/advisor/"), strings.HasPrefix(p, "/admin/community-bans/"):
		return "bans"
	case strings.HasPrefix(p, "/admin/settings/"):
		return "settings"
	}
	return ""
}

func (h *Handler) addMeToData(r *http.Request, data map[string]any) {
	if _, ok := data["BasePath"]; !ok {
		data["BasePath"] = h.cfg().Server.BasePath
	}
	if _, ok := data["CSRFToken"]; !ok {
		data["CSRFToken"] = CSRFTokenFromRequest(r)
	}
	// The response's script nonce, for the <script> tags the templates
	// mark with nonceAttr (csp_nonce.go).
	if _, ok := data["Nonce"]; !ok {
		data["Nonce"] = CSPNonceFromRequest(r)
	}
	// GatewayActive: this install is the gateway container, whose nginx
	// reloads itself when the admin writes a configuration -- the "saved"
	// banners then say so instead of handing over the reload command.
	if _, ok := data["GatewayActive"]; !ok {
		data["GatewayActive"] = h.cfg().Gateway.Active()
	}
	// ReloadHold: the same banners, while a reload would cost nginx the
	// module it still has loaded (reloadHold).
	if _, ok := data["ReloadHold"]; !ok {
		data["ReloadHold"] = h.reloadHold()
	}
	if pay := SessionFromContext(r); pay != nil {
		data["Me"] = pay
		if h.UserRepo != nil {
			if u, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil {
				data["MeName"] = u.Username
			}
		}
		// The schema update notice (partial_schema_update.html, part of
		// header_tools): nil, and nothing rendered, when no update waits.
		if _, ok := data["SchemaUpdate"]; !ok {
			data["SchemaUpdate"] = h.schemaView(pay.Role, i18n.Resolve(r))
		}
		// The compaction notice (partial_vacuum.html, next to it): nil when
		// no run is going or has ended in the last day.
		if _, ok := data["VacuumNotice"]; !ok {
			data["VacuumNotice"] = h.vacuumView(pay.Role, i18n.Resolve(r))
		}
		// The reload notice (partial_reload_notice.html, beside the schema
		// one): nil unless nginx logs an older configuration than the one
		// the admin wrote last.
		if _, ok := data["ReloadNotice"]; !ok {
			data["ReloadNotice"] = h.reloadNotice(i18n.Lang(i18n.Resolve(r)))
		}
		// The ban-list notice (partial_ban_file_notice.html, under the reload
		// one): nil unless nginx's worker cannot read the list the daemon
		// writes, in which case nginx enforces no ban.
		if _, ok := data["BanFileNotice"]; !ok {
			data["BanFileNotice"] = h.banFileNotice()
		}
		// The forward-auth notice (partial_forward_auth_notice.html, under
		// the ban-list one): nil unless a forward-auth configuration left
		// behind sent a check in the last day -- every request it guards
		// now passes unchecked.
		if _, ok := data["ForwardAuthNotice"]; !ok {
			data["ForwardAuthNotice"] = h.forwardAuthNotice()
		}
		// The bypass list notice (partial_bypass_write_notice.html, under
		// the forward-auth one): nil unless the last render could not write
		// the bypass list nginx's module reads as it runs.
		if _, ok := data["BypassWriteNotice"]; !ok {
			data["BypassWriteNotice"] = h.bypassWriteNotice()
		}
		// The proxy's-address notice (partial_proxy_ban_notice.html, last):
		// nil unless an automatic ban was withheld in the last day because
		// every visitor would have been behind it.
		if _, ok := data["ProxyBanNotice"]; !ok {
			data["ProxyBanNotice"] = h.proxyBanNotice()
		}
		// The masked passwords' notice (partial_masked_secrets_notice.html,
		// after it): empty unless config.yml holds the mask of an exported
		// settings file in place of something this host has no value for.
		if _, ok := data["MaskedSecretsNotice"]; !ok {
			data["MaskedSecretsNotice"] = h.maskedSecretsNotice(i18n.Lang(i18n.Resolve(r)))
		}
		// The bell (partial_notice_bell.html): how many notices the account
		// has not opened the list to.  One indexed count; a database that
		// cannot answer in time shows no badge rather than holding the page.
		if _, ok := data["NoticeUnread"]; !ok {
			data["NoticeUnread"] = h.noticeUnread(r.Context(), pay)
		}
	}
	// "共有 BAN" tab badge: count of source=community_bans rows in BanMgr so
	// auto-applied entries don't go unnoticed across multiple sessions.
	// Counted by the table (BanMgr.Count), not by reading the bans: this runs
	// on every admin page.  0 = no badge.
	if _, ok := data["NavCommunityBadge"]; !ok {
		// Always set an int.  The nav partial runs `gt .NavCommunityBadge 0` on
		// every admin page; a missing key makes that comparison error and abort
		// the whole template mid-render (= silent 200 truncation).  BanMgr nil
		// simply means a count of 0.
		n := 0
		if h.BanMgr != nil {
			n = h.BanMgr.Count("community_bans")
		}
		data["NavCommunityBadge"] = n
	}

	// The top nav (partial_nav.html): whether the account may open the pages
	// behind the entries that take the admin role, and which entry this page
	// is under.  Always set, so a template can test them on any page; a
	// handler that set its own first keeps it.
	if _, ok := data["CanWrite"]; !ok {
		pay := SessionFromContext(r)
		data["CanWrite"] = pay != nil && user.CanWrite(pay.Role)
	}
	if _, ok := data["NavActive"]; !ok {
		data["NavActive"] = navActive(r.URL.Path)
	}
	// WinSuffix names the window a page's figures cover, as the suffix of the
	// i18n keys that say so ("" = the day, "_7d" = the week): the dashboard
	// sets it per tab, every other page reads over the day, and the shared
	// partials (the crawler card) pick their label with it.  The statistics
	// page has more ranges than that and names its own (AITrafficWindow).
	if _, ok := data["WinSuffix"]; !ok {
		data["WinSuffix"] = ""
	}

	// Host + site picker data for the shared header_tools partial (= the
	// host / site filter pickers, rendered on every admin page).  Each key is
	// guarded independently so a handler that pre-set one (e.g. the settings
	// page sets Sites for a datalist, and SelfHostID) still gets the rest —
	// otherwise the picker template hits an undefined .SiteSelected and the
	// whole page render fails.  Hosts = observed host ids; HostSelected = the
	// unmask_hosts narrowing; Sites = observed sites; SiteSelected = the
	// single unmask_site narrowing ("" = all).
	if _, ok := data["Hosts"]; !ok {
		hostList, _ := events.DistinctHosts(r.Context(), h.DB)
		if h.HostID != "" {
			seen := false
			for _, x := range hostList {
				if x == h.HostID {
					seen = true
					break
				}
			}
			if !seen {
				hostList = append([]string{h.HostID}, hostList...)
			}
		}
		// Disabled hosts (= retired / mis-configured instances) drop out of the
		// picker; they remain in the DB and in the host inventory table.
		if dis := h.cfg().Hosts.Disabled; len(dis) > 0 {
			disSet := make(map[string]bool, len(dis))
			for _, d := range dis {
				disSet[d] = true
			}
			kept := make([]string, 0, len(hostList))
			for _, x := range hostList {
				if !disSet[x] {
					kept = append(kept, x)
				}
			}
			hostList = kept
		}
		data["Hosts"] = hostList
	}
	if _, ok := data["HostSelected"]; !ok {
		list := resolveHostFilter(r)
		sel := map[string]bool{}
		for _, x := range list {
			sel[x] = true
		}
		data["HostSelected"] = sel
		// HostSelectedList: the same selection as a slice, so the picker
		// summary can show the single host's name when exactly one is picked.
		data["HostSelectedList"] = list
	}
	if _, ok := data["SelfHostID"]; !ok {
		data["SelfHostID"] = h.HostID
	}
	// site picker options.  In "defined" acceptance mode the picker lists only
	// the defined sites — a ghost (= an undefined Host, possibly spoofed) must
	// not pollute the dropdown.  In "auto" mode every observed site is listed.
	// A site currently selected via cookie but absent from the list is still
	// shown as an extra option (so the dropdown matches the active filter),
	// flagged as a ghost when in defined mode.
	{
		definedMode := h.cfg().Sites.ResolvedMode() == settings.SiteModeDefined
		var opts []string
		if definedMode {
			opts = append(opts, h.cfg().Sites.ActiveDefined()...)
		} else {
			opts, _ = events.DistinctSites(r.Context(), h.DB)
		}
		sel := resolveSiteFilter(r)
		inList := false
		for _, s := range opts {
			if s == sel {
				inList = true
				break
			}
		}
		data["SitePickerOptions"] = opts
		data["SiteSelected"] = sel
		data["SiteSelectedExtra"] = sel != "" && !inList
		data["SiteSelectedGhost"] = sel != "" && !inList && definedMode
	}
}

// AdminLoginGet: GET {base}/admin/login — render the login form.
func (h *Handler) AdminLoginGet(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	data := map[string]any{
		"Lang":        i18n.Resolve(r),
		"BasePath":    h.cfg().Server.BasePath,
		"Return":      r.URL.Query().Get("return"),
		"Error":       r.URL.Query().Get("err"),
		"MailEnabled": h.Mailer != nil && h.Mailer.Enabled(),
		"Nonce":       CSPNonceFromRequest(r),
		"CSRFToken":   h.issueLoginCSRF(w, r), // pre-session; see csrf.go
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "login.html", data); err != nil {
		log.Printf("login render: %v", err)
	}
}

// AdminLoginPost: POST {base}/admin/login — verify username + password, set cookie, then redirect.
func (h *Handler) AdminLoginPost(w http.ResponseWriter, r *http.Request) {
	base := h.cfg().Server.BasePath
	// The form is a name, a password of at most user.MaxPasswordLen, a
	// token and a return path: a body far past that is not one, and was
	// read whole (10 MB) before anything looked at it.  Past the cap the
	// form reads empty, and the token check below sends the page again.
	r.Body = http.MaxBytesReader(w, r.Body, loginBodyMax)
	// Must be a local path (not "//" / "/\" = a protocol-relative off-site URL),
	// and one a Location can name beside the two cookies a sign-in sets.
	ret := base + "/admin/"
	if asked := r.FormValue("return"); len(asked) <= locationMax && isLocalURL(asked) {
		ret = asked
	}
	// The form's token against its nonce cookie (csrf.go).  Without a
	// match the form is shown again with a fresh nonce: the page had
	// expired, or the POST did not come from it.
	if !h.verifyLoginCSRF(r) {
		http.Redirect(w, r, base+"/admin/login?err=expired&return="+loginReturnParam(ret), http.StatusFound)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	// Per-IP lockout: the app's own brute-force guard (see loginThrottle --
	// the rate-limit zone that used to stand here never fired for clients
	// holding a _bv cookie, which is everyone the protected path lets
	// through).  Checked before touching the user store so a locked address
	// cannot keep burning argon2 time either.
	ip := adminClientIP(r, *h.cfg())
	now := time.Now()
	if d := h.throttle().lockedFor(loginKey(ip), now); d > 0 {
		tooManyLoginAttempts(w, d)
		return
	}

	rejectInvalid := func() {
		// audit best-effort
		if h.UserRepo != nil {
			h.UserRepo.Record(r.Context(), 0, username, "login_failed", "", "")
		}
		t := h.throttle()
		// Whose the failure was, beside the address's count: a successful
		// login takes off the address's count what it had failed for the
		// same account, and nothing else (loginThrottle.forgive).
		t.noteOwn(loginOwnKey(ip, username), now)
		if d := t.note(loginKey(ip), now, t.failLimit, t.failWindow, t.lockFor); d > 0 {
			if h.UserRepo != nil {
				h.UserRepo.Record(r.Context(), 0, username, "login_locked", "", ip)
			}
			tooManyLoginAttempts(w, d)
			return
		}
		dst := base + "/admin/login?err=invalid&return=" + loginReturnParam(ret)
		http.Redirect(w, r, dst, http.StatusFound)
	}

	if username == "" || password == "" || h.UserRepo == nil {
		rejectInvalid()
		return
	}
	u, err := h.UserRepo.GetByUsername(r.Context(), username)
	if err != nil && !errors.Is(err, user.ErrNotFound) {
		// Nothing is known about the name or the password: no failure of
		// whoever is signing in, and no answer about either.
		respondAccountUnread(w, "a sign-in", err)
		return
	}
	if err != nil {
		// Equalize timing: a non-existent username must cost the same as a real
		// one (which runs argon2id below) so response time can't enumerate users.
		if err := user.DummyCheckPassword(password); err != nil {
			passwordCheckBusy(w)
			return
		}
		rejectInvalid()
		return
	}
	if err := user.CheckPassword(u.PasswordHash, password); err != nil {
		if errors.Is(err, user.ErrBusy) {
			// The hashing slots stayed full (user.hashSlots): the password
			// was not checked, so this is neither a failure for the lockout
			// nor an answer about the password.  503 says come back.
			passwordCheckBusy(w)
			return
		}
		rejectInvalid()
		return
	}
	if u.Disabled {
		// Correct password, suspended account.  Same rejection as a wrong
		// password, and checked AFTER the argon2 run: a distinct message or a
		// pre-hash return would confirm the account exists and is suspended.
		rejectInvalid()
		return
	}
	// The stamp the session is issued under (session.go): the one u was read
	// with, beside the hash just checked.  An account from before migration
	// 0056 has none and is given one here -- ahead of the rehash below, whose
	// new hash EnsureSessionStamp would take for a password change.
	stamp, err := h.UserRepo.EnsureSessionStamp(r.Context(), u)
	switch {
	case err == nil:
	case errors.Is(err, db.ErrWritesHeld):
		// Giving one is a write, which a schema update or a compaction that
		// holds the write lock refuses at once.  Said the way a save is told.
		h.respondWritesHeld(w, r)
		return
	case errors.Is(err, user.ErrSessionsEnded), errors.Is(err, user.ErrNotFound):
		// The account changed while its password was being checked: another
		// password, a suspension, a removal.  The form again; the next try
		// reads the account as it is now.
		http.Redirect(w, r, base+"/admin/login?err=expired&return="+loginReturnParam(ret), http.StatusFound)
		return
	default:
		log.Printf("login: the session stamp of user %d: %v", u.ID, err)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "the database did not answer; try again in a moment", http.StatusServiceUnavailable)
		return
	}
	// Transparently upgrade the stored hash if the argon2 cost parameters have
	// been raised since it was written (AUTH-6).  Best-effort: a failure here
	// must not block an otherwise-valid login.
	// Not while a schema update holds the writes: the write would wait out
	// the busy timeout on the way in, and the next sign-in does it anyway.
	// RehashPassword, not SetPassword: the password is the same, so the
	// account's sessions elsewhere stay, and the cookie issued below is good
	// under the stamp u was read with.
	if user.NeedsRehash(u.PasswordHash) && !h.DB.WritesHeld() {
		if err := h.UserRepo.RehashPassword(r.Context(), u.ID, password); err != nil {
			log.Printf("password rehash on login (user %d): %v", u.ID, err)
		}
	}
	// The account's own failures come off the address's count; failures for
	// another account stay (loginThrottle.forgive).
	h.throttle().forgive(loginKey(ip), loginOwnKey(ip, u.Username), now)
	h.UserRepo.TouchLastLogin(r.Context(), u.ID)
	h.UserRepo.Record(r.Context(), u.ID, u.Username, "login", "", "")
	secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	remember := r.FormValue("remember") != ""
	secret := h.adminSecret()
	cookiePath := adminCookiePath(base)
	sc := issueSessionCookie(secret, cookiePath, u.ID, u.Role, secure, remember, stamp)
	http.SetCookie(w, sc)
	// The CSRF token is derived from the session (csrf.go); its cookie
	// carries the value to the page's shim.
	http.SetCookie(w, issueCSRFCookie(csrfTokenFor(secret, sc.Value), cookiePath, secure, remember))
	http.Redirect(w, r, ret, http.StatusFound)
}

// AdminLogout: POST {base}/admin/logout -- end the session.  The route sits
// outside AuthMiddleware (RequireCSRF checks the token against the session
// cookie), so the session is read off the cookie here.  The account is drawn
// a new session stamp (EndSessions), which ends every session the account
// holds, on every device: a stateless cookie cannot be revoked any other
// way, and until 0.1.53 a logout only asked the browser to drop its copy --
// a cookie copied out of it stayed good for the rest of its life.  The
// cookies are cleared on their path and on "/", where they lived until
// 0.1.53, so an upgrade's leftover stops riding to the site.
func (h *Handler) AdminLogout(w http.ResponseWriter, r *http.Request) {
	// A tab closed right after the button is pressed takes the connection
	// with it: the sign-out stands all the same.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if c, err := r.Cookie(sessionCookieName); err == nil && h.UserRepo != nil {
		if pay := verifySessionCookie(h.adminSecret(), c.Value); pay != nil {
			// Only a session the account still holds ends its sessions --
			// the account check of every admin page (sessionAccount).  A
			// cookie whose stamp the row does not hold (its sessions ended
			// already, or it was issued for an account of another database
			// with the same id) ends nothing and leaves no audit row in the
			// account's name; its cookies are cleared all the same.
			if verdict, u := h.sessionAccount(r, pay); verdict == sessionValid && u != nil {
				// Not while a schema update holds the writes: the cookie is
				// cleared either way, and the next sign-out does the rest.
				if h.DB == nil || !h.DB.WritesHeld() {
					if err := h.UserRepo.EndSessions(ctx, pay.UserID); err != nil {
						log.Printf("logout: end the sessions of user %d: %v", pay.UserID, err)
					}
				}
				h.UserRepo.Record(ctx, pay.UserID, u.Username, "logout", "", "")
			}
		}
	}
	secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	paths := []string{adminCookiePath(h.cfg().Server.BasePath)}
	if paths[0] != "/" {
		paths = append(paths, "/")
	}
	for _, p := range paths {
		http.SetCookie(w, clearSessionCookie(p, secure))
		http.SetCookie(w, clearCSRFCookie(p, secure))
	}
	http.Redirect(w, r, h.cfg().Server.BasePath+"/admin/login", http.StatusFound)
}

// docs are consolidated at unmask.sh/docs/, so the in-admin docs handler
// (AdminDocs) is removed.  The router (main.go) 302-redirects /admin/docs/
// to https://unmask.sh/docs/.

// AdminSiteList: GET {base}/admin/stats/ — the statistics page, for the site
// the picker names.  With ?list=1 it is the list of the sites that were seen.
func (h *Handler) AdminSiteList(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("list") != "1" {
		h.renderStats(w, r)
		return
	}
	rng := r.URL.Query().Get("range")
	switch rng {
	case "1h", "3h", "6h", "12h", "7d", "30d":
		// valid
	default:
		rng = "24h"
	}
	hours := dashboard.RangeHours(rng)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	sites, err := dashboard.Sites(ctx, h.DB, hours)
	if err != nil {
		log.Printf("sites: %v", err)
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	loc := resolveLocation(r)
	dashboard.ApplyDisplayLoc(sites, loc)
	now := time.Now()
	// The listed sites, for the ghost tag on a card whose host is not a
	// defined site.
	siteNames := make([]string, 0, len(sites))
	for _, st := range sites {
		siteNames = append(siteNames, st.Site)
	}
	rangeStart := now.Add(-time.Duration(hours) * time.Hour)
	data := map[string]any{
		"Lang":       i18n.Resolve(r),
		"TZ":         resolveTZ(r),
		"Range":      rng,
		"RangeName":  crawlersCSVLink{Range: rng}.name(i18n.Resolve(r)),
		"GhostSites": h.ghostSiteSet(siteNames),
		// RangeStartTS = epoch sec UTC.  Emit in the template as <time class="js-datetime"
		// data-ts="...">; JS reformats in the browser TZ.
		"RangeStartTS":       rangeStart.Unix(),
		"RangeStartFallback": rangeStart.In(loc).Format("2006-01-02 15:04 MST"),
		"Sites":              sites,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "site_list.html", data); err != nil {
		log.Printf("site list render: %v", err)
	}
}

// AdminStats: GET {base}/admin/stats/{site}/ — the per-site stats page (the
// charts / per-card breakdowns).  Named for its route: the "dashboard" it was
// called before is the landing overview (AdminTopOverview, /admin/), a
// different page — the mismatch caused repeated confusion.
func (h *Handler) AdminStats(w http.ResponseWriter, r *http.Request) {
	if _, ok := pickSite(r); !ok {
		http.Error(w, "invalid site id", http.StatusBadRequest)
		return
	}
	h.renderStats(w, r)
}

// dashboardHosts resolves the stats-dashboard host filter, collapsing a
// non-narrowing selection to nil. The shared host_picker often holds "all
// hosts" as the explicit full list — on a single-host install, that one host —
// which filters nothing. The aggregate fast paths have no host dimension and
// engage only when hosts is empty, so a non-narrowing selection must collapse
// or the default view always falls back to the slow raw scan.
func (h *Handler) dashboardHosts(r *http.Request) []string {
	hosts := resolveHostFilter(r)
	if len(hosts) == 0 {
		return nil
	}
	all, err := events.DistinctHosts(r.Context(), h.DB)
	if err != nil || len(all) == 0 {
		return hosts
	}
	// A disabled host is not in the picker: every host that is there is a pick
	// of all of them, whether its events are still in the log or not.
	disabled := map[string]bool{}
	for _, d := range h.cfg().Hosts.Disabled {
		disabled[d] = true
	}
	sel := make(map[string]bool, len(hosts))
	for _, x := range hosts {
		sel[x] = true
	}
	for _, x := range all {
		if !disabled[x] && !sel[x] {
			return hosts // a known host is unselected → genuine narrowing
		}
	}
	return nil // every enabled host with events is selected → not a real filter
}

// funnelQueryTimeout is the funnel card's own budget inside the page's
// overall deadline.  A variable so a test can make the card fail at once.
var funnelQueryTimeout = 5 * time.Second

// renderStats renders the statistics page, for AdminStats
// (/admin/stats/{site}/) and AdminSiteList (/admin/stats/) alike: it is scoped
// by the shared site_picker (single-select), not by the legacy path segment.
func (h *Handler) renderStats(w http.ResponseWriter, r *http.Request) {
	site := resolveSiteFilter(r) // cookie / ?site=; "" = all sites
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		log.Printf("dashboard tmpl load: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}

	rng := r.URL.Query().Get("range")
	switch rng {
	case "1h", "3h", "6h", "12h", "7d", "30d", "90d", "180d", "365d", "all", "custom":
		// valid
	default:
		rng = "24h"
	}
	hours := dashboard.RangeHours(rng) // "all"/"custom" resolve via the ctx window below
	nowTime := time.Now()
	// How far back this page can honestly look is the SHORTER of its two
	// sources.  The summary figures and the per-day series come from the hourly
	// aggregate, pruned on a fixed window that deliberately does not follow
	// events_retention_days; the funnel / country / flag cards come from raw
	// events, which does.  Gating the picker on raw age alone offered ranges
	// the aggregates could not fill: on an install keeping 90 days of events,
	// "90d" appeared and the totals under it were a month of data wearing a
	// quarter's label, with nothing on screen to say so.
	//
	// Timestamps run the other way from history: the LATER of the two oldest
	// marks is the SHORTER reach.  Either source missing entirely means the
	// page cannot fill a long window at all, so it offers none.
	oldestEventTS, oldestEventErr := dashboard.OldestEventTS(r.Context(), h.DB)
	oldestAggTS, _ := dashboard.OldestAggregateTS(r.Context(), h.DB)
	oldestTS := int64(0)
	if oldestEventTS > 0 && oldestAggTS > 0 {
		oldestTS = oldestEventTS
		if oldestAggTS > oldestTS {
			oldestTS = oldestAggTS
		}
	}
	// custom range: from/to are operator-TZ calendar dates (YYYY-MM-DD), resolved
	// to a UTC [00:00 from, 23:59:59 to] window.  "all" spans [the bound above,
	// now] -- the oldest point both sources reach, not the oldest event.
	// An invalid custom range KEEPS rng="custom" (so the picker still renders,
	// pre-filled) but leaves the window unset, so the queries fall back to the 24h
	// span until the operator picks valid dates.
	var customFromTS, customToTS int64
	customValid := false
	switch rng {
	case "custom":
		customFromTS, customToTS = parseCustomRange(r.URL.Query().Get("from"), r.URL.Query().Get("to"), resolveLocation(r))
		customValid = customFromTS > 0 && customToTS > customFromTS
	case "all":
		customFromTS, customToTS = oldestTS, nowTime.Unix()
		customValid = oldestTS > 0 && customToTS > customFromTS
	}
	win := dashboard.WindowFromRange(rng, nowTime, customFromTS, customToTS)
	// Range-bar presets, widened to the data actually on hand: the long presets
	// only appear once BOTH sources have enough history behind them, and "all"
	// once there's more than the 30d default.  With the aggregate window fixed
	// well under a quarter, that means 90d and beyond stay hidden until the
	// aggregates themselves reach back that far -- the page does not offer a
	// span it would have to pad.  See DataMinDate for the calendar bound.
	// The sub-day presets are unconditional like 24h: their use is "since I
	// changed that rule ten minutes ago", which every install has data for.
	rangePresets := []string{"1h", "3h", "6h", "12h", "24h", "7d", "30d"}
	if oldestTS > 0 {
		availDays := (nowTime.Unix() - oldestTS) / 86400
		if availDays > 30 {
			rangePresets = append(rangePresets, "90d")
		}
		if availDays > 90 {
			rangePresets = append(rangePresets, "180d")
		}
		if availDays > 180 {
			rangePresets = append(rangePresets, "365d")
		}
		if availDays > 30 {
			rangePresets = append(rangePresets, "all")
		}
	}

	// host filter (global scope of the shared host_picker; sourced from
	// cookie / ?host=).  Passed to every dashboard query (unmask_event-based
	// queries narrow with host IN(...); cookie traversal / 30-day trend (1)
	// are based on cookie_minute which has no host column, so they don't apply).
	// dashboardHosts collapses a non-narrowing "all hosts" selection to nil so
	// the aggregate fast paths still engage.
	hosts := h.dashboardHosts(r)

	// Overall dashboard timeout (each query carries its own shorter ctx deadline).
	ctx, cancel := context.WithTimeout(r.Context(), statsOverallTimeout)
	defer cancel()
	// A custom range overrides the trailing-`hours` window every dashboard query
	// would otherwise compute from now.  Presets leave ctx unset so the queries
	// fall back to their `hours` arg and behave exactly as before.  The re-bind
	// table's read is the events package's, which has a window key of its own.
	if (rng == "custom" || rng == "all") && customValid {
		ctx = dashboard.WithWindow(ctx, win)
		ctx = events.WithHuntWindow(ctx, win.Start, win.End)
	}

	// Helper to compose a per-query timeout.  Assigns heavy queries (e.g. the
	// 30-day aggregate) their own ctx so an upstream slow query doesn't cascade.
	queryCtx := func(d time.Duration) (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, d)
	}

	// Collect verdict names judged "action=bot or suspect" by the settings.
	// Used by the SQL stealth count + classify bot judgment.
	botVerdicts := dashboard.BotVerdictNames(h.cfg().Nginx)

	// Reverse map: verdict name -> action ("bot" / "suspect" / "ok").  Used by
	// the template for badge judgment.  Combines preset rules + Extra rules.
	// Intentionally has no prefix "bot_*" judgment or compat alias (the
	// settings.Action enum is the source of truth).
	verdictAction := map[string]string{}
	for _, g := range nginxconf.JA4VerdictGroups {
		for _, rule := range g.Rules {
			verdictAction[rule.Verdict] = rule.Action
		}
	}
	for _, p := range h.cfg().Nginx.JA4Verdicts.Extra {
		verdictAction[p.Verdict] = p.Action
	}

	// Operator cookie TZ -> *time.Location for the day-bucketed queries.
	// Storage is UTC; day boundaries (and only those) are converted here so
	// the chart's labels follow the operator.
	loc := resolveLocation(r)

	// Each dashboard card is an independent read query.  Previously executed
	// sequentially, so the whole page latency was queries x per-query latency,
	// degrading linearly as the event table grew.  Run them in parallel using
	// WAL + conn pool.  A semaphore caps concurrency at 6, leaving conn pool
	// headroom (max 8) for challenge writes.
	// The cards' results: written only through run, under cardMu, and read
	// from a copy taken after the wait (statsCards).
	var res statsCards
	qStart := time.Now()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	var cardMu sync.Mutex
	var failedCards []string
	markFailed := func(name string) {
		cardMu.Lock()
		failedCards = append(failedCards, name)
		cardMu.Unlock()
	}
	// run runs one card on its own goroutine.  fn returns what the card
	// found as a commit, which run applies to res under cardMu: the only
	// way a result gets in, so none is written while the page reads.
	run := func(name string, fn func() (func(*statsCards), error)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A panic in a card query (bad DB row, nil deref) would otherwise
			// crash the whole daemon -- net/http does not recover goroutines the
			// handler spawns.  Recover so one bad card can't take the site down,
			// and mark it failed (= the dashboard shows a "data incomplete"
			// banner instead of a silently-empty card the operator reads as 0).
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("stats card %s PANIC: %v", name, rec)
					markFailed(name)
				}
			}()
			sem <- struct{}{}
			defer func() { <-sem }()
			if statsCardHook != nil {
				statsCardHook(name)
			}
			t0 := time.Now()
			commit, err := fn()
			if commit != nil {
				cardMu.Lock()
				commit(&res)
				cardMu.Unlock()
			}
			if err != nil {
				// The client has gone -- a reload, a navigation, a closed tab
				// -- so the response is discarded and a card cut off by that
				// is the browser's doing, not the query's.  The five 30-day
				// cards queue last and were what this used to flag (every
				// stats-card failure seen on a production install over three
				// days was one of them, all "context canceled", 2026-09-10).
				if r.Context().Err() != nil {
					return
				}
				log.Printf("stats card %s failed: %v", name, err)
				markFailed(name)
			}
			if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
				log.Printf("stats card %s: %v elapsed", name, elapsed)
			}
		}()
	}
	siteDeclared := site != "" && h.cfg().Sites.DefinedSet()[site]
	run("funnel", func() (func(*statsCards), error) {
		fctx, fcancel := queryCtx(funnelQueryTimeout)
		defer fcancel()
		rows, e := dashboard.Funnel(fctx, h.DB, site, hosts, hours, botVerdicts, h.VerdictRegistry(), siteDeclared)
		return func(c *statsCards) { c.funnel, c.funnelErr = rows, e }, e
	})
	run("CookieStatus", func() (func(*statsCards), error) {
		v, e := dashboard.CookieStatus(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.cookieRows = v }, e
	})
	// Pre-gate the rate-limit cards on the aggregate's serve-rl count.  On
	// any operator install where rate_limit is rare (= the common case),
	// this skips four 80k-row raw scans worth of dashboard latency per page
	// load.  When the aggregate isn't ready or the page is site/host
	// filtered, HasRateLimited conservatively returns true so the raw cards
	// still render.
	hasRL, _ := dashboard.HasRateLimited(ctx, h.DB, site, hosts, hours)
	if hasRL {
		// One card, one pass: RateLimitAll scans the rl=1 serve window once and
		// aggregates all four breakdowns, instead of four cards each re-scanning
		// it (4x the I/O + page-cache contention on a large cold DB).
		run("RateLimitAll", func() (func(*statsCards), error) {
			sum, ips, paths, queries, e := dashboard.RateLimitAll(ctx, h.DB, site, hosts, hours, 30, 30, 5)
			return func(c *statsCards) { c.rlSummary, c.rlIPs, c.rlPaths, c.rlPathQueries = sum, ips, paths, queries }, e
		})
	}
	run("FlagsDistribution", func() (func(*statsCards), error) {
		v, e := dashboard.FlagsDistribution(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.flagsRows = v }, e
	})
	run("VerdictDistribution", func() (func(*statsCards), error) {
		v, e := dashboard.VerdictDistribution(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.verdictDist = v }, e
	})
	run("CaptchaForceBreakdown", func() (func(*statsCards), error) {
		v, e := dashboard.CaptchaForceBreakdown(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.hitRows = v }, e
	})
	run("CaptchaForceRules", func() (func(*statsCards), error) {
		v, e := dashboard.CaptchaForceRules(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.hitRules = v }, e
	})
	run("ReloadLoops", func() (func(*statsCards), error) {
		v, e := dashboard.ReloadLoops(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.loopRows = v }, e
	})
	run("VerifyNGRanking", func() (func(*statsCards), error) {
		v, e := dashboard.VerifyNGRanking(ctx, h.DB, site, hosts, hours, 30)
		return func(c *statsCards) { c.verifyNG = v }, e
	})
	run("CookieSetFails", func() (func(*statsCards), error) {
		v, e := dashboard.CookieSetFails(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.cookieFails = v }, e
	})
	run("StealthPassed", func() (func(*statsCards), error) {
		v, e := dashboard.StealthPassed(ctx, h.DB, site, hosts, hours, botVerdicts)
		return func(c *statsCards) { c.stealth = v }, e
	})
	run("JSErrors", func() (func(*statsCards), error) {
		v, e := dashboard.JSErrors(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.jsErrs = v }, e
	})
	run("JSForeignErrors", func() (func(*statsCards), error) {
		v, e := dashboard.JSForeignErrors(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.jsForeign = v }, e
	})
	run("JSForeignErrorCount", func() (func(*statsCards), error) {
		v, e := dashboard.JSForeignErrorCount(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.jsForeignCount = v }, e
	})
	run("CaptchaPassVerdicts", func() (func(*statsCards), error) {
		v, e := dashboard.CaptchaPassVerdictCounts(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.cpVerdictCounts = v }, e
	})
	run("CaptchaPassForceReasons", func() (func(*statsCards), error) {
		v, e := dashboard.CaptchaPassForceReasonCounts(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.cpForceReasonCounts = v }, e
	})
	run("CaptchaFailForceReasons", func() (func(*statsCards), error) {
		v, e := dashboard.CaptchaFailForceReasonCounts(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.cpFailForceReasonCounts = v }, e
	})
	run("CaptchaPassTopIPs", func() (func(*statsCards), error) {
		v, e := dashboard.CaptchaPassTopIPs(ctx, h.DB, site, hosts, hours, 30)
		return func(c *statsCards) { c.cpTopIPs = v }, e
	})
	run("CaptchaPassRecent", func() (func(*statsCards), error) {
		v, e := dashboard.CaptchaPassRecent(ctx, h.DB, site, hosts, hours, 10)
		return func(c *statsCards) { c.cpRecent = v }, e
	})
	run("CaptchaReuse", func() (func(*statsCards), error) {
		v, e := dashboard.CookieReuseTopIPs(ctx, h.DB, site, "captcha", hosts, hours, 30)
		return func(c *statsCards) { c.cpReuse = v }, e
	})
	// Lineage travel: one solve, and how many addresses it has been carried
	// to.  Sits with the reuse rankings because it is the same question along
	// the other axis -- they are read together or not at all.  30 rows to
	// match the rankings beside it: ten shown, the rest behind "show more".
	run("RebindLineages", func() (func(*statsCards), error) {
		v, e := events.RankByRebindLineage(ctx, h.DB, hours*60, 30, site, hosts)
		return func(c *statsCards) { c.rebindLineages = v }, e
	})
	// The two kinds the reuse cap counts carry its hits beside the judged
	// count (the CAPTCHA kind is exempt from the cap).
	run("RebindReuse", func() (func(*statsCards), error) {
		v, e := dashboard.CookieReuseTopIPs(ctx, h.DB, site, "rebind", hosts, hours, 30)
		if e == nil {
			e = dashboard.FillReuseCapHits(ctx, h.DB, site, hosts, hours, v)
		}
		return func(c *statsCards) { c.rebindReuse = v }, e
	})
	run("PowReuse", func() (func(*statsCards), error) {
		v, e := dashboard.CookieReuseTopIPs(ctx, h.DB, site, "pow", hosts, hours, 30)
		if e == nil {
			e = dashboard.FillReuseCapHits(ctx, h.DB, site, hosts, hours, v)
		}
		return func(c *statsCards) { c.powReuse = v }, e
	})
	// The passes behind the reuse: how many distinct cookies each address
	// presented in a day, and the busiest hour one of them had -- the figures
	// a per-cookie limit is read against (unmask_pass_ip_day).  Two orders of
	// the same rows: by cookies, and by that peak.
	run("PassCookies", func() (func(*statsCards), error) {
		v, e := dashboard.PassIPTop(ctx, h.DB, site, hosts, hours, 30, false)
		return func(c *statsCards) { c.passCookies = v }, e
	})
	run("PassPeaks", func() (func(*statsCards), error) {
		v, e := dashboard.PassIPTop(ctx, h.DB, site, hosts, hours, 30, true)
		return func(c *statsCards) { c.passPeaks = v }, e
	})
	run("AITrafficBreakdown", func() (func(*statsCards), error) {
		v, e := dashboard.AITrafficBreakdown(ctx, h.DB, site, hosts, hours)
		return func(c *statsCards) { c.aiTraffic = v }, e
	})
	// All-traffic view (= access-log pipeline, includes rescued/bypassed
	// crawlers).  It follows the site picker like the "served" view beside
	// it: with a site picked the categories are summed from that site's
	// rows of the per-site crawler table, with none they are the
	// install-wide per-minute counters, as before (aiTrafficSummary).
	// aiTrafficSummary and aiTrafficDrilldown log their query's error and
	// yield nothing: named here, so that the card joins the FailedCards banner
	// like every other one on this dashboard.  No drill-down can also mean that
	// no crawler came, so that one is told by the deadline alone.
	run("AITrafficAll", func() (func(*statsCards), error) {
		v := aiTrafficSummary(ctx, h, hours*60, site)
		if v == nil {
			return nil, errors.New("the crawler counters could not be read")
		}
		return func(c *statsCards) { c.aiTrafficAll = v }, nil
	})
	// Per-crawler drill-down for the "all" tab's popover (= same window and
	// site as AITrafficAll, resolved category -> individual crawler), and
	// whether that window reaches back to before the counters were kept per
	// site, to requests a site's figures leave out (the card's note).
	run("AITrafficDetail", func() (func(*statsCards), error) {
		v := aiTrafficDrilldown(ctx, h, hours*60, site)
		pre := aiTrafficPreSplit(ctx, h, hours*60, site)
		return func(c *statsCards) { c.aiTrafficDetail, c.aiTrafficPreSplit = v, pre }, ctx.Err()
	})
	// 30-day trend chart 1: aggregate all nginx requests from unmask_cookie_minute
	// into a stacked bar by how each passed, or did not (dashboard.KindWhitePass
	// and the ones after it; only available when the nginx access_log includes
	// the rendered conf).
	run("DailyPassByDay", func() (func(*statsCards), error) {
		dctx, dcancel := queryCtx(15 * time.Second)
		defer dcancel()
		v0, v1, e := dashboard.DailyPassByDay(dctx, h.DB, site, hosts, 30, loc)
		return func(c *statsCards) { c.dailyKind, c.dailyTotal = v0, v1 }, e
	})
	// The two serve cards read the hourly rollup once a pass has completed
	// and scan 30 days of unmask_event until then.  On a table past the raw
	// scan's ceiling that scan cannot finish inside the card's budget -- it
	// ran to the deadline and then said nothing (a large install, 2026-09-10) -- so
	// past it the cards say "aggregating" at once and the scan is not
	// attempted.  Only the default view: a site or host filter never had a
	// rollup path, and its scan is what it always was.
	aggregating := false
	if site == "" && len(hosts) == 0 {
		if hopeless, n := dashboard.RawScanHopeless(ctx, h.DB); hopeless {
			aggregating = true
			log.Printf("stats: hourly aggregate not ready and unmask_event holds ~%d rows (ceiling %d): the 30-day serve cards show 'aggregating' instead of a raw scan", n, dashboard.RawScanCeiling)
		}
	}
	// 30-day trend chart 2 (legacy): phase='serve' stacked-bar by classify.IsBot.
	// High cardinality (tens of thousands of distinct UA x verdict x IP).
	// Separate ctx with a longer deadline.
	if !aggregating {
		run("DailyServeByKind", func() (func(*statsCards), error) {
			dskCtx, dskCancel := queryCtx(15 * time.Second)
			defer dskCancel()
			v0, v1, e := dashboard.DailyServeByKind(dskCtx, h.DB, site, hosts, 30, botVerdicts, loc)
			return func(c *statsCards) { c.dailyServeKind, c.dailyServeTotal = v0, v1 }, e
		})
		run("CountriesByServe", func() (func(*statsCards), error) {
			v, e := dashboard.CountriesByServe(ctx, h.DB, h.IPGeo, site, hosts, 30, 15)
			return func(c *statsCards) { c.countries = v }, e
		})
		// 30-day trend chart 3: the bot requests unmask stopped, per day, by
		// the landing page's definition (challenges fired − PoW/CAPTCHA
		// answers − unruled abandons).  The event-side terms come from here;
		// the access log's per-day not-pass count (DailyPassByDay) is the
		// "fired" ruler when the log feed is on, the serves when it is not --
		// combined below, once both have answered.  Same gate as the other
		// serve cards: a raw scan past the ceiling is not attempted.
		run("DailyBlockedByDay", func() (func(*statsCards), error) {
			dbCtx, dbCancel := queryCtx(15 * time.Second)
			defer dbCancel()
			v0, e := dashboard.DailyBlockedByDay(dbCtx, h.DB, site, hosts, 30, loc)
			return func(c *statsCards) { c.dailyBlocked = v0 }, e
		})
	}
	// 30-day country breakdown of ALL requests (= same source as DailyPassByDay,
	// rolled up with a country dimension).  Empty when nginxlog or ipgeo is off.
	run("DailyPassByCountry", func() (func(*statsCards), error) {
		dcctx, dccancel := queryCtx(15 * time.Second)
		defer dccancel()
		v0, e := dashboard.DailyPassByCountry(dcctx, h.DB, site, 30, loc)
		return func(c *statsCards) { c.dailyCountry = v0 }, e
	})
	// Per-day unique-IP estimate over the same 30-day window (= HLL merge of
	// unmask_traffic_hll(kind='ip')).  Empty when nginxlog is off.
	run("DailyUniqueIPs", func() (func(*statsCards), error) {
		dunCtx, dunCancel := queryCtx(15 * time.Second)
		defer dunCancel()
		v0, e := dashboard.DailyUniqueIPs(dunCtx, h.DB, site, 30, loc)
		return func(c *statsCards) { c.dailyUniq = v0 }, e
	})
	// Race wg.Wait against the overall deadline so a slow card (e.g. one of
	// the 30-day raw scans on a big operator DB) doesn't pin the whole
	// handler.  pure-Go sqlite (= glebarez/sqlite/modernc) doesn't respect
	// context cancel, so the underlying scan keeps going as an orphan
	// goroutine until it finishes -- but the handler returns now with the
	// cards that came back in time, same shape as a per-query timeout would
	// have produced.
	waitDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-ctx.Done():
		log.Printf("dashboard: overall deadline reached, rendering partial (site=%s hosts=%v range=%s)", LogSafe(site), LogSafeAll(hosts), LogSafe(rng))
	}
	// What the cards have returned by now, copied under the lock they
	// write under.  A card still running past the deadline commits to res
	// after this; the page below reads the copy and never res again.
	cardMu.Lock()
	snap := res
	cardMu.Unlock()
	funnel, funnelErr := snap.funnel, snap.funnelErr
	cookieRows := snap.cookieRows
	rlSummary, rlIPs, rlPaths, rlPathQueries := snap.rlSummary, snap.rlIPs, snap.rlPaths, snap.rlPathQueries
	flagsRows, verdictDist := snap.flagsRows, snap.verdictDist
	hitRows, hitRules := snap.hitRows, snap.hitRules
	loopRows, verifyNG, cookieFails, stealth := snap.loopRows, snap.verifyNG, snap.cookieFails, snap.stealth
	jsErrs, jsForeign, jsForeignCount := snap.jsErrs, snap.jsForeign, snap.jsForeignCount
	cpVerdictCounts, cpForceReasonCounts, cpFailForceReasonCounts := snap.cpVerdictCounts, snap.cpForceReasonCounts, snap.cpFailForceReasonCounts
	cpTopIPs, cpRecent, cpReuse := snap.cpTopIPs, snap.cpRecent, snap.cpReuse
	powReuse, rebindReuse, rebindLineages := snap.powReuse, snap.rebindReuse, snap.rebindLineages
	passCookies, passPeaks := snap.passCookies, snap.passPeaks
	if sameAddressOrder(passCookies, passPeaks) {
		passPeaks = nil // the same rows in the same order say nothing twice
	}
	aiTraffic, aiTrafficAll, aiTrafficDetail := snap.aiTraffic, snap.aiTrafficAll, snap.aiTrafficDetail
	aiTrafficPreSplit := snap.aiTrafficPreSplit
	dailyKind, dailyTotal := snap.dailyKind, snap.dailyTotal
	dailyServeKind, dailyServeTotal, dailyBlocked := snap.dailyServeKind, snap.dailyServeTotal, snap.dailyBlocked
	countries, dailyCountry, dailyUniq := snap.countries, snap.dailyCountry, snap.dailyUniq
	// Nobody to render for: the request was abandoned while the cards ran.
	// One line, with how long the page had taken by then -- the number that
	// says whether it was the operator's patience or the page.
	if r.Context().Err() != nil {
		log.Printf("stats page: the client went away after %v (site=%s hosts=%v range=%s); nothing rendered",
			time.Since(qStart).Round(time.Millisecond), LogSafe(site), LogSafeAll(hosts), LogSafe(rng))
		return
	}
	// Cards that errored (or panicked) -- surfaced as a "data incomplete" banner
	// so an operator doesn't read a silently-empty card as a real zero.  Copied
	// under the lock since a timed-out card's goroutine may still be appending.
	cardMu.Lock()
	failedCardList := append([]string(nil), failedCards...)
	cardMu.Unlock()
	// By name, for the cards that render a figure: a failed one shows a dash
	// and says so in place, instead of a zero and an empty-state hint that
	// sends the operator to check their nginx include.
	failedSet := map[string]bool{}
	for _, c := range failedCardList {
		failedSet[c] = true
	}
	if qElapsed := time.Since(qStart); qElapsed > 800*time.Millisecond {
		log.Printf("stats queries: %v elapsed (site=%s hosts=%v range=%s aggReady=%v)",
			qElapsed, LogSafe(site), LogSafeAll(hosts), LogSafe(rng), dashboard.HourlyAggReady())
	}

	// LastSeen / Date cells on every row carry the SQL driver's UTC datetime
	// text by default.  Reformat them in the operator's TZ before render --
	// the data-ts attribute is the source of truth, the string is just the
	// readable cell.  Cheap (= a few hundred rows total) and only touches
	// fields the helper recognises (= LastSeen/LastSeenTS, Date/DateTS).
	dashboard.ApplyDisplayLoc(cookieRows, loc)
	dashboard.ApplyDisplayLoc(rlIPs, loc)
	dashboard.ApplyDisplayLoc(rlPaths, loc)
	dashboard.ApplyDisplayLoc(flagsRows, loc)
	dashboard.ApplyDisplayLoc(verdictDist, loc)
	dashboard.ApplyDisplayLoc(hitRows, loc)
	dashboard.ApplyDisplayLoc(loopRows, loc)
	dashboard.ApplyDisplayLoc(verifyNG, loc)
	dashboard.ApplyDisplayLoc(cookieFails, loc)
	dashboard.ApplyDisplayLoc(stealth, loc)
	dashboard.ApplyDisplayLoc(jsErrs, loc)
	dashboard.ApplyDisplayLoc(jsForeign, loc)
	dashboard.ApplyDisplayLoc(dailyKind, loc)
	dashboard.ApplyDisplayLoc(dailyTotal, loc)
	dashboard.ApplyDisplayLoc(dailyServeKind, loc)
	dashboard.ApplyDisplayLoc(dailyServeTotal, loc)
	dashboard.ApplyDisplayLoc(countries, loc)
	dashboard.ApplyDisplayLoc(dailyCountry, loc)
	dashboard.ApplyDisplayLoc(dailyUniq, loc)

	// The funnel is the centerpiece, but a funnel that could not be read is
	// still one card of twenty-odd: it is named in the "could not load"
	// banner like any other and the page renders around it.  This used to be
	// a 500 for the whole page, which on a large install meant the stats page
	// was gone exactly when the operator wanted it -- the funnel's raw 24h
	// scan (every load after a restart until the hourly rollup is ready, and
	// every site- or host-filtered view) cannot finish inside its budget
	// there, while the other cards had come back fine.  Rows that came back
	// with the error are shown: a table short of a row, and named as such.
	if funnelErr != nil {
		log.Printf("funnel: %v", funnelErr)
	}
	rlPathQueriesJSON, _ := json.Marshal(rlPathQueries)
	countriesJSON, _ := json.Marshal(countries)

	// All IP-display cards use a unified "flag + IP + popover" layout (same as
	// bans / hunt).  Attach the IP-geo-looked-up country code to each row.
	// Duplicate lookups for the same IP are avoided via cache.  The reader is
	// asked whether or not a database is loaded: a local address is
	// ipgeo.Local either way, a public one "" without a database (the
	// template falls back to the "??" flag).
	ccCache := map[string]string{}
	lookupCC := func(ip string) string {
		if ip == "" || h.IPGeo == nil {
			return ""
		}
		if cc, ok := ccCache[ip]; ok {
			return cc
		}
		cc := h.IPGeo.LookupInfo(ip).Country
		ccCache[ip] = cc
		return cc
	}
	for i := range rlIPs {
		rlIPs[i].CountryCode = lookupCC(rlIPs[i].IP)
	}
	for i := range loopRows {
		loopRows[i].CountryCode = lookupCC(loopRows[i].IP)
	}
	for i := range verifyNG {
		verifyNG[i].CountryCode = lookupCC(verifyNG[i].IP)
	}
	for i := range cookieFails {
		cookieFails[i].CountryCode = lookupCC(cookieFails[i].IP)
	}
	for i := range stealth {
		stealth[i].CountryCode = lookupCC(stealth[i].IP)
	}
	for i := range jsErrs {
		jsErrs[i].CountryCode = lookupCC(jsErrs[i].IP)
	}
	for i := range jsForeign {
		jsForeign[i].CountryCode = lookupCC(jsForeign[i].IP)
	}

	// CAPTCHA pass report: classify each pass's JA4 verdict as bot vs ok via the
	// same verdict->action map the funnel uses (bot / suspect => "bot"), roll the
	// per-verdict counts into the KPI, and tag the detail rows for highlighting.
	isBotVerdict := func(v string) bool {
		a := verdictAction[v]
		return a == "bot" || a == "suspect"
	}
	var cpTotal, cpBot int
	for v, n := range cpVerdictCounts {
		cpTotal += n
		if isBotVerdict(v) {
			cpBot += n
		}
	}
	for i := range cpTopIPs {
		cpTopIPs[i].IsBot = isBotVerdict(cpTopIPs[i].Verdict)
		cpTopIPs[i].CountryCode = lookupCC(cpTopIPs[i].IP)
	}
	for i := range cpRecent {
		cpRecent[i].IsBot = isBotVerdict(cpRecent[i].Verdict)
		cpRecent[i].RuleNote = h.forceEntryNote(i18n.Lang(i18n.Resolve(r)), cpRecent[i].ForceReason, cpRecent[i].Rule)
		cpRecent[i].CountryCode = lookupCC(cpRecent[i].IP)
	}
	// Which axis raised each solved CAPTCHA (force_reason breakdown), most-passed
	// first -- a bot-facing axis (header / asn / geo / honeypot / banned) topping
	// the list is where CAPTCHA-solving is concentrated.
	type cpReasonRow struct {
		Reason string
		Count  int
	}
	cpByReason := make([]cpReasonRow, 0, len(cpForceReasonCounts))
	for r, n := range cpForceReasonCounts {
		cpByReason = append(cpByReason, cpReasonRow{Reason: r, Count: n})
	}
	sort.Slice(cpByReason, func(i, j int) bool {
		if cpByReason[i].Count != cpByReason[j].Count {
			return cpByReason[i].Count > cpByReason[j].Count
		}
		return cpByReason[i].Reason < cpByReason[j].Reason
	})
	// Fail-side twin (verify_ng by axis), same shape + ordering.
	cpFailByReason := make([]cpReasonRow, 0, len(cpFailForceReasonCounts))
	for r, n := range cpFailForceReasonCounts {
		cpFailByReason = append(cpFailByReason, cpReasonRow{Reason: r, Count: n})
	}
	sort.Slice(cpFailByReason, func(i, j int) bool {
		if cpFailByReason[i].Count != cpFailByReason[j].Count {
			return cpFailByReason[i].Count > cpFailByReason[j].Count
		}
		return cpFailByReason[i].Reason < cpFailByReason[j].Reason
	})
	captchaReport := struct {
		Total, Bot, Ok int
		TopIPs         []dashboard.CaptchaPassIPRow
		Recent         []dashboard.CaptchaPassRow
		ByReason       []cpReasonRow
	}{Total: cpTotal, Bot: cpBot, Ok: cpTotal - cpBot, TopIPs: cpTopIPs, Recent: cpRecent, ByReason: cpByReason}

	// Cookie reuse rankings: the reuse table holds the JA4 STRING (not a verdict
	// name), so classify each JA4 -> verdict action via matchJA4 (the
	// resolver behind every recorded verdict name), tagging bot/suspect rows for
	// highlight.  Both kinds get the identical treatment.
	reuseNginxCfg := h.cfg().Nginx
	for _, rows := range [][]dashboard.CookieReuseRow{cpReuse, powReuse, rebindReuse, passCookies, passPeaks} {
		for i := range rows {
			verdict, action := matchJA4(rows[i].JA4, reuseNginxCfg)
			rows[i].Verdict = verdict
			rows[i].IsBot = action == "bot" || action == "suspect"
			rows[i].CountryCode = lookupCC(rows[i].IP)
		}
	}

	type kindPt struct {
		Date string `json:"date"`
		Kind int    `json:"kind"`
		Req  int    `json:"req"`
	}
	kindPts := make([]kindPt, 0, len(dailyKind))
	var sumWhite, sumCaptcha, sumPow, sumNot, sumParts int
	for _, b := range dailyKind {
		kindPts = append(kindPts, kindPt{b.Date, b.Kind, b.Req})
		switch b.Kind {
		case dashboard.KindWhitePass:
			sumWhite += b.Req
		case dashboard.KindCaptchaPass:
			sumCaptcha += b.Req
		case dashboard.KindPoWPass:
			sumPow += b.Req
		case dashboard.KindNotPass:
			sumNot += b.Req
		case dashboard.KindPartRefused:
			sumParts += b.Req
		}
	}
	sumTotal := sumWhite + sumCaptcha + sumPow + sumNot + sumParts
	dailyKindJSON, _ := json.Marshal(kindPts)
	// Chart 3: blocked per day.  The access log's not-pass count is "fired"
	// when the feed is on (the hero's ruler: a deny page serves no challenge
	// and writes no serve event); the serves stand in when it is not.
	notPassByDay := map[string]int{}
	for _, b := range dailyKind {
		if b.Kind == dashboard.KindNotPass {
			notPassByDay[b.Date] += b.Req
		}
	}
	// With hosts picked they stand in as well: the log's count is every
	// host's, the answers below it are the picked hosts' alone.
	blockedFromLog := len(dailyKind) > 0 && len(hosts) == 0
	// And on a day the log has nothing for, before the feed was set up or
	// while it did not arrive: no request is no count of 0 challenges fired.
	loggedDay := map[string]bool{}
	for _, day := range dailyTotal {
		loggedDay[day.Date] = day.Req > 0
	}
	blockedEventDays := 0 // the days counted from the serves for that
	type blockedRow struct {
		Date     string
		Fired    int
		Answered int
		Abandon  int
		Blocked  int
	}
	blockedRows := make([]blockedRow, 0, len(dailyBlocked))
	blockedPts := make([]kindPt, 0, len(dailyBlocked))
	blockedSum := 0
	for _, day := range dailyBlocked {
		fired, answered, abandon := day.Serves, day.PoW+day.Captcha, day.Abandon
		if blockedFromLog && loggedDay[day.Date] {
			// Every host's requests, a disabled one's too: so are the answers.
			fired = notPassByDay[day.Date]
			answered += day.DisabledPassed
			abandon += day.DisabledLeft
		} else if blockedFromLog && fired > 0 {
			blockedEventDays++
		}
		blocked := fired - answered - abandon
		if blocked < 0 {
			blocked = 0
		}
		blockedSum += blocked
		blockedRows = append(blockedRows, blockedRow{Date: day.Date, Fired: fired, Answered: answered, Abandon: abandon, Blocked: blocked})
		if blocked > 0 {
			blockedPts = append(blockedPts, kindPt{day.Date, 1, blocked})
		}
	}
	dailyBlockedJSON, _ := json.Marshal(blockedPts)
	servePts := make([]kindPt, 0, len(dailyServeKind))
	for _, b := range dailyServeKind {
		servePts = append(servePts, kindPt{b.Date, b.Kind, b.Req})
	}
	dailyServeKindJSON, _ := json.Marshal(servePts)

	// Per-day unique-IP merge into the existing DailyTotal slice so the
	// table renders day + req + uniq alongside one another.  Keys match
	// because both queries use server-local DATE() bucketing.
	uniqByDate := make(map[string]int64, len(dailyUniq))
	for _, u := range dailyUniq {
		uniqByDate[u.Date] = u.UniqIPs
	}
	for i := range dailyTotal {
		if v, ok := uniqByDate[dailyTotal[i].Date]; ok {
			dailyTotal[i].UniqIPs = int(v)
		}
	}

	// Country ranking for ALL requests over the last 30 days.  Built by
	// summing dailyCountry's per-day kind=total rows; mirrors the shape
	// of dashboard.CountryRow so the same horizontal-bar partial renders
	// it.  When ipgeo / nginxlog is off, dailyCountry is empty and this
	// list is empty too -- the template hides the card in that case.
	countryAllReq := make(map[string]int)
	for _, b := range dailyCountry {
		countryAllReq[b.Country] += b.Req
	}
	type countryAllRow struct {
		CountryCode string `json:"CountryCode"`
		Req         int    `json:"Req"`
	}
	countriesAll := make([]countryAllRow, 0, len(countryAllReq))
	for cc, n := range countryAllReq {
		countriesAll = append(countriesAll, countryAllRow{CountryCode: cc, Req: n})
	}
	sort.Slice(countriesAll, func(i, j int) bool { return countriesAll[i].Req > countriesAll[j].Req })
	if len(countriesAll) > 15 {
		countriesAll = countriesAll[:15]
	}
	countriesAllJSON, _ := json.Marshal(countriesAll)

	now := time.Now()
	rangeStart := now.Add(-time.Duration(hours) * time.Hour)
	rangeEnd := now
	if (rng == "custom" || rng == "all") && customValid {
		rangeStart = time.Unix(win.Start, 0)
		rangeEnd = time.Unix(win.End, 0)
	}
	// Under one heading the cards reach back by two measures: the events go
	// after events_retention_days (a week by default), the hourly table keeps
	// a month.  A card that counts events says where they begin, when events
	// of its range were counted well before and are gone.  What could not be
	// read says nothing of that.
	eventsFrom := func(start, end time.Time) *cardFrom {
		if oldestEventErr != nil {
			return nil
		}
		fctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		counted, err := dashboard.FirstCountedHour(fctx, h.DB, start, end)
		if err != nil {
			return nil
		}
		return newCardFrom(counted, oldestEventTS, now.AddDate(0, 0, -h.cfg().EventsRetentionDays), resolveLocation(r))
	}
	var fromAll, fromFunnel, fromSplit, from30d *cardFrom
	fromAll = eventsFrom(rangeStart, rangeEnd)
	if !dashboard.FunnelFromHourly(ctx, site, hosts, hours, siteDeclared) {
		fromFunnel = fromAll
	}
	if !dashboard.FromHourly(ctx, site, hosts, hours) {
		fromSplit = fromAll
	}
	if site != "" || len(hosts) > 0 {
		from30d = eventsFrom(now.AddDate(0, 0, -30), now)
	}
	// Custom-range calendar: pre-fill the date inputs with the current window's
	// dates (operator TZ) and bound them to [oldest event, today] so the operator
	// can only pick a period that actually has data behind it.
	dataMinDate := ""
	if oldestTS > 0 {
		dataMinDate = time.Unix(oldestTS, 0).In(loc).Format("2006-01-02")
	}
	dataMaxDate := now.In(loc).Format("2006-01-02")
	customFrom := strings.TrimSpace(r.URL.Query().Get("from"))
	if customFrom == "" {
		customFrom = rangeStart.In(loc).Format("2006-01-02")
	}
	customTo := strings.TrimSpace(r.URL.Query().Get("to"))
	if customTo == "" {
		customTo = rangeEnd.In(loc).Format("2006-01-02")
	}

	// The crawler card's CSV link hands the page's range over as it is, and
	// the page's heading and the card's name it from there.  A custom range
	// goes by its two dates; one that did not parse is not a window, and the
	// cards above read the last day instead, so all three say that.
	csvLink := crawlersCSVLink{Range: rng}
	if rng == "custom" {
		if customValid {
			csvLink.From, csvLink.To = customFrom, customTo
		} else {
			csvLink.Range = "24h"
		}
	}
	// The parts of pages that were refused, for the line under the funnel, and
	// the bot-hunt page on them over the same period.
	partsRefused := 0
	for _, f := range funnel {
		if f.Verdict == "TOTAL" {
			partsRefused = f.PartsRefused
		}
	}
	partsHunt := h.cfg().Server.BasePath + "/admin/hunt/?" + huntQuery(append(
		huntPeriod(csvLink.Range, rangeStart.In(loc), rangeEnd.In(loc)),
		huntFilter{"phase", string(events.PhasePartRefused)}, huntFilter{"site", site}))
	var hourly template.HTML // the days of a custom range begin on the hour
	if csvLink.From == "" {
		hourly = hourlyFrom(now, hours, loc)
	}

	// The sites the page names -- the heading's, the rate-limit paths' and the
	// CAPTCHA report's -- for the amber colouring of a host that is not a
	// defined site, as the hunt's rows have it.
	ghostNames := []string{site}
	for _, p := range rlPaths {
		ghostNames = append(ghostNames, p.Site)
	}
	for _, c := range cpRecent {
		ghostNames = append(ghostNames, c.Site)
	}
	data := map[string]any{
		"Lang":       i18n.Resolve(r),
		"TZ":         resolveTZ(r),
		"Site":       site,
		"GhostSites": h.ghostSiteSet(ghostNames),
		"Range":      rng,
		// The heading's period: two dates say where it begins themselves,
		// anything else is followed by the time it reaches back to.
		"RangeName":    csvLink.name(i18n.Resolve(r)),
		"RangeByDates": csvLink.From != "",
		// RangeStartTS = epoch sec UTC.  JS reformats in the browser TZ.
		"RangeStartTS":       rangeStart.Unix(),
		"RangeStartFallback": rangeStart.In(resolveLocation(r)).Format("2006-01-02 15:04 MST"),
		"RangeEndTS":         rangeEnd.Unix(),
		"RangePresets":       rangePresets,
		"CustomFrom":         customFrom,
		"CustomTo":           customTo,
		"DataMinDate":        dataMinDate,
		"DataMaxDate":        dataMaxDate,
		"FailedCards":        failedCardList,
		"DailyPassFailed":    failedSet["DailyPassByDay"],
		"DailyServeFailed":   failedSet["DailyServeByKind"],
		"DailyBlockedFailed": failedSet["DailyBlockedByDay"],
		"CountriesFailed":    failedSet["CountriesByServe"],
		// The serve cards were not run: the rollup is not ready and the raw
		// scan would not finish.  Rendered as "aggregating", not as failed
		// and not as empty.
		"ServeAggregating":    aggregating,
		"DailyCountryFailed":  failedSet["DailyPassByCountry"],
		"Funnel":              funnel,
		"PartsRefused":        partsRefused,
		"PartsRefusedHunt":    partsHunt,
		"CookieRows":          cookieRows,
		"RLSummary":           rlSummary,
		"RLFirst":             timeTag(rlSummary.FirstTS, loc),
		"RLLast":              timeTag(rlSummary.LastTS, loc),
		"RLIPs":               rlIPs,
		"RLPaths":             rlPaths,
		"RLPathQueriesJSON":   template.JS(rlPathQueriesJSON),
		"FlagsRows":           flagsRows,
		"VerdictDist":         verdictDist,
		"HitRows":             hitRows,
		"HitRules":            h.captchaForceRuleViews(i18n.Lang(i18n.Resolve(r)), hitRules, hitRows),
		"LoopRows":            loopRows,
		"VerifyNG":            verifyNG,
		"VerifyNGByReason":    cpFailByReason,
		"CookieFails":         cookieFails,
		"Stealth":             stealth,
		"JSErrors":            jsErrs,
		"JSForeignErrors":     jsForeign,
		"JSForeignCount":      jsForeignCount,
		"CaptchaReport":       captchaReport,
		"CaptchaReuse":        cpReuse,
		"PowReuse":            powReuse,
		"RebindReuse":         rebindReuse,
		"PassCookies":         passCookies,
		"PassPeaks":           passPeaks,
		"RebindLineages":      rebindLineageRows(ctx, h, rebindLineages, loc),
		"AITrafficServed":     aiTraffic,
		"AITraffic":           aiTrafficAll,
		"AITrafficDetail":     aiTrafficDetail,
		"AITrafficPreSplit":   aiTrafficPreSplit,
		"AITrafficCSV":        csvLink,
		"AITrafficWindow":     csvLink.name(i18n.Resolve(r)),
		"DailyKindJSON":       template.JS(dailyKindJSON),
		"DailyTotal":          dailyTotal,
		"PassSumTotal":        sumTotal,
		"PassSumWhite":        sumWhite,
		"PassSumCaptcha":      sumCaptcha,
		"PassSumPoW":          sumPow,
		"PassSumNot":          sumNot,
		"DailyServeKindJSON":  template.JS(dailyServeKindJSON),
		"DailyServeTotal":     dailyServeTotal,
		"DailyBlockedJSON":    template.JS(dailyBlockedJSON),
		"DailyBlockedRows":    blockedRows,
		"DailyBlockedSum":     blockedSum,
		"DailyBlockedFromLog": blockedFromLog,
		"BlockedEventDays":    blockedEventDays,
		"LogAllHosts":         len(hosts) > 0,
		"HourlyFrom":          hourly,
		"EventsFrom":          fromAll,
		"EventsFromFunnel":    fromFunnel,
		"EventsFromSplit":     fromSplit,
		"EventsFrom30d":       from30d,
		"Countries":           countries,
		"CountriesJSON":       template.JS(countriesJSON),
		"CountriesAll":        countriesAll,
		"CountriesAllJSON":    template.JS(countriesAllJSON),
		"IPGeoLoaded":         h.IPGeo != nil && h.IPGeo.Loaded(),
		// The persistent BAN list section was removed from the dashboard (the
		// /admin/bans/ tab retains all that functionality).
		// Reverse map: verdict name -> action ("bot"/"suspect"/"ok").  Used by funnel etc. for badge judgment.
		"VerdictAction": verdictAction,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "dashboard.html", data); err != nil {
		log.Printf("dashboard render: %v", err)
	}
}

// AdminEventsStream: GET {base}/admin/api/events/stream?site=&phase=&since=
//
// Stream newly-arrived rows from unmask_event via Server-Sent Events.
//   - since omitted: anchor at MAX(id) at start time (events "from now on" only).
//   - Poll every 1 second; emit progress as `data: <json>\n\n`.
//   - Connection ending (browser close / disconnect) terminates the goroutine immediately.
//
// streamRow is one live-tail event on the wire: the stored row plus what the
// static table derives at render time and the tail cannot -- the country and
// network the address resolves to, and the user agent's short reading.  All
// display concerns, resolved at read time everywhere else too.
//
// UASummary is done here rather than in the page's JavaScript because the
// classifier is a few hundred lines of Go that already exist; sending the
// reading costs a few bytes per event and keeps one parser, not two.
type streamRow struct {
	events.Row
	CountryCode string `json:"cc,omitempty"`
	ASNOrg      string `json:"asn_org,omitempty"`
	ASN         uint   `json:"asn,omitempty"`
	UAShort     string `json:"ua_short,omitempty"`
	// UAOld: the old-browser mark the static rows show (uaOldBadge), so a
	// row that arrives over the tail is marked like the ones below it.
	UAOld string `json:"ua_old,omitempty"`
}

func (h *Handler) AdminEventsStream(w http.ResponseWriter, r *http.Request) {
	// site filter (= shared site_picker, single-select.  cookie / ?site=).
	// No charset check needed: FetchSince binds it as a ? parameter.
	site := resolveSiteFilter(r)
	phase := r.URL.Query().Get("phase")
	if phase != "" && !events.IsValidPhase(phase) {
		http.Error(w, "invalid phase", http.StatusBadRequest)
		return
	}
	// host filter (global scope of the shared host_picker; sourced from unmask_hosts cookie / ?host=).
	hosts := resolveHostFilter(r)

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	// Disable the http.Server WriteTimeout for SSE.  Without this it would drop at 15s.
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Time{}); err != nil {
		log.Printf("events stream: the write deadline could not be lifted (%v); the server's write timeout will cut the stream", err)
	}
	_ = rc.SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // prevent nginx proxy buffering (separate-layer safety net)
	// Where the tail starts: after the row ?since names, else at the newest
	// one there is.
	sinceID := int64(tailFromNow)
	if v := r.URL.Query().Get("since"); v != "" && v != "now" {
		sinceID = 0
		_, _ = fmt.Sscanf(v, "%d", &sinceID)
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		_, sinceID, _ = tailPoll(ctx, h.DB, sinceID, site, phase, hosts)
		cancel()
	}

	// Keep-alive comment ping (heartbeat).  Sent at 5 s for two reasons:
	//   1. Intermediaries (= corporate proxies / GCP HTTPS LB) cut idle SSE
	//      sessions; 5 s is well below the typical 30–60 s idle window.
	//   2. nginx HTTP/2 (= front-of-Go in many installs) can stall a
	//      proxy_buffering=off stream until the first wire write occurs;
	//      pinging frequently keeps the wire moving.
	heartbeat := time.NewTicker(5 * time.Second)
	defer heartbeat.Stop()
	// Poll interval: tradeoff between client load and "liveness".  At 2 seconds
	// the client's JSON.parse + DOM update halves and feels noticeably lighter
	// (1->2s isn't perceptibly more lag).  Going much higher loses the tail
	// effect, so 2 seconds.
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	// The session is checked again while the stream is open (streamSessionStands).
	recheck := time.NewTicker(streamSessionEvery)
	defer recheck.Stop()

	// initial retry hint + 2 KiB comment padding.  Some HTTP/2 proxies
	// (= nginx with proxy_buffering off + gzip default + chunked upstream)
	// hold back the response until ~2 KiB has been buffered, leaving the
	// browser in CONNECTING for tens of seconds before the first event.
	// SSE allows comment lines (lines starting with ":") so a one-shot
	// padded comment is a no-op to clients and forces the proxy to flush.
	_, _ = w.Write([]byte("retry: 5000\n\n"))
	_, _ = w.Write([]byte(":" + strings.Repeat(" ", 2048) + "\n\n"))
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			_, _ = w.Write([]byte(": ping\n\n"))
			flusher.Flush()
		case <-recheck.C:
			if !h.streamSessionStands(r) {
				// The page's EventSource reconnects, and the middleware
				// answers the reconnect as it answers any request of an
				// ended session.
				return
			}
		case <-poll.C:
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			rows, next, err := tailPoll(ctx, h.DB, sinceID, site, phase, hosts)
			cancel()
			if err != nil {
				_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n",
					strings.ReplaceAll(err.Error(), "\n", " "))
				flusher.Flush()
				continue
			}
			sinceID = next
			for _, row := range rows {
				// The live tail draws the same flag the static rows do, so the
				// country rides along.  Looked up per row here rather than
				// per page: a tail poll returns a handful of rows at most, and
				// the reader caches internally.  An unloaded geo DB yields ""
				// and the client draws the unknown flag, as the table does.
				sr := streamRow{Row: row, UAShort: classify.UASummary(row.UA)}
				sr.UAOld = uaOldBadge(sr.UAShort)
				if h.IPGeo != nil && row.IP != "" {
					info := h.IPGeo.LookupInfo(row.IP)
					sr.CountryCode, sr.ASN, sr.ASNOrg = info.Country, info.ASN, info.ASNOrg
				}
				buf, _ := json.Marshal(sr)
				_, _ = fmt.Fprintf(w, "data: %s\n\n", buf)
			}
			if len(rows) > 0 {
				flusher.Flush()
			}
		}
	}
}

// tailPollRows: the most rows one poll of the live tail sends.
const tailPollRows = 100

// tailFromNow is the anchor of a tail that begins with what comes next.  It
// stands until a poll has read where that is: taken for 0 when the page opened
// on a database that did not answer, the tail played the log from its oldest
// row, a hundred rows at a time, as what was happening now.
const tailFromNow = -1

// tailPoll is one poll of the live tail: the rows after sinceID that match
// the filters, and the anchor for the next poll.
//
// It reads no further than the table's MAX(id) as of the poll, and when it
// has returned every match up to there, the next poll starts after it,
// whether or not anything matched.  The anchor used to move only with a row
// returned, so a filter that matched nothing -- a quiet site picked on a busy
// install -- left it where the page opened, and each poll read again every
// row written since.  Now a poll reads what arrived since the one before.
// When the limit cut a poll short, the next one goes on from its last row.
func tailPoll(ctx context.Context, d *db.DB, sinceID int64, site, phase string, hosts []string) ([]events.Row, int64, error) {
	top, err := events.MaxID(ctx, d)
	if err != nil {
		return nil, sinceID, err
	}
	if sinceID == tailFromNow {
		return nil, top, nil
	}
	if top <= sinceID {
		return nil, sinceID, nil
	}
	rows, err := events.FetchSince(ctx, d, sinceID, top, site, phase, hosts, tailPollRows)
	if err != nil {
		return nil, sinceID, err
	}
	if len(rows) == tailPollRows {
		return rows, rows[len(rows)-1].ID, nil
	}
	return rows, top, nil
}

// streamSessionEvery: how often an open live-tail stream checks that the
// session it was opened under still stands.
//
// AuthMiddleware checks a session once per request, and the stream is one
// request that lasts as long as its page is open.  Signing out, a password
// change, a suspended, deleted or demoted account ended every other request
// of that session at once, and the stream went on sending the visitors'
// addresses and user agents to the tab for as long as it stayed open.
var streamSessionEvery = 30 * time.Second

// streamSessionStands: does the session the stream r was opened under still
// let it in?  The cookie within its lifetime, and the account as the
// middleware finds it (sessionAccount): there, enabled, holding the session
// stamp the cookie was issued under -- a sign-out and a password change draw
// a new one.  A database that does not answer keeps the stream open: its rows
// come from the same database, and the next check asks again.
func (h *Handler) streamSessionStands(r *http.Request) bool {
	pay := SessionFromContext(r)
	if pay == nil {
		return false
	}
	if time.Now().Unix() > pay.Exp {
		return false
	}
	// sessionAccount writes the current role into the payload it is given;
	// the request's own is left as the middleware set it.
	cp := *pay
	verdict, _ := h.sessionAccount(r, &cp)
	return verdict != sessionRevoked
}

// AdminFunnelJSON: GET {base}/admin/api/funnel?site=&range=24h
func (h *Handler) AdminFunnelJSON(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if rng != "7d" && rng != "30d" {
		rng = "24h"
	}
	// site filter (= shared site_picker, single-select.  cookie / ?site=).
	// siteCond validates the value before use; "" / "default" = all sites.
	site := resolveSiteFilter(r)
	hosts := h.dashboardHosts(r)
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	rows, err := dashboard.Funnel(ctx, h.DB, site, hosts, dashboard.RangeHours(rng), dashboard.BotVerdictNames(h.cfg().Nginx), h.VerdictRegistry(), site != "" && h.cfg().Sites.DefinedSet()[site])
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": 0, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": 1, "site": site, "range": rng, "funnel": rows})
}

// patModeName is the chip's label for a pattern mode (settings.PatternMode).
func patModeName(lang i18n.Lang, mode string) string {
	key := "settings.rule.pat_regex"
	switch settings.PatternMode(mode) {
	case settings.ModeContains:
		key = "settings.rule.pat_contains"
	case settings.ModeExact:
		key = "settings.rule.pat_exact"
	case settings.ModeSubdomain:
		key = "settings.rule.pat_subdomain"
	}
	return strings.ReplaceAll(i18n.T(lang, key), "\n", "")
}
