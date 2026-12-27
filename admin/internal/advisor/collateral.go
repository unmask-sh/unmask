// collateral.go — what a JA4 ban would hit besides its target.
//
// A JA4 names a device-and-browser stack, not a client: every visitor with
// that stack carries the same fingerprint.  Banning one blocks all of them,
// everywhere, until the ban is lifted -- so before a fingerprint is banned
// the operator (and the model) must see who else comes with it.  The ban list
// is read before every ground for letting a request pass, so that is three
// kinds of visitor:
//
//   - who came through the challenge: solved it (unmask_event), or arrived on
//     a pass (unmask_pass_ip_day).
//   - who was let through without one (unmask_let_ip_hourly): a crawler, an
//     address or a path the operator exempted.  No event tells of them.
//   - everyone on a current browser, where the fingerprint is that browser's.
//     On a quiet site, or an install a few hours old, none of them may have
//     been here yet.
package advisor

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

const (
	// The days the passers are counted over: as many as the longest pass
	// lasts, a visitor who solved the challenge that long ago being one who
	// comes without solving it again (collateralWindow).  A week at least --
	// long enough to catch the weekly rhythm of a small site; the window the
	// page is looking at is not -- and no more than the passes are kept for
	// (unmask_pass_ip_day, dashboard.PruneHourly).
	collateralDaysMin = 7
	collateralDaysMax = 15
	// collateralLetDays: BAN > Let through lists a week, and the addresses
	// are kept for that.
	collateralLetDays = 7
	collateralAckMax  = 10 // passing addresses from which a ban is refused outright
	collateralUAs     = 3
	collateralUAMax   = 120
)

// letReasons: the grounds somebody is let through on.  Not the ones that are
// no exemption: a request judged a challenge that was not shown one (a daemon
// that did not answer, nginx's own answer first), and the one without a
// ground.  Nor monitor mode and a location without protect.inc, which are
// counted each by itself (Caught.Watched, Caught.NoGate).
var letReasons = []string{
	nginxlog.LetIP, nginxlog.LetPath, nginxlog.LetName, nginxlog.LetPreview,
	nginxlog.LetSigned, nginxlog.LetGlobal,
}

// letFiles: the bypass-path presets of the files a client fetches whoever it
// is -- a browser asks for /favicon.ico along with the challenge page, a
// scraper for /robots.txt.  Getting those says nothing about who got them.
var letFiles = []string{"static-assets", "browser-metadata"}

// LetGroup is one ground a fingerprint's clients were let through on without
// a challenge.
type LetGroup struct {
	Reason string `json:"reason"` // the ground (nginxlog.Let*)
	Detail string `json:"detail"` // what it matched: the crawler, the bypass range or path row
	Label  string `json:"label"`  // the two in words, for the caller to fill in
	IPs    int    `json:"ips"`    // distinct addresses
}

// Caught is who a ban of a fingerprint would stop besides its target, as far
// as the records say.
type Caught struct {
	Days    int        `json:"days"`     // the window of PassIPs
	PassIPs int        `json:"pass_ips"` // distinct addresses that came through the challenge with it
	LetDays int        `json:"let_days"` // the window of Let
	Let     []LetGroup `json:"let"`      // who was let through without one, the most addresses first
	Browser bool       `json:"browser"`  // it is the one Chrome and the other Chromium browsers send today
	// NoGate: distinct addresses a location without protect.inc answered, in
	// the window of Let.  To be known before the ban, which holds there too --
	// an API that is not gated may have clients of its own -- but no sign of
	// anybody but the target: the images and stylesheets of a site are often
	// served from such a location, to whoever asks.
	NoGate int `json:"no_gate"`
	// Watched: distinct addresses that a site in monitor mode let through and
	// going live would stop, in the window of Let.  Every visitor without a
	// pass is one of them.  Nobody is asked to solve anything there, so no
	// solve and no pass tells the people from the target -- and no event tells
	// of either: without this the dialog said that nobody else has the
	// fingerprint, on the very sites where nobody could have shown up.  A
	// floor, like Let: the table keeps the busiest addresses of an hour.
	Watched int `json:"watched"`
}

// Collateral is the answer for one fingerprint: who would be caught, how many
// addresses carried it, what the passers looked like.
type Collateral struct {
	JA4 string `json:"ja4"`
	Caught
	IPs     int      `json:"ips"`      // distinct addresses with this fingerprint
	PassUAs []string `json:"pass_uas"` // what the passers called themselves (top 3)
	Verdict string   `json:"verdict"`  // the fingerprint's most common JA4 verdict on serves ("" = none)
	// Level: "none" (nobody on record, and no current browser's), "some" (the
	// operator must acknowledge the collateral, or that it cannot be told from
	// the target), "block" (too many real visitors share it: not from the BAN
	// dialog).
	Level string `json:"level"`
}

// collateralWindow is the days the passers are counted over under ch.
func collateralWindow(ch settings.ChallengeConfig) int {
	longest := 0
	add := func(v settings.ChallengeValues) {
		longest = max(longest, v.PowCookieValidSecondsResolved(), v.CaptchaCookieValidSecondsResolved())
	}
	add(ch.Default)
	for site := range ch.Sites {
		add(ch.Resolve(site))
	}
	return min(max((longest+86399)/86400, collateralDaysMin), collateralDaysMax)
}

// JA4Collateral measures one fingerprint, for the operator about to ban it.
func JA4Collateral(ctx context.Context, conn *db.DB, ch settings.ChallengeConfig, ja4 string) (Collateral, error) {
	c := Collateral{JA4: ja4, PassUAs: []string{}}
	caught, err := JA4CaughtMany(ctx, conn, ch, []string{ja4})
	if err != nil {
		return c, err
	}
	c.Caught = caught[ja4]
	since := conn.NowMinusMinutes(c.Days * 24 * 60)
	hint := conn.EventJA4IndexHint()
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(DISTINCT ip_address)
	      FROM unmask_event`+hint+`
	      WHERE date_created > `+since+` AND ja4 = ?`, ja4).Scan(&c.IPs); err != nil {
		return c, fmt.Errorf("collateral: %w", err)
	}
	if c.PassIPs > 0 {
		// The solves say it best; the passes' own rows where those are gone.
		if err := c.addPassUAs(ctx, conn, `SELECT COALESCE(user_agent, ''), COUNT(*) AS n
		      FROM unmask_event`+hint+`
		      WHERE date_created > `+since+` AND ja4 = ? AND phase IN `+cookiePhaseList+`
		      GROUP BY user_agent ORDER BY n DESC LIMIT ?`, ja4, collateralUAs); err != nil {
			return c, err
		}
		if err := c.addPassUAs(ctx, conn, `SELECT ua, COUNT(*) AS n
		      FROM unmask_pass_ip_day
		      WHERE bucket_day >= ? AND ja4 = ?
		      GROUP BY ua ORDER BY n DESC LIMIT ?`, firstPassDay(c.Days), ja4, collateralUAs); err != nil {
			return c, err
		}
	}
	var verdict string
	var n int
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(ja4_verdict, ''), COUNT(*) AS n
	      FROM unmask_event`+hint+`
	      WHERE date_created > `+since+` AND ja4 = ? AND phase = 'serve'
	      GROUP BY ja4_verdict ORDER BY n DESC LIMIT 1`, ja4).Scan(&verdict, &n); err == nil {
		c.Verdict = verdict
	}
	c.Level = c.level()
	return c, nil
}

// addPassUAs adds the user agents of q, (user agent, count) rows, while there
// is room for them.
func (c *Collateral) addPassUAs(ctx context.Context, conn *db.DB, q string, args ...any) error {
	rows, err := conn.QueryContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("collateral uas: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ua string
		var n int
		if err := rows.Scan(&ua, &n); err != nil {
			return fmt.Errorf("collateral uas: %w", err)
		}
		ua = strings.TrimSpace(ua)
		if len(ua) > collateralUAMax {
			ua = ua[:collateralUAMax]
		}
		if ua != "" && len(c.PassUAs) < collateralUAs && !slices.Contains(c.PassUAs, ua) {
			c.PassUAs = append(c.PassUAs, ua)
		}
	}
	return rows.Err()
}

// level grades who would be caught, for the ban dialog.
func (c Caught) level() string {
	switch {
	case c.PassIPs >= collateralAckMax:
		return "block"
	case c.PassIPs > 0 || len(c.Let) > 0 || c.Browser || c.Watched > 0:
		return "some"
	default:
		return "none"
	}
}

// firstPassDay is the first day bucket of the last days days.
func firstPassDay(days int) int64 { return time.Now().Unix()/86400 - int64(days) }

// JA4CaughtMany answers the collateral question of every fingerprint given at
// once, for a consultation: that is what the model is given and what decides
// whether a ban would hit real visitors.  The BAN dialog's answer for its one
// fingerprint is this one's too, so the two never disagree.
//
// It is deliberately narrower than JA4Collateral, which the ban dialog uses.
// The dialog asks about one fingerprint while a human waits, and shows the
// total addresses and the passers' user agents besides.  A consultation asks
// about all of the candidates at once, and the candidates are the busiest
// fingerprints on the node -- narrowing to them still leaves most of the
// table, so counting their distinct addresses read nearly everything, twice.
// The completions among those rows are a small fraction of them.  Filtering
// on the phase in the query, with the phase in the index, is the whole
// difference: the read goes to the rows that answer the question instead of
// to everything those fingerprints did.
func JA4CaughtMany(ctx context.Context, conn *db.DB, ch settings.ChallengeConfig, ja4s []string) (map[string]Caught, error) {
	out := map[string]Caught{}
	keys := make([]any, 0, len(ja4s))
	days := collateralWindow(ch)
	for _, j := range ja4s {
		if j == "" {
			continue
		}
		if _, dup := out[j]; dup {
			continue
		}
		out[j] = Caught{Days: days, LetDays: collateralLetDays, Let: []LetGroup{}, Browser: nginxconf.MajorBrowserJA4(j)}
		keys = append(keys, j)
	}
	if len(keys) == 0 {
		return out, nil
	}
	in := "(" + strings.TrimRight(strings.Repeat("?,", len(keys)), ",") + ")"
	// As bytes: the two tables' columns need not have one collation on
	// MariaDB (one was made by an older server), and a union of two is refused.
	fp := asBytes(conn, "ja4")

	// An address that solved the challenge and one that came on a pass are
	// counted once.  The second table is what knows the visitors whose solve
	// is older than the raw events (a week by default).
	args := slices.Concat(keys, []any{firstPassDay(days)}, keys)
	rows, err := conn.QueryContext(ctx, `SELECT fp, COUNT(*) FROM (
	        SELECT `+fp+` AS fp, ip_address AS ip
	          FROM unmask_event`+conn.EventJA4IndexHint()+`
	         WHERE date_created > `+conn.NowMinusMinutes(days*24*60)+`
	           AND ja4 IN `+in+` AND phase IN `+cookiePhaseList+`
	        UNION
	        SELECT `+fp+` AS fp, ip
	          FROM unmask_pass_ip_day
	         WHERE bucket_day >= ? AND ja4 IN `+in+`
	      ) AS passers GROUP BY fp`, args...)
	if err != nil {
		return nil, fmt.Errorf("collateral passers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var j string
		var n int
		if err := rows.Scan(&j, &n); err != nil {
			return nil, fmt.Errorf("collateral passers: %w", err)
		}
		c := out[j]
		c.PassIPs = n
		out[j] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("collateral passers: %w", err)
	}

	args = slices.Concat([]any{time.Now().Unix()/3600 - collateralLetDays*24}, keys, []any{nginxlog.LetNoGate, nginxlog.LetWatch})
	let, err := conn.QueryContext(ctx, `SELECT `+fp+` AS fp, reason, detail, COUNT(DISTINCT ip) AS n
	      FROM unmask_let_ip_hourly
	      WHERE bucket_hour >= ? AND ja4 IN `+in+`
	        AND reason IN ('`+strings.Join(letReasons, "','")+`', ?, ?)
	      GROUP BY fp, reason, detail
	      ORDER BY n DESC, reason, detail`, args...)
	if err != nil {
		return nil, fmt.Errorf("collateral let through: %w", err)
	}
	defer let.Close()
	for let.Next() {
		var j string
		var g LetGroup
		if err := let.Scan(&j, &g.Reason, &g.Detail, &g.IPs); err != nil {
			return nil, fmt.Errorf("collateral let through: %w", err)
		}
		if g.Reason == nginxlog.LetPath && slices.Contains(letFiles, g.Detail) {
			continue
		}
		c := out[j]
		switch g.Reason {
		case nginxlog.LetNoGate:
			c.NoGate += g.IPs
		case nginxlog.LetWatch:
			c.Watched += g.IPs
		default:
			c.Let = append(c.Let, g)
		}
		out[j] = c
	}
	if err := let.Err(); err != nil {
		return nil, fmt.Errorf("collateral let through: %w", err)
	}
	return out, nil
}
