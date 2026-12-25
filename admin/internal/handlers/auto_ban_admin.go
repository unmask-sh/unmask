package handlers

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The "Auto ban" tab of the BAN pages: the rules that ban by themselves
// (admin/internal/autoban), each with its settings and with what it has
// banned -- or, while it only observes, would have.
//
// A rule is a block of the page: its mode (off, observe, ban), the numbers
// of its own, what a ban of its answers with and for how long.  Every block
// is drawn by the same template from a view of the rule (autoBanRuleView):
// the settings every rule has are read and checked in one place
// (autoBanRuleForm), a rule that counts to a number within a window brings
// the two as its own (autoBanCountView), and the list of findings under a
// block is the engine's, by the rule's name.  The words of a block are the
// catalog's, under the rule's name ("autoban.rule.<id>.*").

// autoBanTripsShown: the findings listed under a rule.
const autoBanTripsShown = 100

// autoBanTripView is one finding as the page shows it.
type autoBanTripView struct {
	autoban.Trip
	TS        int64
	Country   string
	ASNOrg    string
	WindowMin int
	BanMin    int
	// RefusedKind / RefusedName: why no ban was placed (ban.Refused*, or
	// autoban.RefusedStanding), and the CDN's or relay's name where there is
	// one.
	RefusedKind string
	RefusedName string
	// BannedNow: a ban is in force on the client as the page is drawn --
	// this rule's, or one placed since (an operator reading the list of an
	// observing rule may have banned it by hand).
	BannedNow bool
}

// autoBanRuleView is one rule's block.
type autoBanRuleView struct {
	ID    string
	Rule  settings.AutoBanRule
	State autoban.RuleState
	// SinceTS: when the counts start (0 while the rule is off).
	SinceTS int64
	// Seen / Banned / Observed / Refused: State.Stats, as the template's
	// number formatting takes them.
	Seen, Banned, Observed, Refused int
	Trips                           []autoBanTripView
	// SeedBanMinutes: what the ban's length is when the field is left empty.
	SeedBanMinutes int
	// Count: the rule's own numbers, for a rule that counts to a number
	// within a window; nil for the probe rule, whose fields are its own.
	Count *autoBanCountView
}

// autoBanCountView is the two numbers of a rule that counts to a number
// within a window (settings.AutoBanCountConfig): what is stored, 0 for a
// field left to its seed, and the bounds the fields and their hints are
// drawn from.
type autoBanCountView struct {
	Count, WindowMinutes int
	Bounds               settings.AutoBanCountBounds
}

// autoBanCountSection is the settings section, and the bounds, of the rule
// named id among the rules that count to a number within a window; nil for
// any other name.
func autoBanCountSection(c *settings.AutoBanConfig, id string) (*settings.AutoBanCountConfig, settings.AutoBanCountBounds) {
	switch id {
	case autoban.ProbeAPIID:
		return &c.ProbeAPI, settings.AutoBanProbeAPIBounds
	case autoban.PassNoPageID:
		return &c.PassNoPage, settings.AutoBanPassNoPageBounds
	case autoban.PassRateID:
		return &c.PassRate, settings.AutoBanPassRateBounds
	}
	return nil, settings.AutoBanCountBounds{}
}

// AutoBanProbe4xx is the probe rule's section of the live settings, read
// without copying the rest: the rule asks for it on every access-log line
// (twice when it runs), where SnapshotSettings' copy of the whole struct
// would be the cost.
func (h *Handler) AutoBanProbe4xx() settings.AutoBanProbe4xxConfig { return h.cfg().AutoBan.Probe4xx }

// AutoBanProbeAPI, AutoBanPassNoPage and AutoBanPassRate are the same for
// the rules the daemon itself feeds: each asks on every call it is told of.
func (h *Handler) AutoBanProbeAPI() settings.AutoBanCountConfig   { return h.cfg().AutoBan.ProbeAPI }
func (h *Handler) AutoBanPassNoPage() settings.AutoBanCountConfig { return h.cfg().AutoBan.PassNoPage }
func (h *Handler) AutoBanPassRate() settings.AutoBanCountConfig   { return h.cfg().AutoBan.PassRate }

// AdminAutoBanIndex: GET /admin/auto-ban/{$}.
func (h *Handler) AdminAutoBanIndex(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	cur := h.cfg()

	states := map[string]autoban.RuleState{}
	for _, st := range h.AutoBan.Rules() {
		states[st.ID] = st
	}
	view := func(id string, rule settings.AutoBanRule) autoBanRuleView {
		v := autoBanRuleView{ID: id, Rule: rule, State: states[id], SeedBanMinutes: settings.AutoBanSeedBanMinutes}
		st := v.State.Stats
		v.Seen, v.Banned, v.Observed, v.Refused = int(st.Seen), int(st.Banned), int(st.Observed), int(st.Refused)
		if !v.State.Since.IsZero() {
			v.SinceTS = v.State.Since.Unix()
		}
		for _, t := range h.AutoBan.Trips(id, autoBanTripsShown) {
			tv := autoBanTripView{Trip: t, TS: t.At.Unix(), WindowMin: int(t.Window / time.Minute),
				BanMin: int(t.BanFor / time.Minute)}
			// The ban list's own answer: an IPv6 client's ban is on its /64,
			// and a ban that has run out is no ban.  Asked as the engine
			// asks before it places one (autoban.Standing).
			tv.BannedNow = h.BanMgr != nil && autoban.Standing(h.BanMgr, autoban.Client{IP: t.IP, JA4: t.JA4})
			tv.RefusedKind, tv.RefusedName, _ = strings.Cut(t.Refused, ":")
			if h.IPGeo != nil {
				info := h.IPGeo.LookupInfo(t.IP)
				tv.Country, tv.ASNOrg = info.Country, info.ASNOrg
			}
			v.Trips = append(v.Trips, tv)
		}
		return v
	}
	lines, withStatus := h.AutoBan.Lines()
	probe := cur.AutoBan.Probe4xx
	// The blocks, in the page's order.  A rule added later is a line here,
	// its words in the catalog, and a case in the save below.
	rules := []autoBanRuleView{view(autoban.Probe4xxID, probe.AutoBanRule)}
	auto := cur.AutoBan
	for _, id := range []string{autoban.ProbeAPIID, autoban.PassNoPageID, autoban.PassRateID} {
		sec, bounds := autoBanCountSection(&auto, id)
		v := view(id, sec.AutoBanRule)
		v.Count = &autoBanCountView{Count: sec.Count, WindowMinutes: sec.WindowMinutes, Bounds: bounds}
		rules = append(rules, v)
	}
	data := map[string]any{
		"BanTab":   "auto",
		"Lang":     i18n.Resolve(r),
		"TZ":       resolveTZ(r),
		"BasePath": cur.Server.BasePath,
		"Version":  h.Version,
		"Saved":    r.URL.Query().Get("saved") != "",
		"Error":    readFlash(w, r, cur.Server.BasePath, "err"),
		// NoLog: no line of nginx's access log arrives (logFeedView).  The
		// probe rule has nothing to count, and the pass rules see only the
		// passes a client reports.  NoEngine: nothing counts at all.
		"NoLog":    h.logFeedView(i18n.Resolve(r)),
		"NoEngine": h.AutoBan == nil,
		// NoStatus: lines arrive and none carries a status -- nginx runs a
		// configuration rendered before the field.
		"NoStatus": h.AutoBan != nil && lines > 0 && withStatus == 0 && probe.Mode != "",
		// NoMark: the pass rule that reads what a browser says of a page's
		// requests runs, and no request saying it has reached the daemon
		// since it started -- the rule counts nothing until one has
		// (passSigns).
		"NoMark":       auto.PassNoPage.Mode != "" && !h.passSigns.markSeen(),
		"PassNoPageID": autoban.PassNoPageID,
		"Rules":        rules,
		"ProbeCfg":     probe,
		"KeyIPAndJA4":  settings.AutoBanKeyIPAndJA4,
		"KeyIP":        settings.AutoBanKeyIP,
		"ProbeSeed": map[string]int{
			"Paths": settings.AutoBanProbeSeedPaths, "Window": settings.AutoBanProbeSeedWindow,
			"MinPaths": settings.AutoBanProbeMinPaths, "MaxPaths": settings.AutoBanProbeMaxPaths,
			"MaxWindow": settings.AutoBanProbeMaxWindow,
		},
		"MaxBanMinutes":   settings.AutoBanMaxBanMinutes,
		"RefusedBypass":   ban.RefusedBypass,
		"RefusedCrawler":  ban.RefusedCrawler,
		"RefusedEgress":   ban.RefusedEgress,
		"RefusedRelay":    ban.RefusedRelay,
		"RefusedProxy":    ban.RefusedProxy,
		"RefusedStanding": autoban.RefusedStanding,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "auto_ban.html", data); err != nil {
		log.Printf("auto-ban render: %v", err)
	}
}

// formEchoMax bounds what an error message repeats of a form's value.  The
// message travels back in a cookie -- a response header -- and the value is
// the client's, of any length.
const formEchoMax = 40

// formInt reads an optional whole number of a form: "" is 0 (the field
// keeps its seed), anything else has to be a number from minV to maxV.
func formInt(r *http.Request, field string, minV, maxV int) (int, error) {
	v := strings.TrimSpace(r.FormValue(field))
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < minV || n > maxV {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d (got %q)", field, minV, maxV, cutRunes(v, formEchoMax))
	}
	return n, nil
}

// autoBanRuleForm reads the settings every rule has -- the mode, what a
// client is counted by, what a ban answers with, how long it lasts -- from a
// rule's form.  The defaults (address and fingerprint together, deny) are
// stored as "".
func autoBanRuleForm(r *http.Request) (settings.AutoBanRule, error) {
	var out settings.AutoBanRule
	switch m := strings.TrimSpace(r.FormValue("mode")); m {
	case "", "off":
	case settings.AutoBanObserve, settings.AutoBanBan:
		out.Mode = m
	default:
		return out, fmt.Errorf("mode must be off, observe or ban (got %q)", cutRunes(m, formEchoMax))
	}
	switch k := strings.TrimSpace(r.FormValue("key")); k {
	case "", settings.AutoBanKeyIPAndJA4:
	case settings.AutoBanKeyIP:
		out.Key = k
	default:
		return out, fmt.Errorf("key must be %s or %s (got %q)", settings.AutoBanKeyIPAndJA4, settings.AutoBanKeyIP, cutRunes(k, formEchoMax))
	}
	switch a := strings.TrimSpace(r.FormValue("action")); a {
	case "", settings.RateChallengeDeny:
	case settings.RateChallengeCaptchaOnly:
		out.Action = a
	default:
		return out, fmt.Errorf("action must be deny or captcha_only (got %q)", cutRunes(a, formEchoMax))
	}
	var err error
	out.BanMinutes, err = formInt(r, "ban_minutes", 1, settings.AutoBanMaxBanMinutes)
	return out, err
}

// AdminAutoBanSave: POST /admin/auto-ban/save -- one rule's block.
func (h *Handler) AdminAutoBanSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	pay := SessionFromContext(r)
	if pay == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	base := h.cfg().Server.BasePath
	back := base + "/admin/auto-ban/"
	fail := func(msg string) {
		setFlash(w, r, base, "err", msg)
		http.Redirect(w, r, back, http.StatusFound)
	}

	rule := strings.TrimSpace(r.FormValue("rule"))
	common, err := autoBanRuleForm(r)
	if err != nil {
		fail(err.Error())
		return
	}
	// apply puts the form's section into the settings and says whether that
	// changed anything.
	var apply func(cur *settings.Settings) bool
	switch rule {
	case autoban.Probe4xxID:
		next := settings.AutoBanProbe4xxConfig{AutoBanRule: common, CountNamedCrawlers: r.FormValue("count_named_crawlers") != ""}
		if next.Paths, err = formInt(r, "paths", settings.AutoBanProbeMinPaths, settings.AutoBanProbeMaxPaths); err != nil {
			fail(err.Error())
			return
		}
		if next.WindowMinutes, err = formInt(r, "window_minutes", 1, settings.AutoBanProbeMaxWindow); err != nil {
			fail(err.Error())
			return
		}
		apply = func(cur *settings.Settings) bool {
			changed := cur.AutoBan.Probe4xx != next
			cur.AutoBan.Probe4xx = next
			return changed
		}
	case autoban.ProbeAPIID, autoban.PassNoPageID, autoban.PassRateID:
		_, bounds := autoBanCountSection(&settings.AutoBanConfig{}, rule)
		next := settings.AutoBanCountConfig{AutoBanRule: common}
		if next.Count, err = formInt(r, "count", bounds.MinCount, bounds.MaxCount); err != nil {
			fail(err.Error())
			return
		}
		if next.WindowMinutes, err = formInt(r, "window_minutes", 1, bounds.MaxWindow); err != nil {
			fail(err.Error())
			return
		}
		apply = func(cur *settings.Settings) bool {
			sec, _ := autoBanCountSection(&cur.AutoBan, rule)
			changed := *sec != next
			*sec = next
			return changed
		}
	default:
		fail(fmt.Sprintf("unknown rule %q", cutRunes(rule, formEchoMax)))
		return
	}
	var (
		changed    bool
		beforeYAML string
	)
	saved, err := h.mutateSettings(func(cur *settings.Settings) error {
		beforeYAML, _ = auditSnapshotYAML(*cur)
		changed = apply(cur)
		return nil
	})
	if err != nil {
		fail(err.Error())
		return
	}
	// The audit row is a settings save's, like every other change to
	// config.yml made from the admin: the log shows what changed, and the
	// state before can be put back from there.  The section names the page
	// and the rule.
	if h.UserRepo != nil && changed {
		name := ""
		if me, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil {
			name = me.Username
		}
		afterYAML, _ := auditSnapshotYAML(saved)
		auditWriteSettingsSave(r.Context(), h, pay.UserID, name, "auto_ban@"+rule, beforeYAML, afterYAML)
	}
	http.Redirect(w, r, back+"?saved=1", http.StatusFound)
}
