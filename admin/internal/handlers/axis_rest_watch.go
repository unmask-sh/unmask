package handlers

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/safe"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The country filter and the ASN filter rest while the database they go by is
// not there (nginxconf.RestingAxes): their rules, rates and default actions
// are left out of nginx's configuration and apply to nobody.  An operator who
// set them has to hear of it, on the tab, from `unmask doctor`, and here: a
// row in the notification list when a filter starts to rest, and one when it
// is back.
//
// What the last render left out is looked at as well (nginxconf.LeftOut).  A
// render that met the moment a database was being replaced has written the
// configuration without the filter, and no later look finds the file missing;
// and a database that breaks off midway looks fine to all but the render.
//
// The custom rules with a condition on the country or on the network go by the
// same databases, and are watched beside the filters: without one they hold
// for nobody.

// axisRestEvery is how often the watch looks at the two files.
const axisRestEvery = time.Minute

// axisRestSettle is how long a filter has to be at rest before the list says
// so.  The first run of an install fetches the databases in passes over some
// six minutes (ipgeo.AutoFetchMissing), and a file that is copied into place
// is no database until it is whole.
const axisRestSettle = 10 * time.Minute

// The axes as the rows name them.
const (
	axisGeo      = "geo"
	axisASN      = "asn"
	axisRulesGeo = "cr_geo"
	axisRulesASN = "cr_asn"
)

// restAxes are the axes the watch keeps an eye on.
var restAxes = []string{axisGeo, axisASN, axisRulesGeo, axisRulesASN}

// axisRestSeen is what the watch knows of one filter from look to look.
type axisRestSeen struct {
	asked bool      // the list was read for its last word, once per start
	said  bool      // which was that the filter rests
	since time.Time // at rest since this look; zero while it is not
	tried string    // the database the last render for the filter was asked for
}

// RunAxisRestWatch keeps the notification list current on the two filters
// until ctx ends.  render writes nginx's configuration: called when a
// database is back, for the one that came the way it went -- the file moved
// away and moved back is the one the daemon has open, so nothing else sees
// that the configuration was written without it.
func (h *Handler) RunAxisRestWatch(ctx context.Context, render func()) {
	seen := newAxisRestSeen()
	for {
		func() {
			defer safe.Recover("axis-rest-watch")
			h.axisRestTick(ctx, seen, render, time.Now())
		}()
		select {
		case <-ctx.Done():
			return
		case <-time.After(axisRestEvery):
		}
	}
}

// newAxisRestSeen is what a start knows of the axes: nothing.
func newAxisRestSeen() map[string]*axisRestSeen {
	seen := map[string]*axisRestSeen{}
	for _, axis := range restAxes {
		seen[axis] = &axisRestSeen{}
	}
	return seen
}

// axisRestTick is one look at all of them.
func (h *Handler) axisRestTick(ctx context.Context, seen map[string]*axisRestSeen, render func(), now time.Time) {
	s := h.cfg()
	missing := nginxconf.RestingAxes(*s)
	left, _ := nginxconf.LeftOut(nginxconf.LiveOutputDir(*s))
	rulesGeo, rulesASN := s.Nginx.CustomRulesGoBy()
	type look struct {
		axis, path    string
		inUse         bool
		missing, left error
	}
	looks := func() []look {
		return []look{
			{axisGeo, s.IPGeo.MMDBPath, s.Nginx.Geo.InUse(), missing.Country, left.Country},
			{axisASN, s.IPGeo.MMDBASNPath, s.Nginx.Asn.InUse(), missing.ASN, left.ASN},
			{axisRulesGeo, s.IPGeo.MMDBPath, rulesGeo, missing.RulesCountry, left.RulesCountry},
			{axisRulesASN, s.IPGeo.MMDBASNPath, rulesASN, missing.RulesASN, left.RulesASN},
		}
	}
	// Written without a filter whose database is there: once more, unless it
	// is the database that this was done for already.
	again := false
	for _, a := range looks() {
		if a.missing == nil && a.left != nil {
			if is := fileStamp(a.path); is != seen[a.axis].tried {
				seen[a.axis].tried, again = is, true
			}
		}
	}
	if again {
		render()
		left, _ = nginxconf.LeftOut(nginxconf.LiveOutputDir(*s))
	}
	h.axesLeftOut.Store(&left)
	back := false
	for _, a := range looks() {
		why := a.missing
		if why == nil && a.inUse {
			why = a.left
		}
		was := seen[a.axis]
		if !was.asked {
			was.asked, was.said = true, h.lastAxisRestNotice(ctx, a.axis)
		}
		if why != nil {
			if was.since.IsZero() {
				was.since = now
			}
			if !was.said && now.Sub(was.since) >= axisRestSettle {
				was.said = true
				h.noticeAxisRest(a.axis, why, was.since)
			}
			continue
		}
		// The rules taken away end it as well: no news, and rendered by the
		// save that took them.
		if a.inUse {
			back = back || !was.since.IsZero()
			if was.said {
				h.noticeAxisRest(a.axis, nil, time.Time{})
			}
		}
		was.said, was.since = false, time.Time{}
	}
	if back && !again {
		render()
	}
}

// fileStamp tells one state of a file from another; "" for one that is not
// there.
func fileStamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d %d", fi.Size(), fi.ModTime().UnixNano())
}

// axisRestLog names an axis for the daemon's log, at rest and back.
var axisRestLog = map[string][2]string{
	axisGeo:      {"geo filter at rest: it has rules or a default action and no database to go by, so they apply to nobody", "geo filter back: its database can be read again; reload nginx to apply its rules"},
	axisASN:      {"asn filter at rest: it has rules or a default action and no database to go by, so they apply to nobody", "asn filter back: its database can be read again; reload nginx to apply its rules"},
	axisRulesGeo: {"custom rules at rest: the ones with a condition on the country have no database to go by, so they hold for nobody", "custom rules back: the country database can be read again; reload nginx to apply the ones that go by it"},
	axisRulesASN: {"custom rules at rest: the ones with a condition on the network (an AS number, a hosting company) have no database to go by, so they hold for nobody", "custom rules back: the ASN database can be read again; reload nginx to apply the ones that go by it"},
}

// noticeAxisRest writes the row: the filter rests, for the reason why, or --
// why is nil -- is back.
func (h *Handler) noticeAxisRest(axis string, why error, since time.Time) {
	e := notice.Entry{Kind: notice.KindAxisRest, Severity: notice.SeverityInfo, Detail: map[string]any{"axis": axis, "resting": why != nil}}
	if h.HostID != "" {
		e.Detail["host"] = h.HostID
	}
	if why != nil {
		e.Severity = notice.SeverityWarn
		e.Detail["reason"] = why.Error()
		e.Detail["since"] = since.Unix()
		log.Printf("%s: %v", axisRestLog[axis][0], why)
	} else {
		log.Print(axisRestLog[axis][1])
	}
	h.Notices.Write(e)
}

// lastAxisRestNotice: whether the list's last word on the filter is that it
// rests.  Of this node's, where several write into one list (failsafeWord has
// the reasons).
func (h *Handler) lastAxisRestNotice(ctx context.Context, axis string) bool {
	if h.Notices == nil {
		return false
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := h.Notices.List(rctx, 0, notice.KindAxisRest, axisRestRowsRead, 0)
	if err != nil {
		return false
	}
	return axisRestWord(rows, axis, h.HostID, h.DB != nil && h.DB.Driver == db.DriverMariaDB)
}

// axisRestRowsRead is how many of the list's rows on the filters are looked
// through for the last one of this host's.
const axisRestRowsRead = 200

// axisRestWord is what rows, the newest first, said last of the filter;
// shared: several nodes may write into the list.
func axisRestWord(rows []notice.Entry, axis, host string, shared bool) bool {
	for _, e := range rows {
		if e.Str("axis") != axis || shared && e.Str("host") != host {
			continue
		}
		return e.Bool("resting")
	}
	return false
}

// axisDBView is what the country tab and the ASN tab say of the databases
// their filters go by.
type axisDBView struct {
	// GeoWhy / ASNWhy: what is the matter with the database, "" for one that
	// is fine.
	GeoWhy, ASNWhy string
	// GeoRests / ASNRests: the filter is set to do something, and rests.
	GeoRests, ASNRests bool
	// GeoStill / ASNStill: it will from the next render on.  The database went
	// after the last one, and nginx's configuration has the rules yet.
	GeoStill, ASNStill bool
}

// axisDBViewOf looks at the files, as the render does -- the daemon may have a
// database open that is gone -- and only at the ones the tab speaks of: the
// ASN database on both, for the link-preview fetchers' check.
func axisDBViewOf(tab string, s settings.Settings, lang i18n.Lang) (v axisDBView) {
	if tab != "geo" && tab != "asn" {
		return v
	}
	left, known := nginxconf.LeftOut(nginxconf.LiveOutputDir(s))
	view := func(path string, why, leftOut error, inUse bool) (reason string, rests, still bool) {
		if why == nil && inUse {
			why = leftOut
		}
		rests = why != nil && inUse
		return axisDBReason(lang, path, why), rests, rests && known && leftOut == nil
	}
	if tab == "geo" {
		v.GeoWhy, v.GeoRests, v.GeoStill = view(s.IPGeo.MMDBPath, ipgeo.CountryDBUsable(s.IPGeo.MMDBPath), left.Country, s.Nginx.Geo.InUse())
	}
	v.ASNWhy, v.ASNRests, v.ASNStill = view(s.IPGeo.MMDBASNPath, ipgeo.ASNDBUsable(s.IPGeo.MMDBASNPath), left.ASN, s.Nginx.Asn.InUse())
	return v
}

// customRuleRests answers, rule by rule, what is the matter with the databases
// a custom rule goes by, a line for each: without one the rule holds for
// nobody.  The files are looked at once however many rules are asked about, and
// not at all where none of them goes by one.
func (h *Handler) customRuleRests(lang i18n.Lang) func(settings.CustomRule) []string {
	s := h.cfg()
	note := func(key, path string, usable func(string) error, leftOut func(nginxconf.Resting) error) func() string {
		return sync.OnceValue(func() string {
			why := usable(path)
			if why == nil {
				left, _ := nginxconf.LeftOut(nginxconf.LiveOutputDir(*s))
				why = leftOut(left)
			}
			if why == nil {
				return ""
			}
			return i18n.Tf(lang, key, axisDBReason(lang, path, why))
		})
	}
	country := note("settings.cr.rests_geo", s.IPGeo.MMDBPath, ipgeo.CountryDBUsable, func(r nginxconf.Resting) error { return r.RulesCountry })
	network := note("settings.cr.rests_asn", s.IPGeo.MMDBASNPath, ipgeo.ASNDBUsable, func(r nginxconf.Resting) error { return r.RulesASN })
	return func(r settings.CustomRule) (notes []string) {
		byCountry, byNetwork := r.GoesBy()
		if byCountry && country() != "" {
			notes = append(notes, country())
		}
		if byNetwork && network() != "" {
			notes = append(notes, network())
		}
		return notes
	}
}

// axisDBReason says in the reader's language what is the matter with a
// database (ipgeo.CountryDBUsable, ASNDBUsable); "" for one that is fine.
func axisDBReason(lang i18n.Lang, path string, err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ipgeo.ErrNoDatabase):
		return i18n.T(lang, "settings.axis_db.none")
	case errors.Is(err, fs.ErrNotExist):
		return i18n.Tf(lang, "settings.axis_db.missing", path)
	}
	return i18n.Tf(lang, "settings.axis_db.unusable", err.Error())
}
