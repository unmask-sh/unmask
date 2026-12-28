package handlers

import (
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/cloudherd"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/safe"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The rule on herds from a cloud (package cloudherd): a crawler that goes by a
// browser's name and comes from dozens of one provider's addresses solves the
// proof of work with every one of them, and no axis has anything on any of
// them.  Its visitors are asked for a CAPTCHA as well.
//
// A pass is good for the whole site, whichever page it was earned on.  So the
// rule holds on every page of the challenge: whatever asked for it -- the
// operating mode, a protected path, a trap, a rate limit -- the CAPTCHA goes
// behind the proof of work (forHerd), and that proof is no pass by itself
// (cookies.CaptchaLegHost).  Were it only for the pages no other rule named, one
// that asks for the proof of work alone would be the way in.  What the operator
// says of the visitors themselves goes before it: a row of the ASN tab
// (herdableProvider), a custom rule (proofWillDo).
//
// The daemon alone knows of it: the module is told nothing, there is nothing
// to render, and a pass already held stays good for its time at its address.
// One of a proof of work is not carried to another (rebind).

// cloudHerdReason is the reason such a page is recorded under (forHerd); the
// entry behind it is the provider (forceEntry).
const cloudHerdReason = "cloud_herd"

// cloudHerd reports whether the visitor of r is one of a herd.  page says that
// the answer is a page of the challenge, with a proof of work to solve: it is a
// visit then, and counts towards one, at whatever address it was asked for.
// The challenge's own is anybody's to open, its previews as well, and a
// crawler that takes its proof of work from there is a visitor like any other.
// For any other answer the visitor is only looked up.
func (h *Handler) cloudHerd(r *http.Request, site string, page bool) bool {
	cfg := h.cfg()
	ua := r.Header.Get("User-Agent")
	if h.CloudHerds == nil || !nginxconf.CloudHerdActive(*cfg) || !herdableUA(ua) ||
		h.watched(r) || h.isAdminTestRoute(r) || proofWillDo(r, cfg.Nginx.CustomRules) {
		return false
	}
	ip := clientIP(r)
	provider, asn := h.herdableProvider(ip, cfg)
	if provider == nil {
		return false
	}
	now := time.Now()
	if !page {
		return h.CloudHerds.Holds(provider.ID, ua, now)
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	found, in := h.CloudHerds.See(cloudherd.Visit{
		Provider: provider.ID, ASN: asn, UA: ua, Addr: addr, Outside: fromOutside(r, site, cfg.Sites.ActiveDefined()),
	}, now)
	if found != nil {
		h.noticeCloudHerd(*found, provider.Label)
	}
	return in
}

// forHerd is what the rule makes of the page a visitor of a herd is shown: the
// chain, which ends in a CAPTCHA, and the reason the page is recorded under.
// That is the herd, unless a rule sent the visitor here and the page ended in a
// CAPTCHA already, asked for by the rule or by what stands behind it.  Neither
// the operating mode is such a rule nor the default action of the ASN tab or of
// the country tab: the page counts with those of ordinary visitors otherwise,
// whom the breaker looks for (forceEntry).
func (h *Handler) forHerd(r *http.Request, chain, reason, site string) (string, string) {
	if !chainEndsInCaptcha(chain) {
		return settings.RateChallengePoWThenCaptcha, cloudHerdReason
	}
	byDefault := reason == "none"
	if reason == "asn" || reason == "geo" {
		_, byDefault = h.forceEntry(r, reason, "", "", "", site)
	}
	if byDefault {
		reason = cloudHerdReason
	}
	return chain, reason
}

// proofWillDo: the custom rule that holds for the request asks for the proof of
// work alone, of visitors it names by their address, fingerprint, country,
// network or browser.  It was written for them, and is how one browser is kept
// out of the rule on herds.
//
// The rule's own action counts, and not what the page is made by: behind a
// rate limit that is the rule's answer to too many requests, and anybody can
// open that page without having made them.  Nor does a rule count that holds on
// some paths only: the pass its proof makes opens the others.  (A host is no
// such matter: a pass is good at the one it was made for.)
func proofWillDo(r *http.Request, rules []settings.CustomRule) bool {
	id := strings.TrimSpace(r.Header.Get("X-Unmask-Rule"))
	at := slices.IndexFunc(rules, func(cr settings.CustomRule) bool { return cr.ID == id })
	if at < 0 || rules[at].Action != settings.RateChallengePoWOnly {
		return false
	}
	visitors := false
	for _, c := range rules[at].Conditions {
		switch c.Kind {
		case settings.CustomCondPath:
			return false
		case settings.CustomCondIP, settings.CustomCondJA4, settings.CustomCondCountry, settings.CustomCondASN, settings.CustomCondHosting, settings.CustomCondUA:
			visitors = true
		}
	}
	return visitors
}

// herdableUA: a browser's User-Agent that names no crawler, neither by a name
// nor by where to find who sends it ("ExampleEngine/1.0 (+https://...)"), which
// no browser puts in it.  One that says who it is can be told apart by that,
// and is the UA filter's to judge.
func herdableUA(ua string) bool {
	return len(ua) <= cloudherd.MaxUA && classify.IsKnownBrowser(ua) &&
		classify.LookupTag(ua) == "" && classify.SelfDeclaredBot(ua) == "" && !uaContact.MatchString(ua)
}

// uaContact: an address in a User-Agent, of a page or of a mailbox, with the
// name of a host in it.
var uaContact = regexp.MustCompile(`(?i)(?:https?://|[a-z0-9._%+-]@)(?:[a-z0-9-]+\.)+[a-z]{2,}`)

// herdableProvider is the provider whose network the address is on, and that
// network's AS number, when the rule on herds has a say there; nil elsewhere.
// It has none
//
//   - where no database tells networks apart;
//   - at an address no automatic ban goes on (ban.AutoBanRefused): one that is
//     not a visitor's own -- a relay's exit, a company gateway's, a CDN's, a
//     proxy's -- and one of a published crawler list, bypassed or resting; and
//   - on a network one of the operator's own rows is about -- a preset, an AS
//     number, an organization -- the ones that say skip among them, which is
//     how a provider is kept out of it.
//
// The paths kept out of the ASN filter are no part of this: a pass from one of
// them opens the others.
func (h *Handler) herdableProvider(ip string, cfg *settings.Settings) (*settings.HostingProvider, uint) {
	info, provider := h.cloudOf(ip)
	if provider == nil || info.Relay != "" || h.BanMgr.AutoBanRefused(ip, "") != "" {
		return nil, 0
	}
	if _, _, own := cfg.Nginx.Asn.ResolveRule(info.ASN, info.ASNOrg); own {
		return nil, 0
	}
	return provider, info.ASN
}

// cloudOf looks the address up: what the databases say of it, and the
// provider in the catalog its network is; nil without a database that tells
// networks apart, or for a network of nobody in it.
func (h *Handler) cloudOf(ip string) (ipgeo.Info, *settings.HostingProvider) {
	if h.IPGeo == nil || !h.IPGeo.ASNLoaded() {
		return ipgeo.Info{}, nil
	}
	info := h.IPGeo.LookupInfo(ip)
	return info, settings.HostingProviderOf(info.ASN, info.ASNOrg)
}

// fromOutside reports whether the visitor was sent here by a search engine,
// by another site or from an app, as people are, going by what the browser
// says: the Referer, which names a host that is neither the one asked for nor
// one of the operator's own sites, or -- a page can keep it back --
// Sec-Fetch-Site.  A visitor who typed the address or came by a bookmark was
// not, nor was one who follows the site's own links.
//
// Both headers are the client's to write.  A crawler that forges them is not
// found, and nobody is taken for one by them.
func fromOutside(r *http.Request, site string, own []string) bool {
	fetch := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if fetch == "same-origin" || fetch == "same-site" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(r.Header.Get("Referer")))
	if err != nil || u.Host == "" {
		return fetch == "cross-site"
	}
	bare := func(host string) string { return strings.TrimPrefix(normalizeSite(host), "www.") }
	from := bare(u.Host)
	if from == bare(site) {
		return false
	}
	for _, s := range own {
		if from == bare(s) {
			return false
		}
	}
	return true
}

// cloudHerdRow is a herd that is asked for a CAPTCHA now, on the ASN tab.
type cloudHerdRow struct {
	Provider string // the catalog's name for it
	Networks string // "AS45102, AS37963"
	Browser  string // the User-Agent in words
	UA       string // as sent
	// Addresses in the day up to LastMet, and how many of them were sent by a
	// search engine or another site.
	Addresses, Outside int
	Since, LastMet     int64  // unix seconds
	Hunt               string // the bot hunt's query for its events
	Deny               string // the custom rules' query for one that refuses it
}

// cloudHerdList is the ASN tab's list of them.
type cloudHerdList struct {
	Rows []cloudHerdRow
	More int // the ones past cloudHerdRowsMax
}

// cloudHerdRowsMax is how many herds the tab lists, the ones found last.  A
// site meets no hundred of them by itself: somebody with a cloud's addresses
// is changing the User-Agent, and one line says as much.
const cloudHerdRowsMax = 100

// cloudHerdList lists the herds asked for a CAPTCHA now; none while the rule
// is off, waits for the operator's review, or rests for want of a database,
// and none that a row of the tab has taken over since it was found.
func (h *Handler) cloudHerdList(lang i18n.Lang) (list cloudHerdList) {
	cfg := h.cfg()
	if h.CloudHerds == nil || !nginxconf.CloudHerdActive(*cfg) || h.IPGeo == nil || !h.IPGeo.ASNLoaded() {
		return list
	}
	for _, f := range h.CloudHerds.Herds(time.Now()) {
		provider := settings.HostingProviderByID(f.Provider)
		if provider == nil || rowTookOver(cfg.Nginx.Asn, f) {
			continue
		}
		if len(list.Rows) == cloudHerdRowsMax {
			list.More++
			continue
		}
		row := cloudHerdRow{
			Provider: provider.Label, Browser: classify.UASummary(f.UA), UA: f.UA,
			Addresses: f.Addresses, Outside: f.Outside, Since: f.Since.Unix(), LastMet: f.LastMet.Unix(),
			Hunt: "?" + url.Values{"range": {"24h"}, "force_reason": {cloudHerdReason}, "ua": {f.UA}}.Encode(),
		}
		var names []string
		for _, n := range f.ASNs {
			names = append(names, "AS"+strconv.FormatUint(uint64(n), 10))
		}
		row.Networks = strings.Join(names, ", ")
		// Refused by both together: the browser alone is everybody's who uses
		// it, and the company's networks are its other customers' too.  All of
		// the company's: a herd moves on, to networks it has not come from yet.
		label := i18n.Tf(lang, "settings.asn.herd.rule_name", provider.Label, row.Browser)
		if utf8.RuneCountInString(label) > settings.CustomRuleLabelMax {
			label = provider.Label
		}
		row.Deny = settings.CustomRuleDraftQuery(settings.CustomRule{
			Label: label, Action: settings.GeoActionDeny,
			Conditions: []settings.CustomCondition{
				{Kind: settings.CustomCondHosting, Values: []string{provider.ID}},
				{Kind: settings.CustomCondUA, Values: []string{"^" + regexp.QuoteMeta(f.UA) + "$"}},
			},
		})
		list.Rows = append(list.Rows, row)
	}
	return list
}

// rowTookOver: the operator has since made a row for the herd's provider, or
// one for each of the AS numbers it came from, and its visitors get what that
// says (herdableProvider).  A row by the name of an organization is not seen
// here -- the herd does not keep the names -- and the herd stays on the list
// until its time is over.
func rowTookOver(asn settings.AsnConfig, f cloudherd.Herd) bool {
	if slices.ContainsFunc(asn.Providers, func(p settings.AsnProviderSel) bool { return p.Enabled && p.ID == f.Provider }) {
		return true
	}
	return len(f.ASNs) > 0 && !slices.ContainsFunc(f.ASNs, func(n uint) bool {
		return !slices.ContainsFunc(asn.Rules, func(r settings.AsnRule) bool { return r.Enabled && r.ASN == n && r.Org == "" })
	})
}

// noticeCloudHerd tells the operator of a herd that was found: from now on
// the visitors with that browser at that provider meet a CAPTCHA.
func (h *Handler) noticeCloudHerd(f cloudherd.Herd, provider string) {
	log.Printf("cloud herd: %d addresses of %s in a day with one browser, %d of them sent by another site or a search; its visitors are asked for a CAPTCHA (User-Agent %q)",
		f.Addresses, provider, f.Outside, f.UA)
	at := f.Since.Unix()
	e := notice.Entry{Kind: notice.KindCloudHerd, Severity: notice.SeverityInfo, CreatedAt: at,
		GroupKey: notice.HourKey(notice.KindCloudHerd, at), Detail: map[string]any{
			"provider": f.Provider, "ua": f.UA, "addresses": f.Addresses, "from_outside": f.Outside,
		}}
	if h.HostID != "" {
		e.Detail["host"] = h.HostID
	}
	// Not on the visitor's time: the database may be busy.
	safe.Go("cloud herd notice", func() { h.Notices.Write(e) })
}
