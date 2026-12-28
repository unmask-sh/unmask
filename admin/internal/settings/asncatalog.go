package settings

import (
	"slices"
	"strings"
)

// HostingProvider: one entry in the built-in catalog of well-known cloud /
// VPS / hosting / bulletproof networks.  An operator enables a provider (with
// an action) instead of hunting down its AS numbers by hand -- one provider
// spans many ASNs (Microsoft/Azure alone is a dozen+), so the match is by the
// autonomous-system ORGANIZATION name, which finds a network the provider adds
// later.  OrgPatterns are case-insensitive substrings tested against the ASN
// mmdb's autonomous_system_organization field.
//
// A name is enough only where nobody else has it.  Many a provider's belongs
// to its parent, whose offices, home lines and other services carry it too,
// or is part of an ordinary word: "AWS" is in half the towns of Poland, and
// "Amazon" in every company of the river's.  There the pattern is the whole of
// what the database calls the cloud, and ASNs names the networks that rent
// machines out, whatever they are called.  asncatalog_test.go lists the names
// that used to be caught.
//
// This same catalog powers four things: the preset table (enable a provider),
// the "block all data centers" bulk action (enable them all), the
// autocomplete suggestions on the custom org-rule input, and the hosting
// condition of a custom rule (CustomCondHosting).
type HostingProvider struct {
	ID          string   // stable identifier (config + UI); never renamed
	Label       string   // display name
	OrgPatterns []string // case-insensitive org-name substrings that identify this provider
	ASNs        []uint   // AS numbers that are the provider's whatever the ASN database calls them
	Aliases     []string // brand/nickname terms ABSENT from the org name (Azure, GCP, AWS...) -- used only to match a suggest query to this provider, never for the block decision
	Search      string   // what such a query looks for in the database, where that is wider than the first of OrgPatterns (SearchTerm)
	AddedIn     string   // release the provider joined the catalog (v-form); drives the "NEW" badge
	UpdatedIn   string   // last release that changed its patterns ("updated vX"); shown only
}

// Matches reports whether a network -- its AS number and organization name --
// belongs to the provider.
func (hp HostingProvider) Matches(asn uint, org string) bool {
	if asn != 0 {
		for _, n := range hp.ASNs {
			if n == asn {
				return true
			}
		}
	}
	return OrgMatchesAny(org, hp.OrgPatterns)
}

// SearchTerm is what a suggest query that names the provider (its label or an
// alias) looks for in the organization names: the word all its networks have,
// for the operator to choose among them.
func (hp HostingProvider) SearchTerm() string {
	if hp.Search != "" || len(hp.OrgPatterns) == 0 {
		return hp.Search
	}
	return hp.OrgPatterns[0]
}

// HostingProviders: the built-in catalog.  Order is UI display order (roughly
// by prevalence as a scraper source).  Patterns are deliberately broad enough
// to catch a provider's sub-brands but specific enough not to collide with
// unrelated orgs.  Verified against DB-IP and GeoLite2 ASN org strings.
// asnCatalogInitial: the release the first ASN provider catalog shipped in.
// Providers carrying this AddedIn are the founding batch; later additions get
// a newer version so an upgrading operator sees a "NEW" badge only on the
// genuinely-new entries.
const asnCatalogInitial = "v0.1.11"

// asnCatalogExact: the release that named the clouds more closely, so that a
// row stops at the machines a provider rents out, and added the hosts in
// Japan.
const asnCatalogExact = "v0.1.64"

var HostingProviders = []HostingProvider{
	// The last two of the numbers are the companies that run the regions in
	// China.
	{ID: "amazon", Label: "Amazon AWS", OrgPatterns: []string{"Amazon.com", "Amazon Data Services", "Amazon Technologies"},
		ASNs: []uint{16509, 14618, 8987, 55960, 135629}, Aliases: []string{"AWS", "EC2", "Lightsail"}, Search: "Amazon", AddedIn: asnCatalogInitial, UpdatedIn: asnCatalogExact},
	{ID: "microsoft", Label: "Microsoft / Azure", OrgPatterns: []string{"Microsoft"}, Aliases: []string{"Azure"}, AddedIn: asnCatalogInitial},
	// Every network of the parent is "Google LLC", the home lines of its fiber
	// business and the exits of its VPN among them.  The numbers are the
	// networks its published list of customer addresses (cloud.json) falls on:
	// all but the fiftieth part in AS15169, where the VPN is, and the crawlers.
	{ID: "google", Label: "Google Cloud", OrgPatterns: []string{"Google Cloud", "GOOGLE-CLOUD"},
		ASNs: []uint{396982, 43515, 19527, 139070, 139190}, Aliases: []string{"GCP", "GCE"}, Search: "Google", AddedIn: asnCatalogInitial, UpdatedIn: asnCatalogExact},
	{ID: "digitalocean", Label: "DigitalOcean", OrgPatterns: []string{"DigitalOcean"}, AddedIn: asnCatalogInitial},
	{ID: "ovh", Label: "OVH", OrgPatterns: []string{"OVH"}, AddedIn: asnCatalogInitial},
	{ID: "hetzner", Label: "Hetzner", OrgPatterns: []string{"Hetzner"}, AddedIn: asnCatalogInitial},
	// Linode is Akamai's cloud now, and the ASN databases name it after the
	// parent: GeoLite2 calls AS63949 "Akamai Connected Cloud", DB-IP "Akamai
	// Technologies, Inc." -- the name DB-IP gives Akamai's content-delivery
	// networks too, the ones most of Apple's iCloud Private Relay leaves from.
	// A bare "Akamai" pattern took in every one of them, so a site that turned
	// the provider on challenged the iPhones and Macs behind the relay.  The
	// AS number finds Linode under either name; "Akamai Connected Cloud" keeps
	// any network the cloud adds under its own.
	{ID: "linode", Label: "Linode / Akamai Cloud", OrgPatterns: []string{"Linode", "Akamai Connected Cloud"}, ASNs: []uint{63949}, AddedIn: asnCatalogInitial, UpdatedIn: "v0.1.51"},
	// Vultr operates as "The Constant Company"; "Choopa" is its former name (still
	// seen on legacy allocations) -- folded here so it is one provider, not two.
	{ID: "vultr", Label: "Vultr", OrgPatterns: []string{"Vultr Holdings", "Constant Company", "Choopa"}, ASNs: []uint{20473}, Aliases: []string{"Choopa"}, AddedIn: asnCatalogInitial, UpdatedIn: asnCatalogExact},
	// The cloud is one network; the others named "Oracle Corporation" are the
	// company's own.
	{ID: "oracle", Label: "Oracle Cloud", OrgPatterns: []string{"Oracle Cloud", "ORACLE-BMC"}, ASNs: []uint{31898}, Aliases: []string{"OCI"}, Search: "Oracle", AddedIn: asnCatalogInitial, UpdatedIn: asnCatalogExact},
	{ID: "alibaba", Label: "Alibaba Cloud", OrgPatterns: []string{"Alibaba Cloud", "Alibaba US", "Alibaba (US)", "Alibaba Advertising", "Aliyun"},
		ASNs: []uint{37963, 45102}, Aliases: []string{"Aliyun"}, Search: "Alibaba", AddedIn: asnCatalogInitial, UpdatedIn: asnCatalogExact},
	{ID: "tencent", Label: "Tencent Cloud", OrgPatterns: []string{"Tencent"}, AddedIn: asnCatalogInitial},
	{ID: "huawei", Label: "Huawei Cloud", OrgPatterns: []string{"Huawei Cloud", "Huawei International"}, ASNs: []uint{55990, 136907}, AddedIn: asnCatalogInitial, UpdatedIn: asnCatalogExact},
	{ID: "contabo", Label: "Contabo", OrgPatterns: []string{"Contabo"}, AddedIn: asnCatalogInitial},
	{ID: "leaseweb", Label: "Leaseweb", OrgPatterns: []string{"Leaseweb", "LeaseWeb"}, AddedIn: asnCatalogInitial},
	{ID: "scaleway", Label: "Scaleway / Online SAS", OrgPatterns: []string{"Scaleway", "Online SAS", "Online S.a.s."}, AddedIn: asnCatalogInitial},
	{ID: "ibm", Label: "IBM Cloud / SoftLayer", OrgPatterns: []string{"SoftLayer", "IBM Cloud"}, Aliases: []string{"SoftLayer"}, AddedIn: asnCatalogInitial},
	{ID: "gcore", Label: "G-Core", OrgPatterns: []string{"G-Core", "Gcore"}, AddedIn: asnCatalogInitial},
	{ID: "kamatera", Label: "Kamatera", OrgPatterns: []string{"Kamatera"}, AddedIn: asnCatalogInitial},
	{ID: "psychz", Label: "Psychz Networks", OrgPatterns: []string{"Psychz"}, AddedIn: asnCatalogInitial},
	// ColoCrossing was acquired by HostPapa; the ASN databases now carry the
	// parent's name on its networks (AS36352 etc.), so the pattern must match
	// "HostPapa" -- "ColoCrossing" no longer appears and counted 0.
	{ID: "colocrossing", Label: "ColoCrossing / HostPapa", OrgPatterns: []string{"HostPapa"}, AddedIn: asnCatalogInitial},
	// DB-IP calls the network "Splice Internet" now, and the old name found
	// nothing.
	{ID: "quadranet", Label: "QuadraNet", OrgPatterns: []string{"QuadraNet"}, ASNs: []uint{8100}, AddedIn: asnCatalogInitial, UpdatedIn: asnCatalogExact},
	{ID: "m247", Label: "M247", OrgPatterns: []string{"M247"}, AddedIn: asnCatalogInitial},
	// Hosts in Japan.  None of these networks has home lines on it: their
	// addresses are named after rented servers (vs.sakura.ne.jp,
	// static.xvps.ne.jp, static.cnode.io, vir.kagoya.net, secure.ne.jp).  An
	// access provider's hosting brand is not listed where the two share a
	// network.
	{ID: "sakura", Label: "SAKURA internet", OrgPatterns: []string{"SAKURA Internet"}, ASNs: []uint{7684, 9370, 9371}, AddedIn: asnCatalogExact},
	{ID: "xserver", Label: "Xserver", OrgPatterns: []string{"Xserver Inc"}, ASNs: []uint{131965}, AddedIn: asnCatalogExact},
	{ID: "gmo", Label: "GMO Internet / ConoHa", OrgPatterns: []string{"GMO Internet", "GMO GlobalSign Holdings"}, ASNs: []uint{7506}, Aliases: []string{"ConoHa", "GMO Cloud"}, AddedIn: asnCatalogExact},
	{ID: "idcf", Label: "IDC Frontier", OrgPatterns: []string{"IDC Frontier"}, ASNs: []uint{4694}, Aliases: []string{"IDCF"}, AddedIn: asnCatalogExact},
	{ID: "kddiweb", Label: "KDDI Web Communications", OrgPatterns: []string{"KDDI Web Communications"}, ASNs: []uint{9597}, Aliases: []string{"CPI"}, AddedIn: asnCatalogExact},
	{ID: "kagoya", Label: "KAGOYA JAPAN", OrgPatterns: []string{"KAGOYA JAPAN"}, ASNs: []uint{24282}, AddedIn: asnCatalogExact},
}

// ProvidersMatchingQuery returns catalog providers whose ID, label, or brand
// alias contains the query (case-insensitive).  This is the bridge that lets an
// operator type a product/brand name the ASN mmdb does not carry in its org
// strings -- "azure" -> Microsoft, "gcp" -> Google, "aws" -> Amazon -- so the
// suggest endpoint can look for the provider's name instead (SearchTerm).
// OrgPatterns themselves are intentionally NOT matched here: those are real
// org-name substrings, already found by the raw mmdb search.
func ProvidersMatchingQuery(q string) []HostingProvider {
	ql := strings.ToLower(strings.TrimSpace(q))
	if ql == "" {
		return nil
	}
	var out []HostingProvider
	for _, hp := range HostingProviders {
		if strings.Contains(strings.ToLower(hp.ID), ql) || strings.Contains(strings.ToLower(hp.Label), ql) {
			out = append(out, hp)
			continue
		}
		for _, a := range hp.Aliases {
			if strings.Contains(strings.ToLower(a), ql) {
				out = append(out, hp)
				break
			}
		}
	}
	return out
}

// HostingProviderOf is the catalog's provider a network belongs to, nil for a
// network of nobody in it.
func HostingProviderOf(asn uint, org string) *HostingProvider {
	for i := range HostingProviders {
		if HostingProviders[i].Matches(asn, org) {
			return &HostingProviders[i]
		}
	}
	return nil
}

// HostingProviderNamed is the catalog's provider that a person means by name:
// its id, its label, or a brand of its own (Aliases), in any case; nil for a
// name of nobody in the catalog.
func HostingProviderNamed(name string) *HostingProvider {
	name = strings.TrimSpace(name)
	for i := range HostingProviders {
		hp := &HostingProviders[i]
		if strings.EqualFold(name, hp.ID) || strings.EqualFold(name, hp.Label) ||
			slices.ContainsFunc(hp.Aliases, func(a string) bool { return strings.EqualFold(name, a) }) {
			return hp
		}
	}
	return nil
}

// HostingProviderIDs are the ids of the catalog, in its order.
func HostingProviderIDs() []string {
	ids := make([]string, len(HostingProviders))
	for i, hp := range HostingProviders {
		ids[i] = hp.ID
	}
	return ids
}

// HostingProvidersIn are the providers that the values of a custom rule's
// hosting condition stand for, in the catalog's order: every one of them for
// CustomHostingAny.
func HostingProvidersIn(values []string) []HostingProvider {
	if slices.Contains(values, CustomHostingAny) {
		return HostingProviders
	}
	var out []HostingProvider
	for _, hp := range HostingProviders {
		if slices.Contains(values, hp.ID) {
			out = append(out, hp)
		}
	}
	return out
}

// HostingProviderByID is the catalog's provider with the id, nil for none.
func HostingProviderByID(id string) *HostingProvider {
	for i := range HostingProviders {
		if HostingProviders[i].ID == id {
			return &HostingProviders[i]
		}
	}
	return nil
}

// OrgMatchesAny reports whether org (the ASN's organization name) contains any
// of the given case-insensitive patterns.  Shared by the daemon's ASN
// resolver and the render walk.
func OrgMatchesAny(org string, patterns []string) bool {
	if org == "" {
		return false
	}
	low := strings.ToLower(org)
	for _, p := range patterns {
		if p != "" && strings.Contains(low, strings.ToLower(p)) {
			return true
		}
	}
	return false
}
