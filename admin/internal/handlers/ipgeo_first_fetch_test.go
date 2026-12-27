package handlers

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The setup wizard has one switch for the GeoIP downloads and says that it
// can be changed in the settings.  The settings have one a file, for the
// monthly update, and left the first fetch of a missing file as the wizard
// had it: with the switches back on nothing was fetched, and with both off
// the daemon still went out for a file at its start.  The first fetch follows
// the two when they go on or off, and a save that changes neither leaves what
// the config says -- which fetches nothing while both are off.
func TestIPGeoSwitchesCarryTheFirstFetch(t *testing.T) {
	for _, c := range []struct {
		name                string
		fetch, country, asn bool // the config
		toCountry, toASN    bool // what is saved
		wantFetch           bool
	}{
		{"both off", true, true, true, false, false, false},
		{"the last one off", true, false, true, false, false, false},
		{"one off", true, true, true, true, false, true},
		{"back on", false, false, false, true, true, true},
		{"one back on", false, false, false, false, true, true},
		{"nothing changed, everything on", true, true, true, true, true, true},
		{"nothing changed, the first fetch off by hand", false, true, true, true, true, false},
		{"nothing changed, only the first fetch on", true, false, false, false, false, true},
	} {
		g := settings.IPGeo{AutoFetch: c.fetch, AutoUpdate: c.country, AutoUpdateASN: c.asn}
		form := url.Values{"ipgeo_mode": {"dbip"}, "ipgeo_asn_mode": {"dbip"}, "ipgeo_relay_list": {"1"}}
		if c.toCountry {
			form.Set("ipgeo_auto_update", "1")
		}
		if c.toASN {
			form.Set("ipgeo_auto_update_asn", "1")
		}
		r := httptest.NewRequest("POST", "/x", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if err := applyIPGeoForm(&g, r, i18n.LangEN); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if g.AutoUpdate != c.toCountry || g.AutoUpdateASN != c.toASN || g.AutoFetch != c.wantFetch {
			t.Errorf("%s: country %v, ASN %v, first fetch %v; want %v, %v, %v", c.name, g.AutoUpdate, g.AutoUpdateASN, g.AutoFetch, c.toCountry, c.toASN, c.wantFetch)
		}
		if want := c.wantFetch && (c.toCountry || c.toASN); g.FirstFetch() != want {
			t.Errorf("%s: a missing file is fetched at startup: %v, want %v", c.name, !want, want)
		}
	}
	// The wizard's switch says what is downloaded, and turns it all on.
	cur := settings.Settings{IPGeo: settings.IPGeo{AutoFetch: true}}
	o := wizardOptionsFromSettings(cur)
	if o.GeoIP {
		t.Error("the wizard shows the downloads as on where both updates are off")
	}
	o.GeoIP = true
	if applyWizardOptions(&cur, o); !cur.IPGeo.FirstFetch() || !cur.IPGeo.AutoUpdate || !cur.IPGeo.AutoUpdateASN {
		t.Errorf("switched on in the wizard: %+v", cur.IPGeo)
	}
}
