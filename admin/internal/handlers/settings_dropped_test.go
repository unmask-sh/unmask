package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// tabForm is a settings tab's own form as a browser would post it, with one
// change made in it.
func tabForm(t *testing.T, h *Handler, tab, section string, change func(url.Values)) url.Values {
	t.Helper()
	for _, f := range parseForms(draftPage(t, h, tab, nil)) {
		if sectionOf(f.action) == section {
			v := f.values()
			change(v)
			return v
		}
	}
	t.Fatalf("tab %s has no form for %s", tab, section)
	return nil
}

// zoneRows puts named zones into the rate limit's form.
func zoneRows(f url.Values, rows ...[2]string) {
	for i, r := range rows {
		p := fmt.Sprintf("zone_%d_", i)
		f[p+"on"], f[p+"name"], f[p+"paths"], f[p+"rpm"], f[p+"burst"] = []string{"1"}, []string{r[0]}, []string{r[1]}, []string{"30"}, []string{"10"}
	}
}

// An entry that cannot be saved is refused by name.  Each of these was left
// out of a save that said it was made: the address list of one mistyped row
// admitted everybody, the zone and its limit were gone, the rule for one path
// of a country stood for the whole country, and no alert reached anybody.
func TestAnEntryThatCannotBeSavedIsRefused(t *testing.T) {
	h := networkTabHandler(t, func(*settings.Settings) {})
	for _, c := range []struct {
		name, tab, section string
		change             func(url.Values)
		says, field        string
	}{
		{"an address in quotes", "network", "network", func(f url.Values) { f["admin_allowed_ips"] = []string{`"192.0.2.0/24"`} }, "192.0.2.0/24", "admin_allowed_ips"},
		{"an address with a backslash", "network", "network", func(f url.Values) { f["metrics_allow_from"] = []string{`192.0.2.0\24`} }, "192.0.2.0", "metrics_allow_from"},
		{"a zone without a name", "rate-limit", "rate_limit", func(f url.Values) {
			zoneRows(f, [2]string{"first", "^/a/"}, [2]string{"", "^/b/"}, [2]string{"third", "^/c/"})
		}, "zone 2 has no name", "zone_1_name"},
		{"a zone whose name was cleared", "rate-limit", "rate_limit", func(f url.Values) {
			zoneRows(f, [2]string{"first", "^/a/"}, [2]string{"", ""})
			f["zone_1_was"] = []string{"second"}
		}, "zone 2 has no name", "zone_1_name"},
		{"a zone with a site and no name", "rate-limit", "rate_limit", func(f url.Values) {
			zoneRows(f, [2]string{"", ""})
			f["zone_0_site"] = []string{"shop.example.com"}
		}, "zone 1 has no name", "zone_0_name"},
		{"one zone too many", "rate-limit", "rate_limit", func(f url.Values) {
			rows := make([][2]string, 101)
			for i := range rows {
				rows[i] = [2]string{fmt.Sprintf("z%d", i), "^/a/"}
			}
			zoneRows(f, rows...)
		}, "100 zones at most", "zone_100_name"},
		{"a condition without a value", "custom-rules", "custom-rules", func(f url.Values) {
			f["cr_id"], f["cr_key"], f["cr_label"], f["cr_enabled"], f["cr_action"] = []string{""}, []string{"n1"}, []string{"scan"}, []string{"1"}, []string{"deny"}
			f["cc_n1_kind"], f["cc_n1_values"] = []string{"country", "path"}, []string{"CN", " "}
		}, "condition 2 (path)", "cr_id"},
		{"an alert address that is none", "notifications", "notifications", func(f url.Values) { f.Set("mail_to", "alerts@example.com; nobody") }, "nobody", ""},
	} {
		code, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section="+c.section, urlEncoded, tabForm(t, h, c.tab, c.section, c.change).Encode())
		msg, _ := got["error"].(string)
		field, _ := got["field"].(string)
		if code != http.StatusUnprocessableEntity || !strings.Contains(msg, c.says) || field != c.field {
			t.Errorf("%s: %d %v, want it named, and the row of %q", c.name, code, got, c.field)
		}
	}
}

func TestWhatALeftOutFieldMeans(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.RateLimit.Default.RequestsPerMin, s.RateLimit.Default.Burst = 7, 3
	})
	save := func(tab, section string, change func(url.Values)) settings.Settings {
		t.Helper()
		code, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section="+section, urlEncoded, tabForm(t, h, tab, section, change).Encode())
		if to, _ := got["to"].(string); code != http.StatusOK || !strings.Contains(to, "saved=1") {
			t.Fatalf("%s: %d %v", section, code, got)
		}
		s, err := settings.Load(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// A zone row with nothing in it is passed over, and the ones after it
	// stay: reading stopped there, and they were gone.  Nothing is what the
	// button adds, with the figures it has.  The figures of the limit for
	// everybody, emptied, are the ones their fields then show.
	page := settingsPage(t, h, "rate-limit", "")
	s := save("rate-limit", "rate_limit", func(f url.Values) {
		zoneRows(f, [2]string{"", ""}, [2]string{"second", "^/b/"}, [2]string{"third", "^/c/"})
		for _, field := range []string{"rpm", "burst"} {
			_, tag, _ := strings.Cut(page, `name="zone_X_`+field+`"`)
			_, v, _ := strings.Cut(tag, `value="`)
			v, _, _ = strings.Cut(v, `"`)
			f["zone_0_"+field] = []string{v}
		}
		f["axis_ip_rpm"], f["axis_ip_burst"] = []string{""}, []string{""}
	})
	if z := s.RateLimit.Zones; len(z) != 2 || z[0].Name != "second" || z[1].Name != "third" {
		t.Errorf("the zones after a blank row: %+v", z)
	}
	if d := s.RateLimit.Default; d.RequestsPerMin != settings.AxisSeedRPM("ip") || d.Burst != settings.AxisSeedBurst("ip") {
		t.Errorf("emptied figures were saved as %d and %d, want the ones the fields show (%d, %d)", d.RequestsPerMin, d.Burst, settings.AxisSeedRPM("ip"), settings.AxisSeedBurst("ip"))
	}
	// The addresses of a list as mail programs write one.
	s = save("notifications", "notifications", func(f url.Values) { f.Set("mail_to", "a@example.com; b@example.com c@example.com,d@example.com") })
	if to := s.Notifications.MailToResolved(); strings.Join(to, " ") != "a@example.com b@example.com c@example.com d@example.com" {
		t.Errorf("the alerts go to %q", to)
	}
}
