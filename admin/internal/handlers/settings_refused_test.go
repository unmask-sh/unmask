package handlers

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// inPagePost sends a settings form the way the page does (fetch, asking for
// JSON) and returns the status, the answer and the headers.
func inPagePost(t *testing.T, handler http.HandlerFunc, target, ctype, body string) (int, map[string]any, http.Header) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Accept", "application/json")
	rr := httptest.NewRecorder()
	handler(rr, asRole(req, user.RoleSuperadmin))
	out := map[string]any{}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("POST %s: %d, not JSON: %.200q", target, rr.Code, rr.Body.String())
	}
	return rr.Code, out, rr.Header()
}

const urlEncoded = "application/x-www-form-urlencoded"

// A form that cannot be saved is answered on the page that sent it, whatever
// its tab: what is wrong, and for a list the row.  Five tabs came back drawn
// from the saved settings, with everything typed into them gone, and the
// network tab lost what was not a list (a load balancer's box just ticked).
func TestARefusedFormIsAnsweredOnItsPage(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Nginx.AdminAllowedIPs = []string{"127.0.0.0/8", "192.0.2.0/24"}
	})
	form := func(tab, section string, change func(url.Values)) url.Values {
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
	for _, c := range []struct {
		name, section string
		form          url.Values
		says, field   string
		row           float64
	}{
		{"a rate-limit zone's path", "rate_limit", form("rate-limit", "rate_limit", func(f url.Values) {
			f["zone_0_name"], f["zone_0_rpm"], f["zone_0_burst"], f["zone_0_paths"] = []string{"api"}, []string{"5"}, []string{"2"}, []string{"^/api/("}
		}), "api", "zone_0_name", 0},
		{"a custom rule's condition", "custom-rules", url.Values{"cr_id": {""}, "cr_key": {"n1"}, "cr_label": {"scraper"}, "cr_enabled": {"1"}, "cr_action": {"deny"}, "cc_n1_kind": {"ja4"}, "cc_n1_values": {"not a ja4!"}}, "rule 1", "cr_id", 0},
		{"this host's id", "sites", url.Values{"host_id_mode": {"custom"}, "host_id": {"two words"}}, "This host's id", "", -1},
		{"the third address of a list", "network", form("network", "network", func(f url.Values) {
			f["admin_allowed_ips"] = []string{"127.0.0.0/8", "192.0.2.0/24", "192.0.2.999"}
		}), "192.0.2.999", "admin_allowed_ips", 2},
		{"the second load balancer", "network", form("network", "network", func(f url.Values) {
			f["lb_extra_id"], f["lb_extra_cidrs"] = []string{"one", "two"}, []string{"198.51.100.0/24", "nowhere"}
			f["lb_extra_header"], f["lb_extra_label"], f["lb_extra_enabled"] = []string{"", ""}, []string{"", ""}, []string{"1", "1"}
		}), "nowhere", "lb_extra_id", 1},
	} {
		before, err := os.ReadFile(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		code, got, hd := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section="+c.section, urlEncoded, c.form.Encode())
		msg, _ := got["error"].(string)
		if code != http.StatusUnprocessableEntity || !strings.Contains(msg, c.says) || got["to"] != nil {
			t.Errorf("%s: %d %v, want what is wrong with it", c.name, code, got)
		}
		field, _ := got["field"].(string)
		row, named := got["row"].(float64)
		if !named {
			row = -1
		}
		if field != c.field || row != c.row {
			t.Errorf("%s: the answer points at %q row %v, want %q row %v", c.name, field, row, c.field, c.row)
		}
		// The next page the operator opens is not told of it.
		if ck := hd.Values("Set-Cookie"); len(ck) != 0 {
			t.Errorf("%s: the answer sets %v", c.name, ck)
		}
		if after, _ := os.ReadFile(h.ConfigPath); !bytes.Equal(before, after) {
			t.Errorf("%s: config.yml changed", c.name)
		}
	}
}

// A form that is saved is answered with the address a plain post is sent to,
// and so is one that ran into another save: that page has to be drawn anew,
// over the settings as they are now, with the operator's rows on it.
func TestASavedFormIsToldWhereToGo(t *testing.T) {
	h := networkTabHandler(t, func(*settings.Settings) {})
	old := networkTabForm(t, draftPage(t, h, "network", nil))
	first := networkTabForm(t, draftPage(t, h, "network", nil))
	first.Set("admin_public_url", "https://one.example/unmask")
	code, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section=network", urlEncoded, first.Encode())
	to, _ := got["to"].(string)
	if code != http.StatusOK || !strings.HasPrefix(to, "/unmask/admin/settings/network/?saved=1&section=network") || got["error"] != nil {
		t.Fatalf("a save that went through: %d %v", code, got)
	}
	if cur, err := settings.Load(h.ConfigPath); err != nil || cur.Nginx.AdminPublicURL != "https://one.example/unmask" {
		t.Fatalf("the save is not in config.yml: %v", err)
	}

	old.Set("admin_public_url", "https://two.example/unmask")
	old.Add("metrics_allow_from", "192.0.2.5")
	code, got, hd := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section=network", urlEncoded, old.Encode())
	if to, _ = got["to"].(string); code != http.StatusOK || to != "/unmask/admin/settings/network/" {
		t.Fatalf("a save another one got ahead of: %d %v", code, got)
	}
	cookies := (&http.Response{Header: hd}).Cookies()
	if page := draftPage(t, h, "network", cookies); !strings.Contains(page, `value="192.0.2.5"`) || !strings.Contains(page, "https://one.example/unmask") {
		t.Error("the page it leads to lacks the operator's row, or the settings as they are now")
	}
}

// A site's own form is answered the same way.
func TestARefusedSiteFormIsAnsweredOnItsPage(t *testing.T) {
	e := withSiteRecord(t)
	f := e.form("theme")
	send := func(logo string) (int, map[string]any, http.Header) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for k, vs := range siteFormValues(f, false) {
			for _, v := range vs {
				_ = mw.WriteField(k, v)
			}
		}
		if logo != "" {
			w, err := mw.CreateFormFile("branding_logo_file", logo)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte("x"))
		}
		_ = mw.Close()
		return inPagePost(t, e.h.AdminBrandingSiteSave, f.action, mw.FormDataContentType(), buf.String())
	}
	code, got, hd := send("logo.exe")
	if msg, _ := got["error"].(string); code != http.StatusUnprocessableEntity || !strings.Contains(msg, "logo") || got["to"] != nil || len(hd.Values("Set-Cookie")) != 0 {
		t.Errorf("a logo of a kind not taken: %d %v, cookies %v", code, got, hd.Values("Set-Cookie"))
	}
	code, got, _ = send("")
	if to, _ := got["to"].(string); code != http.StatusOK || !strings.Contains(to, "/admin/settings/theme/?scope="+url.QueryEscape(formSite)+"&saved=1") {
		t.Errorf("the form without it: %d %v", code, got)
	}
}
