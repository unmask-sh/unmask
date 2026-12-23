package handlers

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// filesIn is what a directory holds, by name.
func filesIn(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
			out[e.Name()] = string(b)
		}
	}
	return out
}

// withFile is a form of the theme tab, with a logo picked in it when it has a
// name.
func withFile(t *testing.T, form url.Values, name string, content []byte) (ctype, body string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, vs := range form {
		for _, v := range vs {
			if err := mw.WriteField(k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	if name != "" {
		fw, err := mw.CreateFormFile("branding_logo_file", name)
		if err == nil {
			_, err = fw.Write(content)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	_ = mw.Close()
	return mw.FormDataContentType(), buf.String()
}

// A save that is refused after its form was read leaves the logo as it was:
// one to be cleared was gone, and a new one was already on the page that
// visitors get, with "not saved" on the screen.
func TestARefusedSaveLeavesTheLogo(t *testing.T) {
	dir := withTempLogoDir(t)
	logo := filepath.Join(dir, "logo.png")
	if err := os.WriteFile(logo, []byte("first"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Branding.Default.SiteName, s.Branding.Default.LogoPath = "First", logo
	})
	const save = "/unmask/admin/settings/save?section=appearance"
	named := func(n string) func(url.Values) {
		return func(f url.Values) { f.Set("branding_site_name", n) }
	}
	clearing := tabForm(t, h, "theme", "appearance", named("Third"))
	clearing.Set("branding_logo_clear", "1")
	putting := tabForm(t, h, "theme", "appearance", named("Fourth"))
	// Another tab saves the same field first.
	ctype, body := withFile(t, tabForm(t, h, "theme", "appearance", named("Second")), "", nil)
	if _, got, _ := inPagePost(t, h.AdminSettingsSave, save, ctype, body); !strings.Contains(got["to"].(string), "saved=1") {
		t.Fatalf("the first save: %v", got)
	}
	for _, c := range []struct {
		name, logo string
		form       url.Values
	}{{"a logo to be cleared", "", clearing}, {"a new logo", "new.png", putting}} {
		ctype, body = withFile(t, c.form, c.logo, []byte("second"))
		if _, got, _ := inPagePost(t, h.AdminSettingsSave, save, ctype, body); strings.Contains(got["to"].(string), "saved=1") {
			t.Fatalf("%s: the save was made over the other one", c.name)
		}
		if got := filesIn(t, dir); len(got) != 1 || got["logo.png"] != "first" {
			t.Errorf("%s, with the save refused: the directory holds %q", c.name, got)
		}
	}
	// The same form, once it is made over the settings as they are.
	ctype, body = withFile(t, tabForm(t, h, "theme", "appearance", named("Fourth")), "new.webp", []byte("second"))
	if _, got, _ := inPagePost(t, h.AdminSettingsSave, save, ctype, body); !strings.Contains(got["to"].(string), "saved=1") {
		t.Fatalf("the save: %v", got)
	}
	if got := filesIn(t, dir); len(got) != 1 || got["logo.webp"] != "second" {
		t.Errorf("after the save the directory holds %q", got)
	}
	// 4 MB and a byte: cut there, the logo was a broken image.
	ctype, body = withFile(t, tabForm(t, h, "theme", "appearance", named("Fifth")), "big.png", bytes.Repeat([]byte("x"), 4<<20+1))
	if code, got, _ := inPagePost(t, h.AdminSettingsSave, save, ctype, body); code != http.StatusUnprocessableEntity || !strings.Contains(got["error"].(string), "4 MB") {
		t.Errorf("a logo over the limit: %d %v", code, got)
	}
}

// certRows is the gateway's form with these rows: id, mode, certificate, key.
func certRows(rows ...[4]string) url.Values {
	f := oneCert("shop.example blog.example", "", settings.GatewayTLSUpload, nil)
	for _, k := range []string{"cert_id", "cert_mode", "cert_cert_pem", "cert_key_pem", "cert_domains", "cert_cert_path", "cert_key_path", "cert_chain_pem"} {
		f[k] = nil
	}
	for _, r := range rows {
		f["cert_id"], f["cert_mode"] = append(f["cert_id"], r[0]), append(f["cert_mode"], r[1])
		f["cert_cert_pem"], f["cert_key_pem"] = append(f["cert_cert_pem"], r[2]), append(f["cert_key_pem"], r[3])
		for _, k := range []string{"cert_domains", "cert_cert_path", "cert_key_path", "cert_chain_pem"} {
			f[k] = append(f[k], "")
		}
	}
	return f
}

// The pairs that are pasted: in place when the save is made and not before,
// and gone with their row.
func TestAPastedPairFollowsItsSave(t *testing.T) {
	h, cfgPath, uid := auditHandler(t)
	s := h.snapshotSettings()
	outDir := s.Nginx.OutputDir
	s.Gateway.Hostnames = settings.GatewayHostnames{Mode: settings.GatewayHostsCustom, Names: "shop.example blog.example"}
	if err := settings.Save(s, cfgPath); err != nil {
		t.Fatal(err)
	}
	h.SetSettings(s)
	now := time.Now()
	pair := func(name string) [2]string {
		c, k := selfSignedPEM(t, name, now.Add(-time.Hour), now.Add(365*24*time.Hour))
		return [2]string{c, k}
	}
	shop, blog, shop2 := pair("shop.example"), pair("blog.example"), pair("shop.example")
	pairs := func() map[string]string {
		out := map[string]string{}
		for n, b := range filesIn(t, outDir) {
			if strings.HasSuffix(n, ".crt") || strings.HasSuffix(n, ".key") || strings.Contains(n, ".tmp-") {
				out[n] = b
			}
		}
		return out
	}
	const up = settings.GatewayTLSUpload
	if loc := postGateway(t, h, certRows([4]string{"", up, shop[0], shop[1]}, [4]string{"new", up, blog[0], blog[1]})); !strings.Contains(loc, "saved=1") {
		t.Fatalf("two pasted pairs: %s", loc)
	}
	id := h.snapshotSettings().Gateway.Certificates[1].ID
	if got := pairs(); len(got) != 4 || got["gateway.crt"] != shop[0] || got["gateway-"+id+".key"] != blog[1] {
		t.Fatalf("the stored pairs (id %q): %q", id, got)
	}

	// The first pasted anew, the second with a key that is not its own.
	if loc := postGateway(t, h, certRows([4]string{"", up, shop2[0], shop2[1]}, [4]string{id, up, blog[0], shop[1]})); strings.Contains(loc, "saved=1") {
		t.Fatal("a key of another certificate was accepted")
	}
	if got := pairs(); len(got) != 4 || got["gateway.crt"] != shop[0] {
		t.Errorf("the save was refused, and nginx has the new pair: %d files, the old one %v", len(got), got["gateway.crt"] == shop[0])
	}

	// The second row deleted: its key does not stay behind.  The state from
	// before that names it still, and nginx would not start with it.
	before := restoreRow(t, h, uid, h.snapshotSettings())
	if loc := postGateway(t, h, certRows([4]string{"", up, "", ""})); !strings.Contains(loc, "saved=1") {
		t.Fatalf("one row deleted: %s", loc)
	}
	if got := pairs(); len(got) != 2 || got["gateway.key"] != shop[1] {
		t.Errorf("a deleted row leaves its pair: %d files", len(got))
	}
	rr := restore(h, uid, before)
	said := flashOf(t, rr)
	if want := i18n.Tf(i18n.LangEN, "audit.restored_certs_kept", "blog.example"); said != want {
		t.Errorf("the restore says %q, want %q", said, want)
	}
	if got := h.snapshotSettings().Gateway.Certificates; len(got) != 1 || got[0].ID != "" {
		t.Errorf("the restored state names a pair that is gone: %+v", got)
	}

	// A new row in place of the deleted first one: nothing was pasted into it.
	if loc := postGateway(t, h, certRows([4]string{"new", up, "", ""})); strings.Contains(loc, "saved=1") {
		t.Error("a new row took the pair of the one that was deleted")
	}
}

// A save from a page opened before another one's: what that one brought stays.
// The page's form has no row for a certificate added since, and its pair was
// deleted under it while config.yml went on naming it; a logo picked on the
// page was stored, and "saved" said, with the other save's in use.
func TestASaveFromAnOlderPageLeavesTheOtherOnesFiles(t *testing.T) {
	h, outDir := gatewayHandler(t)
	now := time.Now()
	pair := func(name string) [2]string {
		c, k := selfSignedPEM(t, name, now.Add(-time.Hour), now.Add(365*24*time.Hour))
		return [2]string{c, k}
	}
	shop, blog := pair("shop.example"), pair("blog.example")
	const up = settings.GatewayTLSUpload
	if loc := postGateway(t, h, certRows([4]string{"", up, shop[0], shop[1]})); !strings.Contains(loc, "saved=1") {
		t.Fatalf("the first certificate: %s", loc)
	}
	older := certRows([4]string{"", up, "", ""})
	older.Set("_base", baseOf(t, h))
	older.Set("upstream", "http://app:8080")
	if loc := postGateway(t, h, certRows([4]string{"", up, "", ""}, [4]string{"new", up, blog[0], blog[1]})); !strings.Contains(loc, "saved=1") {
		t.Fatalf("the certificate another tab adds: %s", loc)
	}
	if loc := postGateway(t, h, older); !strings.Contains(loc, "saved=1") {
		t.Fatalf("the save from the older page: %s", loc)
	}
	g := h.snapshotSettings().Gateway
	if len(g.Certificates) != 2 || g.Upstream != "http://app:8080" {
		t.Fatalf("the merged settings: %+v", g)
	}
	if missing := certWithoutFiles(g, outDir); missing != "" {
		t.Errorf("the pair of %s, added by the other save, is gone", missing)
	}

	// Both paste into the first row: this page the shop's certificate, renewed,
	// and the other save one for another name, or a source that is no file.
	id := g.Certificates[1].ID
	row := func(p [2]string) [][4]string {
		return [][4]string{{"", up, p[0], p[1]}, {id, up, "", ""}}
	}
	www, shop2 := pair("www.example"), pair("shop.example")
	for what, other := range map[string][][4]string{
		"another name":        row(www),
		"a source of its own": {{"", settings.GatewayTLSSelfSigned, "", ""}, {id, up, "", ""}},
	} {
		if loc := postGateway(t, h, certRows(row(shop)...)); !strings.Contains(loc, "saved=1") {
			t.Fatalf("%s, the state before: %s", what, loc)
		}
		older := certRows(row(shop2)...)
		older.Set("_base", baseOf(t, h))
		if loc := postGateway(t, h, certRows(other...)); !strings.Contains(loc, "saved=1") {
			t.Fatalf("%s, the other save: %s", what, loc)
		}
		before := filesIn(t, outDir)["gateway.crt"]
		if loc := postGateway(t, h, older); strings.Contains(loc, "saved=1") {
			t.Errorf("%s: the older page's certificate is not the one config.yml has, and the save said it was made", what)
		}
		if filesIn(t, outDir)["gateway.crt"] != before {
			t.Errorf("%s: the certificate of a refused save was put in place", what)
		}
	}
	// Nobody else has touched the row: a renewed certificate for the same name.
	if loc := postGateway(t, h, certRows(row(shop)...)); !strings.Contains(loc, "saved=1") {
		t.Fatalf("the state before: %s", loc)
	}
	renewed := certRows(row(shop2)...)
	renewed.Set("_base", baseOf(t, h))
	busy := certRows(row([2]string{})...)
	busy.Set("upstream", "http://app:8081")
	if loc := postGateway(t, h, busy); !strings.Contains(loc, "saved=1") {
		t.Fatalf("another save in between: %s", loc)
	}
	if loc := postGateway(t, h, renewed); !strings.Contains(loc, "saved=1") || filesIn(t, outDir)["gateway.crt"] != shop2[0] {
		t.Errorf("the renewed certificate, with another save in between: %s", loc)
	}

	// The logo: the older page's is a .png, the other save chose an .svg.
	dir := withTempLogoDir(t)
	put := func(name, content string, base string) string {
		f := url.Values{"branding_site_name": {"Shop"}, "branding_copy_preset": {settings.BrandingPresetFriendly}}
		if base != "" {
			f.Set("_base", base)
		}
		ctype, body := withFile(t, f, name, []byte(content))
		_, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section=appearance", ctype, body)
		return fmt.Sprint(got["to"])
	}
	if to := put("a.png", "first", ""); !strings.Contains(to, "saved=1") {
		t.Fatalf("the first logo: %s", to)
	}
	base := baseOf(t, h)
	if to := put("b.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"/>", ""); !strings.Contains(to, "saved=1") {
		t.Fatalf("the logo another tab picks: %s", to)
	}
	if to := put("c.png", "third", base); strings.Contains(to, "saved=1") {
		t.Errorf("the older page's logo is not in use, and the save said it was made: %s", to)
	}
	if got := filesIn(t, dir); len(got) != 1 || got["logo.svg"] == "" {
		t.Errorf("the directory of the logos holds %q", got)
	}
}

// baseOf is the version a settings page opened now carries, and remembers it
// as the page does.
func baseOf(t *testing.T, h *Handler) string {
	t.Helper()
	m := baseFieldRE.FindStringSubmatch(settingsPage(t, h, "retention", ""))
	if m == nil {
		t.Fatal("the page carries no _base")
	}
	return m[1]
}

// flashOf reads the message a redirect carries for the next page.
func flashOf(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	return readFlash(httptest.NewRecorder(), req, "/unmask", "err")
}
