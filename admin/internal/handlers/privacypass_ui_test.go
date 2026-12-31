package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The privacy-pass settings tab must render its form fully.  A missing data key
// (.PrivacyPass.*) or a template error would silently truncate the page at HTTP
// 200, so assert the controls render, the configured issuer shows, AND the
// document closes.
func TestSettingsPrivacyPassTabRenders(t *testing.T) {
	h := newTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Nginx.AdvancedEnabled = true // master gate: gated tabs redirect when off
		s.Nginx.PrivacyPass = settings.PrivacyPassConfig{
			Enabled:              true,
			EnabledIssuerPresets: []string{"cloudflare"},
			Issuers:              []settings.PrivacyPassIssuer{{Name: "issuer.example", Key: "QUJD"}},
		}
	})
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/?tab=privacy-pass", nil)
	req.SetPathValue("tab", "privacy-pass")
	rr := httptest.NewRecorder()
	h.AdminSettingsIndex(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		`section=privacy-pass`,
		`name="enabled" value="1" checked`,             // Enabled=true → box pre-checked
		`name="pp_preset" value="cloudflare" checked`,  // enabled issuer preset
		`card-badge preset`,                            // preset section badge
		`card-badge custom`,                            // custom section badge
		`name="pp_issuer_name" value="issuer.example"`, // issuer row name field
		`>QUJD</textarea>`,                             // key in the row textarea
		`'pp-issuer-add').addEventListener('click'`,    // the add-row button's listener
		`id="pp-issuer-add"`,                           // ...and the button
		`</html>`,                                      // page must not truncate mid-template
	} {
		if !strings.Contains(body, want) {
			t.Errorf("privacy-pass tab render missing %q", want)
		}
	}
}

func TestApplyPrivacyPassForm(t *testing.T) {
	form := url.Values{}
	form.Set("enabled", "1")
	form.Add("pp_preset", "cloudflare") // checked issuer presets
	form.Add("pp_preset", "fastly")
	// Parallel-indexed name/key rows; an empty one is dropped.
	key := rsassaPSSSPKIForTest(t)
	form.Add("pp_issuer_name", "issuer.example")
	form.Add("pp_issuer_key", key)
	form.Add("pp_issuer_name", "   ")
	form.Add("pp_issuer_key", " ")
	form.Add("pp_issuer_name", "  b.example  ")
	form.Add("pp_issuer_key", "  "+key+"  ") // trimmed both sides
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	var c settings.PrivacyPassConfig
	if err := applyPrivacyPassForm(&c, req, i18n.LangEN); err != nil {
		t.Fatal(err)
	}

	if !c.Enabled {
		t.Error("enabled not set")
	}
	if len(c.Issuers) != 2 {
		t.Fatalf("want 2 issuers, got %d: %+v", len(c.Issuers), c.Issuers)
	}
	if c.Issuers[0] != (settings.PrivacyPassIssuer{Name: "issuer.example", Key: key}) {
		t.Errorf("issuer[0] = %+v", c.Issuers[0])
	}
	if c.Issuers[1] != (settings.PrivacyPassIssuer{Name: "b.example", Key: key}) {
		t.Errorf("issuer[1] = %+v (trim failed?)", c.Issuers[1])
	}
	if strings.Join(c.EnabledIssuerPresets, ",") != "cloudflare,fastly" {
		t.Errorf("EnabledIssuerPresets = %v, want [cloudflare fastly]", c.EnabledIssuerPresets)
	}

	// Unchecking enabled + no rows clears everything.
	req2 := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(url.Values{}.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := applyPrivacyPassForm(&c, req2, i18n.LangEN); err != nil {
		t.Fatal(err)
	}
	if c.Enabled || len(c.Issuers) != 0 || len(c.EnabledIssuerPresets) != 0 {
		t.Errorf("clear failed: enabled=%v issuers=%+v presets=%v", c.Enabled, c.Issuers, c.EnabledIssuerPresets)
	}
}

// A row no token can be verified with is refused where it stands.
func TestApplyPrivacyPassFormRefuses(t *testing.T) {
	key := rsassaPSSSPKIForTest(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := x509.MarshalPKIXPublicKey(&small.PublicKey) // rsaEncryption
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, key, field, says string }{
		{"", key, "pp_issuer_name", "no name"},
		{"https://issuer.example/", key, "pp_issuer_name", "https://issuer.example/"},
		{"issuer.example", "", "pp_issuer_key", "no key"},
		{"issuer.example", "not base64!", "pp_issuer_key", "not valid base64"},
		{"issuer.example", "QUJDREVG", "pp_issuer_key", "issuer.example"},
		{"issuer.example", base64.StdEncoding.EncodeToString(plain), "pp_issuer_key", "id-RSASSA-PSS"},
		{"issuer.example", rsassaPSSSPKIOf(t, &small.PublicKey), "pp_issuer_key", "1024 bits"},
	} {
		form := url.Values{"pp_issuer_name": {"fine.example", "", c.name}, "pp_issuer_key": {key, "", c.key}}
		req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		var at *listFieldError
		err := applyPrivacyPassForm(&settings.PrivacyPassConfig{}, req, i18n.LangEN)
		if !errors.As(err, &at) || at.Field != c.field || at.Row != 3 || !strings.Contains(at.Msg, c.says) {
			t.Errorf("%q, %.12q: %+v", c.name, c.key, err)
		}
	}
}
