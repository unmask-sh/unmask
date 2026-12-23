package handlers

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// setupOpen: whether what waits for the setup may start.
func setupOpen(h *Handler) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	return h.WaitSetupComplete(ctx)
}

// What the operator chose in the wizard is in force when it ends.  Monitor
// mode was in config.yml alone: nginx's configuration was still the one that
// enforces, and the reload that follows an install loaded it.  And what the
// daemon does by itself waited for a restart nobody was told of.
func TestTheSetupEndsWithItsOptionsInForce(t *testing.T) {
	prev := renderAfterSetupFn
	renderAfterSetupFn = renderAfterSetup
	t.Cleanup(func() { renderAfterSetupFn = prev })
	monitors := regexp.MustCompile(`map \$host \$unmask_observe \{\s*default 1;`)

	for _, c := range []struct {
		name          string
		options       url.Values
		spoil         bool // the render directory cannot be written
		flags         string
		monitors      bool
		says, saysNot []string
	}{
		{"monitor mode", url.Values{"observe_only": {"1"}}, false, "?reload=1", true,
			[]string{"setup.done.reload"}, []string{"setup.done.render_failed", "setup.done.restart_required"}},
		{"as it was", url.Values{
			"comm_feed": {"1"}, "comm_liveness": {"1"}, "comm_country": {"1"},
			"comm_geoip": {"1"}, "comm_sync": {"1"}, "comm_version": {"1"},
		}, false, "", false,
			nil, []string{"setup.done.reload", "setup.done.render_failed", "setup.done.restart_required"}},
		{"nothing written", url.Values{"observe_only": {"1"}}, true, "?render=failed", false,
			[]string{"setup.done.render_failed"}, []string{"setup.done.reload"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, token := optionsWizard(t)
			// The setup notes the version it ran on; what came after that one
			// waits for a review.
			h.Version = "99.0.0"
			// The package renders when it is installed.
			s, err := settings.Load(h.ConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := nginxconf.RenderFor(s, "", h.Version, nginxconf.RenderCause{Kind: nginxconf.RenderByCLI}); err != nil {
				t.Fatal(err)
			}
			httpInc := filepath.Join(s.Nginx.OutputDir, "http.inc")
			if b, err := os.ReadFile(httpInc); err != nil || monitors.Match(b) {
				t.Fatalf("a new install does not start out enforcing (%v)", err)
			}
			if c.spoil {
				if err := os.RemoveAll(s.Nginx.OutputDir); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, s.Nginx.OutputDir, "")
			}
			if res := wizardPost(h.AdminSetupSaveOptions, c.options, token, "admin.example.test"); strings.Contains(res.Header.Get("Location"), "err=") {
				t.Fatalf("options step: %s", res.Header.Get("Location"))
			}
			if setupOpen(h) {
				t.Fatal("what waits for the setup starts before its last step")
			}
			to := wizardPost(h.AdminSetupInstall, nil, token, "admin.example.test").Header.Get("Location")
			if to != "/unmask/admin/setup/done"+c.flags {
				t.Fatalf("the wizard ends at %q, want the done page with %q", to, c.flags)
			}
			if !setupOpen(h) {
				t.Error("the setup is done, and what waits for it does not start")
			}
			if b, _ := os.ReadFile(httpInc); monitors.Match(b) != c.monitors {
				t.Errorf("nginx's configuration monitors: %v, want %v", !c.monitors, c.monitors)
			}
			if rec, ok := nginxconf.ReadRenderRecord(s.Nginx.OutputDir); c.monitors && (!ok || h.renderCauseText(i18n.LangEN, rec.Cause) != "the setup wizard") {
				t.Errorf("the reload notice would name %+v as the reason", rec.Cause)
			}

			page := donePage(t, h, to)
			for _, key := range c.says {
				if !strings.Contains(page, i18n.T(i18n.LangEN, key)) {
					t.Errorf("the done page does not say %s", key)
				}
			}
			for _, key := range c.saysNot {
				if strings.Contains(page, i18n.T(i18n.LangEN, key)) {
					t.Errorf("the done page says %s", key)
				}
			}
			// The gateway container's nginx reloads itself.
			h.updateSettingsInMemory(func(s *settings.Settings) { s.Gateway = settings.GatewayConfig{Upstream: "http://app:3000"} })
			if strings.Contains(donePage(t, h, to), i18n.T(i18n.LangEN, "setup.done.reload")) {
				t.Error("the gateway container's operator is told to reload nginx")
			}
		})
	}
}

func donePage(t *testing.T, h *Handler, to string) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, to, nil)
	r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
	w := httptest.NewRecorder()
	h.AdminSetupDone(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s: %d", to, w.Code)
	}
	b, _ := io.ReadAll(w.Result().Body)
	return string(b)
}

// The same where nobody opens a page of the admin afterwards: what waits for
// the setup looks for the account itself, and starts at the second look -- the
// wizard makes its own account a moment before its options are in force.
func TestTheWaitForTheSetupFindsTheAccount(t *testing.T) {
	was := setupAskEvery
	setupAskEvery = 20 * time.Millisecond
	t.Cleanup(func() { setupAskEvery = was })
	h, _ := optionsWizard(t)
	if err := db.Migrate(h.DB); err != nil {
		t.Fatal(err)
	}
	wait := func(d time.Duration) bool {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		return h.WaitSetupComplete(ctx)
	}
	if wait(200 * time.Millisecond) {
		t.Fatal("open before there is an account")
	}
	if _, err := user.New(h.DB).CreateWithHash(context.Background(), "cli", "x", user.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if wait(30 * time.Millisecond) {
		t.Error("open at the first look")
	}
	if !wait(10 * time.Second) {
		t.Error("an account made on the command line, and what waits for the setup never starts")
	}
}

// An install whose account was made with `unmask user create`, with the wizard
// never run, is set up as well: the first admin request finds the account.
func TestAnAccountFromTheCommandLineEndsTheSetup(t *testing.T) {
	h, _ := optionsWizard(t)
	if err := db.Migrate(h.DB); err != nil { // as the daemon does when it starts
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	if needed, _ := h.SetupNeeded(req); !needed || setupOpen(h) {
		t.Fatalf("needed=%v open=%v before there is an account", needed, setupOpen(h))
	}
	if _, err := user.New(h.DB).CreateWithHash(context.Background(), "cli", "x", user.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if needed, _ := h.SetupNeeded(req); needed || !setupOpen(h) {
		t.Errorf("needed=%v open=%v with an account", needed, setupOpen(h))
	}
}
