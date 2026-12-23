package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// Where config.yml cannot be written, the wizard says so and stays: nothing is
// made before that, so it can be finished once the file can be written.  The
// account was made first, which closed the wizard; the page with the reason was
// never shown, and what the options step had chosen -- no contact with
// unmask.sh, monitor mode -- was gone.
func TestSetupThatCannotSaveStaysOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory all the same")
	}
	h, token := optionsWizard(t)
	h.UserRepo = &user.Repository{DB: h.DB}
	if err := db.Migrate(h.DB); err != nil { // as the daemon does when it starts
		t.Fatal(err)
	}
	if res := wizardPost(h.AdminSetupSaveOptions, url.Values{"observe_only": {"1"}}, token, "admin.example.test"); res.StatusCode != http.StatusFound {
		t.Fatalf("options step: %d", res.StatusCode)
	}
	b, err := os.ReadFile(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	h.ConfigPath = filepath.Join(ro, "config.yml")
	if err := os.WriteFile(h.ConfigPath, b, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })

	loc := wizardPost(h.AdminSetupInstall, nil, token, "admin.example.test").Header.Get("Location")
	if !strings.Contains(loc, "err=") {
		t.Fatalf("the install answered %q, and nothing of an error", loc)
	}
	if n, err := h.UserRepo.Count(context.Background()); err != nil || n != 0 {
		t.Errorf("%d account(s) made (%v) though the settings cannot be saved", n, err)
	}
	page := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(setupTokenCookie(token))
		r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
		w := httptest.NewRecorder()
		h.SetupGate(h.AdminSetupIndex)(w, r)
		return w
	}
	if w := page(loc); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "config.yml") {
		t.Errorf("after the refusal: %d, on to %q; want the wizard with the reason", w.Code, w.Header().Get("Location"))
	}
	if readSetupToken() == "" {
		t.Error("the setup token is gone: the wizard cannot be finished")
	}

	// The operator puts it right and presses again.
	if err := os.Chmod(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	if loc := wizardPost(h.AdminSetupInstall, nil, token, "admin.example.test").Header.Get("Location"); strings.Contains(loc, "err=") {
		t.Fatalf("with the file writable the install answered %q", loc)
	}
	if n, err := h.UserRepo.Count(context.Background()); err != nil || n != 1 {
		t.Errorf("%d account(s) after the install (%v), want 1", n, err)
	}
	if o := h.cfg().Challenge.Default.ObserveOnly; o == nil || !*o {
		t.Error("monitor mode, chosen before the refusal, is not on")
	}
}
