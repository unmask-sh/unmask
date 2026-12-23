package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pointSetupToken points the setup token at a file in a new directory.
func pointSetupToken(t *testing.T) string {
	t.Helper()
	oldNew, oldLegacy := SetupTokenPath, legacySetupTokenPath
	SetupTokenPath, legacySetupTokenPath = filepath.Join(t.TempDir(), ".setup-token"), ""
	t.Cleanup(func() { SetupTokenPath, legacySetupTokenPath = oldNew, oldLegacy })
	return SetupTokenPath
}

// An install with no admin account and no token could not be set up: the
// wizard skipped the token step, and turned down every form after it without
// a word.  The start writes a token, and the wizard asks for it.
func TestEnsureSetupTokenOpensAWizardThatHadNone(t *testing.T) {
	h := newTestHandler(t)
	path := pointSetupToken(t)
	r := httptest.NewRequest(http.MethodGet, "/unmask/admin/setup/", nil)
	if needed, step := h.SetupNeeded(r); !needed || step == "token" || hasValidSetupToken(r) {
		t.Fatalf("without a token: SetupNeeded = (%v, %q), valid = %v: the dead end this test is about is no longer there", needed, step, hasValidSetupToken(r))
	}

	minted, err := EnsureSetupToken()
	if err != nil || !minted {
		t.Fatalf("EnsureSetupToken = (%v, %v), want one written", minted, err)
	}
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode() != 0o600 {
		t.Errorf("the token file is %v, want -rw-------", st.Mode())
	}
	token := readSetupToken()
	if len(token) != 36 {
		t.Errorf("the token is %d characters long, want the 36 the package's own has", len(token))
	}
	if _, step := h.SetupNeeded(r); step != "token" {
		t.Errorf("with a token written, the wizard starts at step %q, want the one that asks for it", step)
	}
	r.AddCookie(&http.Cookie{Name: SetupTokenCookieName, Value: token})
	if !hasValidSetupToken(r) {
		t.Error("the token written is not one the wizard takes")
	}

	// The one that is there stays: the operator may be typing it in.
	if minted, err := EnsureSetupToken(); minted || err != nil || readSetupToken() != token {
		t.Errorf("a second start: EnsureSetupToken = (%v, %v), the token changed = %v", minted, err, readSetupToken() != token)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".setup-token.*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// An empty file -- written on a full disk -- is as good as none, and a link
// at the name is replaced, not written through.
func TestEnsureSetupTokenReplacesWhatIsNoToken(t *testing.T) {
	path := pointSetupToken(t)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if minted, err := EnsureSetupToken(); !minted || err != nil || readSetupToken() == "" {
		t.Errorf("over an empty file: EnsureSetupToken = (%v, %v), token %q", minted, err, readSetupToken())
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if minted, err := EnsureSetupToken(); !minted || err != nil {
		t.Errorf("over a link: EnsureSetupToken = (%v, %v)", minted, err)
	}
	if b, err := os.ReadFile(target); err != nil || len(b) > 0 {
		t.Errorf("the link's target holds %q (%v): the token was written through it", b, err)
	}
}

// Nothing is written where the wizard is open without a token, and a
// directory that cannot be written is said, with nothing left in it.
func TestEnsureSetupTokenLeavesAlone(t *testing.T) {
	path := pointSetupToken(t)
	t.Setenv("UNMASK_OPEN_SETUP", "1")
	if minted, err := EnsureSetupToken(); minted || err != nil || setupTokenOnDisk() {
		t.Errorf("UNMASK_OPEN_SETUP=1: EnsureSetupToken = (%v, %v), on disk = %v", minted, err, setupTokenOnDisk())
	}
	t.Setenv("UNMASK_OPEN_SETUP", "")
	SetupTokenPath = filepath.Join(filepath.Dir(path), "missing", ".setup-token")
	if minted, err := EnsureSetupToken(); minted || err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("no directory to write to: EnsureSetupToken = (%v, %v)", minted, err)
	}
}
