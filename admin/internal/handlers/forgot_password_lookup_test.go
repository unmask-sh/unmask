package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// hasResetToken: was a reset link issued for the account?
func hasResetToken(t *testing.T, h *Handler, id int64) bool {
	t.Helper()
	u, err := h.UserRepo.GetByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u.ResetToken.Valid && u.ResetToken.String != ""
}

// The forgot-password form takes a user name or an address.  The address was
// looked up first, and it is a profile field its owner fills in unchecked:
// an account that put another's user name there was the one found, and the
// account the name belongs to could not ask for its own link.  The name is
// looked up first now.
func TestForgotPasswordFindsTheUserNameBeforeAnAddress(t *testing.T) {
	h, stub := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	ctx := context.Background()
	boss, err := h.UserRepo.CreateWithProfile(ctx, "boss@example.com", "test-password-boss1", "superadmin", "boss-inbox@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	// Another account, whose address is the first one's user name.
	other, err := h.UserRepo.CreateWithProfile(ctx, "mallory", "test-password-mallory", "viewer", "boss@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	forgotPost(t, h, "boss@example.com", "en")
	mail := stub.waitMessage(t)
	if !strings.Contains(mail, "boss-inbox@example.com") {
		t.Errorf("the link did not go to the address of the account the name belongs to:\n%s", mail)
	}
	if !hasResetToken(t, h, boss.ID) || hasResetToken(t, h, other.ID) {
		t.Errorf("the link was issued for the wrong account (boss=%v other=%v)", hasResetToken(t, h, boss.ID), hasResetToken(t, h, other.ID))
	}
}

// An address still finds its account, when no account has it for a name.
func TestForgotPasswordStillTakesAnAddress(t *testing.T) {
	h, stub := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	carol, err := h.UserRepo.CreateWithProfile(context.Background(), "carol", "test-password-carol", "admin", "carol@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	forgotPost(t, h, "carol@example.com", "en")
	if mail := stub.waitMessage(t); !strings.Contains(mail, "carol@example.com") {
		t.Errorf("the link did not go to the account's address:\n%s", mail)
	}
	if !hasResetToken(t, h, carol.ID) {
		t.Error("no link was issued for the account the address belongs to")
	}
}

// A suspended account sets no password through a link: none is issued, and no
// mail says that it could.
func TestForgotPasswordIssuesNothingForASuspendedAccount(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	ctx := context.Background()
	dave, err := h.UserRepo.CreateWithProfile(ctx, "dave", "test-password-dave1", "admin", "dave@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.UserRepo.SetDisabled(ctx, dave.ID, true); err != nil {
		t.Fatal(err)
	}
	forgotPost(t, h, "dave", "en")
	if hasResetToken(t, h, dave.ID) {
		t.Error("a link was issued for a suspended account")
	}
	if err := h.UserRepo.SetDisabled(ctx, dave.ID, false); err != nil {
		t.Fatal(err)
	}
	forgotPost(t, h, "dave", "en")
	if !hasResetToken(t, h, dave.ID) {
		t.Error("no link was issued after the account was put back")
	}
}

// A phone's keyboard writes the first letter large, and the page answers the
// same whether an account was found or not: the case of an address does not
// count, as on MariaDB.  The mail goes to the address the account has.  Of two
// accounts whose addresses differ in nothing else, the one typed is meant.
func TestForgotPasswordTakesAnAddressInOtherCapitals(t *testing.T) {
	h, stub := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	carol, err := h.UserRepo.CreateWithProfile(context.Background(), "carol", "test-password-carol", "admin", "carol@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	forgotPost(t, h, "Carol@Example.com", "en")
	if mail := stub.waitMessage(t); !strings.Contains(mail, "carol@example.com") || strings.Contains(mail, "Carol@Example.com") {
		t.Errorf("the link did not go to the address the account has:\n%s", mail)
	}
	if !hasResetToken(t, h, carol.ID) {
		t.Error("no link was issued for the account")
	}

	caps, err := h.UserRepo.CreateWithProfile(context.Background(), "carol2", "test-password-carol2", "admin", "Carol@example.com", false)
	if err != nil {
		t.Skipf("the database holds no two addresses that differ in the case alone: %v", err)
	}
	for typed, want := range map[string]int64{"carol@example.com": carol.ID, "Carol@example.com": caps.ID, "CAROL@example.com": carol.ID} {
		if u, err := h.UserRepo.GetByEmail(context.Background(), typed); err != nil || u.ID != want {
			t.Errorf("%s finds %+v (%v), want the account %d", typed, u, err, want)
		}
	}
}
