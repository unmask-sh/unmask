package user

import (
	"context"
	"testing"
)

// Superadmins counts the accounts that can administer the install, and
// GetsAlerts is AlertRecipients' own condition, account by account.
func TestSuperadminsAndAlertAccounts(t *testing.T) {
	r := New(openStampDB(t))
	ctx := context.Background()
	want := map[string]bool{}
	for _, c := range []struct {
		name, role, email string
		optOut, suspended bool
	}{
		{"root", RoleSuperadmin, "root@example.com", false, false},
		{"second", RoleSuperadmin, "", false, false},
		{"gone", RoleSuperadmin, "gone@example.com", false, true},
		{"ann", RoleAdmin, "ann@example.com", false, false},
		{"quiet", RoleAdmin, "quiet@example.com", true, false},
		{"vera", RoleViewer, "vera@example.com", false, false},
	} {
		u, err := r.CreateWithProfile(ctx, c.name, "test-password-1", c.role, c.email, c.optOut)
		if err != nil {
			t.Fatal(err)
		}
		if c.suspended {
			if err := r.SetDisabled(ctx, u.ID, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, err := r.Superadmins(ctx); err != nil || n != 2 {
		t.Errorf("%d superadmins (%v), want the two that are not suspended", n, err)
	}
	mailed, err := r.AlertRecipients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range mailed {
		want[m.Email] = true
	}
	if len(want) != 2 {
		t.Fatalf("alerts go to %v, want two accounts", mailed)
	}
	all, err := r.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range all {
		if u.GetsAlerts() != want[u.Email.String] {
			t.Errorf("%s: GetsAlerts %v, the mail goes: %v", u.Username, u.GetsAlerts(), want[u.Email.String])
		}
	}
}
