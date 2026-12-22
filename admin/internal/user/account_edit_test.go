package user

import (
	"context"
	"errors"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// sameProfileSaves: a profile saved with the address and the alert setting it
// already has is saved.  MariaDB answers such an UPDATE with "no rows" --
// it counts the rows it changed, SQLite those it matched -- which is not "no
// such account"; an account that is not there still is.
func sameProfileSaves(t *testing.T, d *db.DB) {
	r := New(d)
	ctx := context.Background()
	tag := stampTag(t, d, "same")
	for _, email := range []string{"", tag + "bob@example.com"} {
		u, err := r.CreateWithProfile(ctx, tag+"bob"+email, "first-password-1", RoleViewer, email, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.SetProfile(ctx, u.ID, email, true); err != nil {
			t.Errorf("address %q: the profile saved as it was: %v", email, err)
		}
		if err := r.SetProfile(ctx, u.ID, email, false); err != nil {
			t.Errorf("address %q: the profile saved with alerts on: %v", email, err)
		}
		if cur, err := r.GetByID(ctx, u.ID); err != nil || cur.Email.String != email || cur.AlertOptOut {
			t.Errorf("address %q: stored as %+v (%v)", email, cur, err)
		}
		if err := r.Delete(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		if err := r.SetProfile(ctx, u.ID, email, false); !errors.Is(err, ErrNotFound) {
			t.Errorf("address %q: the profile of a deleted account: %v, want ErrNotFound", email, err)
		}
	}
}

func TestSavingAProfileAsItWasSucceeds(t *testing.T) { sameProfileSaves(t, openStampDB(t)) }

func TestMariaDB_SavingAProfileAsItWasSucceeds(t *testing.T) {
	sameProfileSaves(t, openStampMariaDB(t))
}

// accountEditIsWhole: what the users page saves about an account is applied
// all together, or not at all when any part of it is refused; and a save of
// an account as it is succeeds and ends nobody's session.
func accountEditIsWhole(t *testing.T, d *db.DB) {
	r := New(d)
	ctx := context.Background()
	tag := stampTag(t, d, "edit")

	var others int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM unmask_user WHERE role = ? AND disabled = 0`, RoleSuperadmin).Scan(&others); err != nil {
		t.Fatal(err)
	}
	root, err := r.CreateWithProfile(ctx, tag+"root", "root-password-1", RoleSuperadmin, tag+"root@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := r.CreateWithProfile(ctx, tag+"bob", "first-password-1", RoleViewer, tag+"bob@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	get := func(id int64) User {
		t.Helper()
		u, err := r.GetByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return *u
	}

	// Everything at once.
	was, err := r.Update(ctx, bob.ID, AccountEdit{
		Role: RoleAdmin, Email: " " + tag + "robert@example.com ", AlertOptOut: true, PasswordLocked: true, NewPassword: "second-password-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := (AccountEdit{Role: RoleViewer, Email: tag + "bob@example.com"}); was != want {
		t.Errorf("the account before the edit: %+v, want %+v", was, want)
	}
	cur := get(bob.ID)
	if cur.Role != RoleAdmin || cur.Email.String != tag+"robert@example.com" || !cur.AlertOptOut || !cur.PasswordLocked {
		t.Errorf("the account after the edit: %+v", cur)
	}
	if err := CheckPassword(cur.PasswordHash, "second-password-2"); err != nil {
		t.Errorf("the new password: %v", err)
	}
	if cur.SessionStamp == bob.SessionStamp || cur.SessionGen != bob.SessionGen+1 {
		t.Error("a new password left the account's sessions running")
	}

	// As it is: nothing changes, and that is no error.
	asItIs := AccountEdit{Role: cur.Role, Email: cur.Email.String, AlertOptOut: cur.AlertOptOut, PasswordLocked: cur.PasswordLocked}
	if _, err := r.Update(ctx, bob.ID, asItIs); err != nil {
		t.Errorf("an edit with nothing changed: %v", err)
	}
	if now := get(bob.ID); now != cur {
		t.Errorf("an edit with nothing changed left\n%+v, want\n%+v", now, cur)
	}
	// Without a new password the sessions stay, whatever else changes.
	edit := asItIs
	edit.Role, edit.Email, edit.AlertOptOut, edit.PasswordLocked = RoleViewer, "", false, false
	if _, err := r.Update(ctx, bob.ID, edit); err != nil {
		t.Fatal(err)
	}
	now := get(bob.ID)
	if now.Role != RoleViewer || now.Email.Valid || now.AlertOptOut || now.PasswordLocked {
		t.Errorf("the account after the second edit: %+v", now)
	}
	if now.PasswordHash != cur.PasswordHash || now.SessionStamp != cur.SessionStamp || now.SessionGen != cur.SessionGen {
		t.Error("an edit without a password touched the password or the sessions")
	}

	// One part refused: none of it.
	refused := func(what string, id int64, e AccountEdit, want error) {
		t.Helper()
		was := get(id)
		if _, err := r.Update(ctx, id, e); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
		if is := get(id); is != was {
			t.Errorf("%s was refused, and left\n%+v, want\n%+v", what, is, was)
		}
	}
	refused("another account's address", bob.ID,
		AccountEdit{Role: RoleAdmin, Email: tag + "root@example.com", AlertOptOut: true, PasswordLocked: true, NewPassword: "third-password-3"}, ErrEmailTaken)
	if others == 0 {
		refused("the demotion of the last superadmin", root.ID,
			AccountEdit{Role: RoleViewer, Email: tag + "new@example.com", AlertOptOut: true, NewPassword: "third-password-3"}, ErrLastSuperadmin)
	}
	still := get(bob.ID)
	if _, err := r.Update(ctx, bob.ID, AccountEdit{Role: "owner", NewPassword: "third-password-3"}); err == nil {
		t.Error("a role that does not exist was accepted")
	}
	if is := get(bob.ID); is != still {
		t.Errorf("an invalid role left %+v, want %+v", is, still)
	}
	// The last superadmin's other fields can still be edited.
	if _, err := r.Update(ctx, root.ID, AccountEdit{Role: RoleSuperadmin, Email: tag + "root2@example.com"}); err != nil {
		t.Errorf("the superadmin's own address: %v", err)
	}

	if err := r.Delete(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Update(ctx, bob.ID, asItIs); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted account: %v, want ErrNotFound", err)
	}
}

func TestAccountEditIsAppliedWholeOrNotAtAll(t *testing.T) { accountEditIsWhole(t, openStampDB(t)) }

func TestMariaDB_AccountEditIsAppliedWholeOrNotAtAll(t *testing.T) {
	accountEditIsWhole(t, openStampMariaDB(t))
}
