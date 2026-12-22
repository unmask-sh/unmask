package user

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// resetLinkEnds: a link mailed to set an account's password is good until the
// account is no longer the one it was sent for -- another password, another
// address, a suspension, or kept from changing its own password -- and no
// longer.  What changes none of that leaves the link in the owner's mailbox
// good, signing out included.
func resetLinkEnds(t *testing.T, d *db.DB) {
	r := New(d)
	ctx := context.Background()
	tag := stampTag(t, d, "link")
	hash, err := HashPassword("first-password-1")
	if err != nil {
		t.Fatal(err)
	}
	// edit is the edit page's save of u as it is, with one thing changed.
	edit := func(change func(e *AccountEdit)) func(u *User) error {
		return func(u *User) error {
			e := AccountEdit{Role: u.Role, Email: u.Email.String, AlertOptOut: u.AlertOptOut, PasswordLocked: u.PasswordLocked}
			change(&e)
			_, err := r.Update(ctx, u.ID, e)
			return err
		}
	}
	for i, c := range []struct {
		name   string
		change func(u *User) error
		ends   bool
	}{
		{"a password set", func(u *User) error { return r.SetPassword(ctx, u.ID, "second-password-2") }, true},
		{"another address", func(u *User) error { return r.SetProfile(ctx, u.ID, "new-"+u.Email.String, false) }, true},
		{"the address taken away", func(u *User) error { return r.SetProfile(ctx, u.ID, "", false) }, true},
		{"a suspension", func(u *User) error { return r.SetDisabled(ctx, u.ID, true) }, true},
		{"the lock on its password", func(u *User) error { return r.SetPasswordLocked(ctx, u.ID, true) }, true},
		{"an edit with a password", edit(func(e *AccountEdit) { e.NewPassword = "second-password-2" }), true},
		{"an edit with another address", edit(func(e *AccountEdit) { e.Email = "new-" + e.Email }), true},
		{"an edit that locks its password", edit(func(e *AccountEdit) { e.PasswordLocked = true }), true},

		{"a sign-out", func(u *User) error { return r.EndSessions(ctx, u.ID) }, false},
		{"the same password at a new cost", func(u *User) error { return r.RehashPassword(ctx, u.ID, "first-password-1") }, false},
		{"another role", func(u *User) error { return r.SetRole(ctx, u.ID, RoleViewer) }, false},
		{"the alert setting", func(u *User) error { return r.SetProfile(ctx, u.ID, u.Email.String, true) }, false},
		{"the address in capitals", func(u *User) error { return r.SetProfile(ctx, u.ID, strings.ToUpper(u.Email.String), false) }, false},
		{"re-enabling", func(u *User) error { return r.SetDisabled(ctx, u.ID, false) }, false},
		{"the lock lifted", func(u *User) error { return r.SetPasswordLocked(ctx, u.ID, false) }, false},
		{"an edit of the role", edit(func(e *AccountEdit) { e.Role = RoleViewer }), false},
		{"an edit with nothing changed", edit(func(*AccountEdit) {}), false},
	} {
		name := fmt.Sprintf("%s%d", tag, i)
		u, err := r.createRow(ctx, name, hash, RoleAdmin, name+"@example.com", false)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.IssueResetToken(ctx, u.ID, "the link of "+name, 3600); err != nil {
			t.Fatal(err)
		}
		if err := c.change(u); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		cur, err := r.GetByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if has := cur.HasResetLink(time.Now()); has == c.ends {
			t.Errorf("after %s the account holds a link: %v", c.name, has)
		}
		got, err := r.ConsumeResetToken(ctx, "the link of "+name)
		switch {
		case c.ends && !errors.Is(err, ErrNotFound):
			t.Errorf("after %s the link still redeems (%v)", c.name, err)
		case !c.ends && (err != nil || got.ID != u.ID):
			t.Errorf("after %s the link is dead: %v", c.name, err)
		}
	}

	// An administrator can send a link to an account that is locked: a save
	// of its edit page that leaves the lock on is no reason to end it.
	u, err := r.createRow(ctx, tag+"shared", hash, RoleAdmin, tag+"shared@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetPasswordLocked(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := r.IssueResetToken(ctx, u.ID, "the link of a locked account", 3600); err != nil {
		t.Fatal(err)
	}
	if u, err = r.GetByID(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := edit(func(e *AccountEdit) { e.Role = RoleViewer })(u); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ConsumeResetToken(ctx, "the link of a locked account"); err != nil {
		t.Errorf("a link sent to a locked account is dead after an edit that kept the lock: %v", err)
	}
}

func TestResetLinkEndsWithWhatItWasSentFor(t *testing.T) { resetLinkEnds(t, openStampDB(t)) }

func TestMariaDB_ResetLinkEndsWithWhatItWasSentFor(t *testing.T) {
	resetLinkEnds(t, openStampMariaDB(t))
}

// A link is good until its time is up, and an account without one, or with
// one whose time is up, holds none.
func TestHasResetLink(t *testing.T) {
	r := New(openStampDB(t))
	ctx := context.Background()
	u, err := r.Create(ctx, "alice", "first-password-1", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if u.HasResetLink(time.Now()) {
		t.Error("a new account holds a link")
	}
	if err := r.IssueResetToken(ctx, u.ID, "a link", 3600); err != nil {
		t.Fatal(err)
	}
	if u, err = r.GetByID(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if now := time.Now(); !u.HasResetLink(now) || !u.HasResetLink(now.Add(59*time.Minute)) || u.HasResetLink(now.Add(61*time.Minute)) {
		t.Errorf("a link for an hour: now %v, in 59 minutes %v, in 61 minutes %v",
			u.HasResetLink(now), u.HasResetLink(now.Add(59*time.Minute)), u.HasResetLink(now.Add(61*time.Minute)))
	}
}
