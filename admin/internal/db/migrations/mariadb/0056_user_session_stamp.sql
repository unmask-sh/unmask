-- 0056 user session stamp.  See the sqlite counterpart: 128 random bits per
-- account that a session cookie carries in place of the session generation,
-- so a cookie signed with the same admin_secret for another database's
-- account of the same id is refused, and drawn anew by a password change, a
-- suspension and a sign-out so those end every session the account holds.
-- '' on the existing rows until the account's first session draws one in Go
-- (no random-bytes function in every MariaDB we support).  session_gen stays
-- and is still advanced, for a downgrade.
--
-- IF NOT EXISTS: a database a development build already gave the column
-- takes this as done.
ALTER TABLE unmask_user
    ADD COLUMN IF NOT EXISTS session_stamp VARCHAR(32) NOT NULL DEFAULT ''
        COMMENT 'session stamp: 32 random hex digits a session cookie is refused without; drawn anew by a password change, a suspension and a sign-out; empty until the first session of the account after migration 0056'
        AFTER session_gen;
