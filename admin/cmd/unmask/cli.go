package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// usageError is a command line that asks for what the command does not have.
// main ends with 2 for it, as the flag package does for an unknown flag.
type usageError string

func (e usageError) Error() string { return string(e) }

// parseFlags reads the flags of a command that takes no other words.  The
// flag package stops at the first word that is no flag and leaves the rest,
// flags too, unread: `migrate status` applied the updates `-status` lists,
// and `db-prune rebuild -config copy.yml` worked on the live database.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	return noMoreWords(fs, fs.Args())
}

// noMoreWords refuses the words a command has no use for.
func noMoreWords(fs *flag.FlagSet, words []string) error {
	if len(words) == 0 {
		return nil
	}
	hint := fmt.Sprintf("`unmask %s -h` lists what it takes", fs.Name())
	if fs.Lookup(words[0]) != nil {
		hint = fmt.Sprintf("did you mean -%s?", words[0])
	}
	return usageError(fmt.Sprintf("unexpected argument %q: %s", words[0], hint))
}

// searchSbinForNginx adds the directories nginx may be in to a PATH that finds
// none.  sudo on Enterprise Linux leaves out /usr/local, cron both sbins: run
// from there, doctor passed nginx's checks over, and render-nginx, not knowing
// nginx's version, wrote another form of the rate limits than the daemon.  The
// package's scripts look there in the same way.
func searchSbinForNginx() {
	if _, err := exec.LookPath("nginx"); err != nil {
		_ = os.Setenv("PATH", os.Getenv("PATH")+":/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin")
	}
}

// openDB opens the database for a command that works with what is in it.
// To open a SQLite file that is not there is to create it, directories and
// all: a mistyped path left an empty database behind and said nothing.
func openDB(s settings.Settings) (*db.DB, error) {
	if noSQLiteFile(s.DB) {
		return nil, fmt.Errorf("no database at %s (db.sqlite_path): the daemon creates it when it starts, and so does `unmask migrate`", s.DB.SQLitePath)
	}
	return db.Open(s.DB)
}
