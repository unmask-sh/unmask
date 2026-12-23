package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// EnsureSetupToken writes a setup token when the wizard is still to be run
// and there is none to run it with, and reports whether it did.
//
// The package's postinstall and the container's entrypoint write one beside
// the config file they make.  An install whose config.yml was there first --
// the operator's own, mounted into the container; the config volume kept and
// the data volume started over -- had none.  The wizard was shown all the
// same, since the database holds no admin account, went past the token step
// for want of a file, and answered every form with the same page again:
// hasValidSetupToken takes nothing for the token when there is no token.
//
// The caller is the daemon's start, once it knows that the wizard's turn is
// due (main.go).  Not a request: the absence of the file means "set up" to a
// start that finds the database away (SetupCompleted), so it is written only
// where an install has been seen to have no admin account, or has no database
// to ask.
//
// With UNMASK_OPEN_SETUP=1 the wizard needs none (hasValidSetupToken), and
// gets none.
func EnsureSetupToken() (minted bool, err error) {
	if os.Getenv("UNMASK_OPEN_SETUP") == "1" || readSetupToken() != "" {
		return false, nil
	}
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return false, err
	}
	// A new file (0600 from its first byte) renamed over the name: an empty
	// or unreadable one left there -- a disk that was full -- is replaced,
	// and a symbolic link is not followed.
	f, err := os.CreateTemp(filepath.Dir(SetupTokenPath), ".setup-token.*")
	if err != nil {
		return false, err
	}
	_, err = fmt.Fprintln(f, hex.EncodeToString(b))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), SetupTokenPath)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return false, err
	}
	return true, nil
}
