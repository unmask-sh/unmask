package handlers

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/advisor"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/outbound"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Same rationale as nginxconf's TestMain: the auto-from-UA bypass derivation
// and the names held to their vendor's addresses stay out of tests of other
// things.  Handlers render and match through nginxconf, so the pin applies
// here too.
func TestMain(m *testing.M) {
	// The handlers log through the standard logger, and under test they log
	// what they would in production: a rollup table the fixture never
	// created, an insert after the test closed its database.  Across the
	// package that is several hundred lines a run, and go test prints them
	// exactly when a test fails -- around the one line that says what did.
	// Dropped unless asked for; UNMASK_TEST_LOG=1 keeps them.  A test that
	// reads the log swaps the writer itself and restores what it found
	// (challenge_asset_test.go), so it is not affected.
	if os.Getenv("UNMASK_TEST_LOG") == "" {
		log.SetOutput(io.Discard)
	}
	restore := nginxconf.SetSnapshotDataAtForTests(func() time.Time { return time.Time{} })
	// No test re-executes the test binary.  The wizard's switch of database
	// schedules a syscall.Exec of os.Args a few seconds later, which starts
	// the whole suite over in place: in CI, over and over until the package
	// timed out, with nothing pointing at the cause.  The tests that pin the
	// trigger count the calls instead.
	scheduleReexecFn = func() {}
	// Nor does one render from the config.yml a wizard test leaves: most of
	// those name the default render directory, which as root is the host's
	// own.  The test of that render gives its config a directory and puts the
	// real function back.
	renderAfterSetupFn = func(string, string) (bool, error) { return false, nil }
	// Nor does a solve's record outlive its test.  It is written three seconds
	// after the call for the credential, for a page that did not report the pass
	// itself: into the database of whichever test runs then.  The tests of that
	// record keep a trigger of their own (graceTrigger).
	passTraceAfter = func(time.Duration, func()) {}
	// The ban candidates are computed behind the page, which waits two
	// seconds for them before it answers without a list.  A CI runner can
	// take longer than that over a test database, and every test that reads
	// the list off the page would then see the "being computed" notice
	// instead.  The tests wait for the list; the one test of the notice
	// sets the wait to zero itself.
	restoreWait := advisor.SetComputeWaitForTest(2 * time.Minute)
	// The renders here read the fail-safe marker from the package's render
	// dir as well as their own; the test host's must stay out of it.  The
	// same directory stands in for the host's /var/lib/unmask/nginx as the
	// home of the default ban list: a test that renders into a directory of
	// its own but leaves ban_file_path unset -- most of the settings saves
	// here -- writes the module's bypass list beside that, and as root
	// that was the host's own bypass-ip.txt.
	pkgDir, err := os.MkdirTemp("", "unmask-failsafe-")
	if err != nil {
		panic(err)
	}
	nginxconf.FailsafePackageDir = pkgDir
	settings.DefaultBanFilePath = filepath.Join(pkgDir, "banned.txt")
	// And as the directory a save renders into, where its config names none.
	settings.DefaultOutputDir = pkgDir
	// The tests' servers listen on loopback, which the outbound policy
	// refuses by default (internal/outbound); the suite opens it -- as a
	// test-only allowance, which a settings save in the suite cannot take
	// away.
	outbound.SetLoopbackForTests(true)
	// And they reach nothing else: a handler under test knows the hub, the
	// AI provider and the feeds by their real addresses whenever a test
	// names no other (communitybans' TestMain says what that once cost).
	outbound.SetOnlyLoopbackForTests(true)
	code := m.Run()
	_ = os.RemoveAll(pkgDir)
	restoreWait()
	restore()
	os.Exit(code)
}
