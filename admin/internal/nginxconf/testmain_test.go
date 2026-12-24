package nginxconf

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/outbound"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The auto-from-UA derivation (autobypass.go) and the names held to their
// vendor's addresses (uagate.go) act wherever the address data carries a
// date, which every release's does.  Tests default it to "no dated data" --
// both off, the manual axis every pre-existing test specifies -- and tests
// OF the two give the data a date explicitly (pinDataAge).
func TestMain(m *testing.M) {
	restore := SetSnapshotDataAtForTests(func() time.Time { return time.Time{} })
	// The fail-safe marker counts from the package's render dir as well as
	// the render's own; a marker left on the test host must not make every
	// render in the suite the degraded one.
	pkgDir, err := os.MkdirTemp("", "unmask-failsafe-")
	if err != nil {
		panic(err)
	}
	FailsafePackageDir = pkgDir
	// A render writes the module's bypass list beside the ban file, and the
	// ban file a test names none of is the installed daemon's: run as root on
	// a host with unmask, the suite would replace the list its nginx reads.
	settings.DefaultBanFilePath = filepath.Join(pkgDir, "banned.txt")
	// The tests' servers listen on loopback, which the outbound policy
	// refuses by default (internal/outbound); the suite opens it -- as a
	// test-only allowance, which a settings save in the suite cannot take
	// away.
	outbound.SetLoopbackForTests(true)
	// And it reaches nothing else (outbound.SetOnlyLoopbackForTests): the
	// code under test knows the services it calls by their real addresses
	// whenever a test names no other, and a test that forgot to name one
	// has reached them (internal/communitybans' TestMain tells of one).
	outbound.SetOnlyLoopbackForTests(true)
	code := m.Run()
	_ = os.RemoveAll(pkgDir)
	restore()
	os.Exit(code)
}
