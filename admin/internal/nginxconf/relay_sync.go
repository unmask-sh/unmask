package nginxconf

import (
	"fmt"
	"os"

	"github.com/unmask-sh/unmask/admin/internal/relay"
)

// PullRelayFromFile installs a relay egress list handed over as a file, for
// hosts that cannot reach the hub (the bypass-IP document's -file path).
// A sidecar signature is checked when present and required where the policy
// asks for it (fileSignatureRequired), as for that document.
func (s *Sync) PullRelayFromFile(path string) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if sig, serr := os.ReadFile(path + FeedSigSuffix); serr == nil {
		if _, verr := VerifyFeedSignatureKeyID(body, sig); verr != nil {
			return fmt.Errorf("feed signature: %w", verr)
		}
	} else if s.fileSignatureRequired() {
		return fmt.Errorf("feed signature required but %s%s is missing", path, FeedSigSuffix)
	}
	t, err := relay.Ingest(s.dir(), body)
	if err != nil {
		return err
	}
	s.logf("relay list: %d prefixes in %d countries from %s", t.Prefixes, t.Countries, path)
	if s.RenderFunc != nil {
		if err := s.RenderFunc("relay"); err != nil {
			s.logf("relay list: render after import failed: %v", err)
		}
	}
	return nil
}
