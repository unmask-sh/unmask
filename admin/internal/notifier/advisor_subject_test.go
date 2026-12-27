package notifier

import "testing"

// The digest's subject names the install the way every other alert's does: a
// mail filter on "[unmask:blog]" missed it.
func TestAdvisorDigestSubjectNamesTheSite(t *testing.T) {
	r := newBanRig(t)
	for site, want := range map[string]string{
		"":     "[unmask] 2 new ban candidate(s)",
		"blog": "[unmask:blog] 2 new ban candidate(s)",
	} {
		cfg := r.n.currentCfg()
		cfg.Sites = site
		r.n.SetConfig(cfg)
		r.n.AdvisorDigest(2, 5, "digest body")
		if _, mails := r.drain(); len(mails) != 1 || mails[0] != want {
			t.Errorf("site %q: mail subjects %q, want %q", site, mails, want)
		}
	}
}
