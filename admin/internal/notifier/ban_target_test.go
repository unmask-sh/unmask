package notifier

import (
	"strings"
	"testing"
)

// A ban on a fingerprint has no address to name: the mail's subject, the text
// and the hour's summary name the fingerprint, and say that it is one.
func TestFingerprintBanIsNamedByTheFingerprint(t *testing.T) {
	const ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
	r := newBanRig(t)
	r.n.BanCreated("", ja4, "manual", "a tool", "op")
	posts, mails := r.drain()
	if len(posts) != 1 || posts[0].Event != EventBanCreated || posts[0].IP != "" {
		t.Errorf("the webhook got %+v", posts)
	}
	if len(mails) != 1 || mails[0] != "[unmask] BAN: JA4 "+ja4 {
		t.Errorf("mail subjects %q", mails)
	}
	r.n.BanCreated("203.0.113.7", ja4, "manual", "a tool", "op")
	if _, mails = r.drain(); len(mails) != 1 || mails[0] != "[unmask] BAN: 203.0.113.7" {
		t.Errorf("a ban on an address: mail subjects %q", mails)
	}

	text := formatBanText("", ja4, "manual", "a tool", "op", "blog")
	if strings.Contains(text, "ip:") || !strings.Contains(text, "`"+ja4+"`") {
		t.Errorf("the text of a ban on a fingerprint: %q", text)
	}
	if text = formatBanText("203.0.113.7", ja4, "manual", "a tool", "op", "blog"); !strings.Contains(text, "ip: `203.0.113.7`") {
		t.Errorf("the text of a ban on an address: %q", text)
	}

	// Past the hour's first few, the summary names what was held back.
	r = newBanRig(t)
	for i := 0; i <= banSentEach; i++ {
		r.n.BanCreated("", ja4, "manual", "a tool", "op")
	}
	r.drain()
	r.timers[0]()
	if posts, _ = r.drain(); len(posts) != 1 || len(posts[0].IPs) != 1 || posts[0].IPs[0] != "JA4 "+ja4 {
		t.Errorf("the summary: %+v", posts)
	}
}
