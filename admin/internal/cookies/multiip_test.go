package cookies

import (
	"strconv"
	"strings"
	"testing"
)

// A "~"-joined _bv list must verify for EVERY IP that has an entry (any-match),
// so a roaming client stays passed on each network it solved on, but must still
// reject an IP it never verified on.
func TestVerifyMultiIPAnyMatch(t *testing.T) {
	const secret, host = "s3cr3t", "example.com"
	const powValid, captchaValid, powDiff = 604800, 1209600, 18

	a := IssueValue(secret, "1.1.1.1", host, "captcha")                                  // 5G
	b := IssueValue(secret, "2.2.2.2", host, "captcha")                                  // wifi
	list := AppendEntry(AppendEntry("", a, DefaultBVMaxEntries), b, DefaultBVMaxEntries) // [b, a]

	if !Verify(list, secret, "1.1.1.1", host, powValid, captchaValid, powDiff) {
		t.Error("list must verify for IP 1.1.1.1 (entry a)")
	}
	if !Verify(list, secret, "2.2.2.2", host, powValid, captchaValid, powDiff) {
		t.Error("list must verify for IP 2.2.2.2 (entry b)")
	}
	if Verify(list, secret, "3.3.3.3", host, powValid, captchaValid, powDiff) {
		t.Error("list must NOT verify for an IP with no entry (no cross-IP grant)")
	}
	// host binding still holds across the list.
	if Verify(list, secret, "1.1.1.1", "other.com", powValid, captchaValid, powDiff) {
		t.Error("list must NOT verify for a different host")
	}
}

func TestAppendEntryCapAndDedup(t *testing.T) {
	const maxN = 8
	list := ""
	for i := 0; i < 12; i++ {
		list = AppendEntry(list, "e"+strconv.Itoa(i), maxN)
	}
	parts := strings.Split(list, "~")
	if len(parts) != maxN {
		t.Fatalf("list must cap at %d entries, got %d (%q)", maxN, len(parts), list)
	}
	if parts[0] != "e11" {
		t.Errorf("newest entry must be first, got %q", parts[0])
	}

	// re-appending the current front entry must not duplicate it.
	again := AppendEntry(list, "e11", maxN)
	cnt := 0
	for _, p := range strings.Split(again, "~") {
		if p == "e11" {
			cnt++
		}
	}
	if cnt != 1 {
		t.Errorf("appending an existing entry must not duplicate it: %q", again)
	}
	// empty entry is a no-op.
	if AppendEntry(list, "  ", maxN) != list {
		t.Error("appending a blank entry must be a no-op")
	}

	// cap is clamped to [1, maxVerifyEntries]: an oversized cap can't push the
	// list past the verifier ceiling, and a zero/negative cap floors at 1.
	big := ""
	for i := 0; i < 30; i++ {
		big = AppendEntry(big, "b"+strconv.Itoa(i), 999)
	}
	if n := len(strings.Split(big, "~")); n != maxVerifyEntries {
		t.Errorf("oversized cap must clamp to %d, got %d", maxVerifyEntries, n)
	}
	if got := AppendEntry("x~y~z", "w", 0); got != "w" {
		t.Errorf("cap<1 must clamp to 1, got %q", got)
	}
}

// What AppendEntry keeps of the client's cookie goes back in a Set-Cookie, on
// an answer nginx reads into a 4096-byte buffer.  An entry no verifier would
// take -- longer than the 80 bytes the module holds one to -- is not carried
// along, however the cookie is written; the entries a client can pass on are.
func TestAppendEntryDropsWhatNoVerifierTakes(t *testing.T) {
	const fresh = "1764460800.0123456789abcdef0123456789abcdef.captcha"
	valid := []string{
		"1764374400.fedcba9876543210fedcba9876543210.passthrough", // the longest kind
		"1764288000.fedcba9876543210.rebind",
		"1764201600.pow2.1z141z3.0",
		strings.Repeat("x", maxEntryLen), // at the limit: kept, the verifier's to refuse
	}
	for _, existing := range []string{
		strings.Repeat("A", 6000),
		strings.Repeat("A", maxEntryLen+1),
		strings.Repeat("A", 3000) + "~" + strings.Repeat("B", 3000),
		strings.Join(valid, "~") + "~" + strings.Repeat("A", 6000),
		strings.Repeat("A", 6000) + "~" + strings.Join(valid, "~"),
		strings.Repeat(strings.Repeat("A", 200)+"~", 40) + strings.Join(valid, "~"),
	} {
		got := AppendEntry(existing, fresh, DefaultBVMaxEntries)
		parts := strings.Split(got, "~")
		if parts[0] != fresh {
			t.Fatalf("the new entry is not first: %q", got)
		}
		for _, p := range parts {
			if len(p) > maxEntryLen {
				t.Errorf("an entry of %d bytes was carried along (cookie of %d bytes)", len(p), len(existing))
			}
		}
		for _, v := range valid {
			if strings.Contains(existing, v) != strings.Contains("~"+got+"~", "~"+v+"~") {
				t.Errorf("cookie of %d bytes: entry %q kept = %v", len(existing), v, strings.Contains(got, v))
			}
		}
	}
	// The most the list comes to: the cap's worth of entries at the limit.
	full := strings.Repeat(strings.Repeat("x", maxEntryLen)+"~", 64)
	if got := AppendEntry(full, fresh, 99); len(got) > maxVerifyEntries*(maxEntryLen+1) {
		t.Errorf("the list is %d bytes, more than %d entries of %d", len(got), maxVerifyEntries, maxEntryLen)
	}
}
