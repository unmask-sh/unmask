package moduletrial

import (
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

type ext struct {
	id   uint16
	data []byte
}

// hello is a ClientHello record: TLS 1.2 by its own field, as every one says
// since.
func hello(ciphers []uint16, exts []ext) []byte {
	b := cryptobyte.NewBuilder(nil)
	b.AddUint8(22)
	b.AddUint16(0x0301)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(1)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x0303)
			b.AddBytes(make([]byte, 32))
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, 32)) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, c := range ciphers {
					b.AddUint16(c)
				}
			})
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
			if exts == nil {
				return
			}
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, e := range exts {
					b.AddUint16(e.id)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.data) })
				}
			})
		})
	})
	return b.BytesOrPanic()
}

// The fingerprints are those of nginx-module/src/ja4_build_test.c, whose
// hashes were made with sha256sum and with neither implementation.
func TestJA4OfAHello(t *testing.T) {
	sni := ext{0, []byte("\x00\x07\x00\x00\x04host")}
	h2 := ext{16, []byte("\x00\x0c\x02h2\x08http/1.1")}
	versions := ext{43, []byte("\x02\x03\x04")}
	algorithms := ext{13, []byte("\x00\x04\x04\x03\x08\x04")}
	for name, c := range map[string]struct {
		rec  []byte
		want string
	}{
		"a name and a protocol, TLS 1.2":       {hello([]uint16{0x1302, 0x1301}, []ext{sni, h2}), "t12d0202h2_62ed6f6ca7ad_000000000000"},
		"ciphers only":                         {hello([]uint16{0x1301}, nil), "t12i010000_0f2cb44170f4_000000000000"},
		"TLS 1.3 with signature algorithms":    {hello([]uint16{0x1301}, []ext{versions, algorithms}), "t13i010200_0f2cb44170f4_ef5f37ab036a"},
		"signature algorithms, but none in it": {hello([]uint16{0x1301}, []ext{versions, {13, []byte("\x00\x00")}}), "t13i010200_0f2cb44170f4_90f4629a5905"},
		"values put in at random": {hello([]uint16{0x3a3a, 0x1301}, []ext{{0x8a8a, nil}, {43, []byte("\x04\xfa\xfa\x03\x04")}, algorithms, {0xcaca, []byte{0}}}),
			"t13i010200_0f2cb44170f4_ef5f37ab036a"},
	} {
		got, err := ja4OfHello(c.rec)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, c.want)
		}
	}
	whole := hello([]uint16{0x1301}, []ext{sni, h2, versions, algorithms})
	for n := range whole {
		if got, err := ja4OfHello(whole[:n]); err == nil {
			t.Fatalf("the first %d of %d bytes: %q", n, len(whole), got)
		}
	}
}
