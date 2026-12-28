package moduletrial

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

// ja4OfHello is the JA4 fingerprint of a TCP connection that began with the
// TLS record rec, a ClientHello: what $client_ja4 has to say of it.  Written
// from the specification
// (https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md), and
// on purpose not from the module's own code, which it is held against.
func ja4OfHello(rec []byte) (string, error) {
	errShort := errors.New("not a whole ClientHello")
	s := cryptobyte.String(rec)
	var (
		recType, msgType uint8
		recVer, legacy   uint16
		record, body     cryptobyte.String
		session, compr   cryptobyte.String
		suites, exts     cryptobyte.String
	)
	if !s.ReadUint8(&recType) || recType != 22 || !s.ReadUint16(&recVer) || !s.ReadUint16LengthPrefixed(&record) ||
		!record.ReadUint8(&msgType) || msgType != 1 || !record.ReadUint24LengthPrefixed(&body) ||
		!body.ReadUint16(&legacy) || !body.Skip(32) ||
		!body.ReadUint8LengthPrefixed(&session) || !body.ReadUint16LengthPrefixed(&suites) ||
		!body.ReadUint8LengthPrefixed(&compr) {
		return "", errShort
	}
	if !body.Empty() && !body.ReadUint16LengthPrefixed(&exts) {
		return "", errShort
	}

	ciphers, err := uint16s(suites)
	if err != nil {
		return "", err
	}
	var (
		all, kept []string // every extension; those that go into the third part
		sigAlgs   []string
		sni, alpn = "i", "00"
		version   = legacy
	)
	for !exts.Empty() {
		var id uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&data) {
			return "", errShort
		}
		if isGrease(id) {
			continue
		}
		h := hex4(id)
		all = append(all, h)
		switch id {
		case 0: // server_name
			sni = "d"
			continue
		case 16: // application_layer_protocol_negotiation
			var list, first cryptobyte.String
			if data.ReadUint16LengthPrefixed(&list) && list.ReadUint8LengthPrefixed(&first) && len(first) > 0 {
				alpn = string(first[0]) + string(first[len(first)-1])
			}
			continue
		case 13: // signature_algorithms
			var list cryptobyte.String
			if !data.ReadUint16LengthPrefixed(&list) {
				return "", errShort
			}
			if sigAlgs, err = uint16s(list); err != nil {
				return "", err
			}
		case 43: // supported_versions
			var list cryptobyte.String
			if !data.ReadUint8LengthPrefixed(&list) {
				return "", errShort
			}
			version = 0
			for !list.Empty() {
				var v uint16
				if !list.ReadUint16(&v) {
					return "", errShort
				}
				if !isGrease(v) {
					version = max(version, v)
				}
			}
		}
		kept = append(kept, h)
	}
	tlsVersion, ok := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}[version]
	if !ok {
		tlsVersion = "00"
	}

	slices.Sort(ciphers)
	slices.Sort(kept)
	third := strings.Join(kept, ",")
	if len(sigAlgs) > 0 {
		third += "_" + strings.Join(sigAlgs, ",") // in the order the client sent them
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", tlsVersion, sni, min(len(ciphers), 99), min(len(all), 99), alpn,
		sha12(strings.Join(ciphers, ",")), sha12(third)), nil
}

// uint16s reads a list of 16-bit values, GREASE left out, as four hex digits
// each.
func uint16s(s cryptobyte.String) ([]string, error) {
	var out []string
	for !s.Empty() {
		var v uint16
		if !s.ReadUint16(&v) {
			return nil, errors.New("a list of 16-bit values with a byte too many")
		}
		if !isGrease(v) {
			out = append(out, hex4(v))
		}
	}
	return out, nil
}

// isGrease: the values a client puts in at random (RFC 8701), which the
// fingerprint leaves out.
func isGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func hex4(v uint16) string { return fmt.Sprintf("%04x", v) }

// sha12 is the first twelve hex digits of s's SHA-256, or twelve zeros for an
// empty list.
func sha12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}
