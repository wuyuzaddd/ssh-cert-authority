package domain

import (
	"encoding/binary"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

// KRLCAKey is one CA key section of an OpenSSH KRL: the CA's SSH wire public
// key and the certificate serials signed by that key that must be rejected.
type KRLCAKey struct {
	PublicKey ssh.PublicKey
	Serials   []uint64
}

// OpenSSH KRL constants from PROTOCOL.krl (current format, not the historic
// 4-byte magic). OpenSSH >= 9.4 refuses KRLs containing a signature section
// (type 4), so this encoder deliberately emits an unsigned KRL and relies on
// the authenticated mTLS transport for integrity.
const (
	krlMagic               = "SSHKRL\n\x00"
	krlFormatVersion       = 1
	krlSectionCertificates = 1
	krlCertTypeSerialList  = 0x20
	// krlSerialChunk bounds one serial-list string. A 10k-serial list is a
	// ~80 KiB SSH string; larger groups repeat the certificate section.
	krlSerialChunk = 10000
)

// EncodeKRL builds an unsigned OpenSSH KRL. Each CA key becomes a
// KRL_SECTION_CERTIFICATES section containing one or more sorted, deduplicated
// KRL_CERT_TYPE_SERIAL_LIST entries. No signature section is ever emitted.
func EncodeKRL(version int64, generatedAt time.Time, comment string, keys []KRLCAKey) ([]byte, error) {
	if version < 0 {
		return nil, fmt.Errorf("KRL version must be non-negative")
	}
	var out []byte
	out = append(out, []byte(krlMagic)...)
	out = appendUint32(out, krlFormatVersion)
	out = appendUint64(out, uint64(version))
	out = appendUint64(out, uint64(generatedAt.UTC().Unix()))
	out = appendUint64(out, 0) // flags
	out = appendString(out, nil)
	out = appendString(out, []byte(comment))

	for _, key := range keys {
		if key.PublicKey == nil {
			return nil, fmt.Errorf("KRL CA key is missing its public key")
		}
		serials := append([]uint64(nil), key.Serials...)
		slices.Sort(serials)
		serials = slices.Compact(serials)
		if len(serials) == 0 {
			continue
		}
		for start := 0; start < len(serials); start += krlSerialChunk {
			end := start + krlSerialChunk
			if end > len(serials) {
				end = len(serials)
			}
			var content []byte
			content = appendString(content, key.PublicKey.Marshal())
			content = appendString(content, nil) // reserved
			content = append(content, krlCertTypeSerialList)
			serialBytes := make([]byte, 8*(end-start))
			for i, serial := range serials[start:end] {
				binary.BigEndian.PutUint64(serialBytes[8*i:], serial)
			}
			content = appendString(content, serialBytes)
			out = append(out, krlSectionCertificates)
			out = appendString(out, content)
		}
	}
	return out, nil
}

func appendUint32(dst []byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}

func appendUint64(dst []byte, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return append(dst, b[:]...)
}

func appendString(dst, value []byte) []byte {
	dst = appendUint32(dst, uint32(len(value)))
	return append(dst, value...)
}
