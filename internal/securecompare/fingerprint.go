// Package securecompare contains constant-time comparison helpers for security
// material such as mTLS certificate fingerprints.
package securecompare

import (
	"crypto/subtle"
	"strings"
)

// FingerprintEqual reports whether two certificate fingerprints match using a
// constant-time comparison. Fingerprints are normalized to lowercase and
// surrounding whitespace is ignored. Empty values never match.
func FingerprintEqual(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
