package domain

import (
	"crypto/rand"
	"fmt"
	"regexp"
)

// uuidPattern matches the canonical RFC 4122 form used by the contract:
// version 1-8 and variant 8/9/a/b.
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

// IsUUID reports whether s is a canonical contract UUID.
func IsUUID(s string) bool {
	return uuidPattern.MatchString(s)
}

// NewUUIDv4 returns a random RFC 4122 version 4 UUID in canonical form.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
