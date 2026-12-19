package postgres

import (
	"bytes"
	"strings"
	"testing"
)

func TestCompactValueRoundTripAndEncodings(t *testing.T) {
	raw := []byte(`{"EventType":"REQUEST_RECEIVED","Payload":"` + strings.Repeat("abcdef", 200) + `"}`)
	compact, encoding, err := encodeCompactPayload(raw)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if encoding != compactEncodingFlate {
		t.Fatalf("encoding = %d, want flate for repetitive payload", encoding)
	}
	if len(compact) >= len(raw) {
		t.Fatalf("compact length %d >= raw %d", len(compact), len(raw))
	}
	decoded, err := decodeCompactPayload(encoding, compact, nil)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatal("decoded payload differs")
	}

	// A tiny incompressible value falls back to raw bytes without growing.
	tiny := []byte(`{}`)
	compact, encoding, err = encodeCompactPayload(tiny)
	if err != nil {
		t.Fatal(err)
	}
	if encoding != compactEncodingRaw || !bytes.Equal(compact, tiny) {
		t.Fatalf("tiny encoding=%d compact=%q, want raw", encoding, compact)
	}

	// Legacy rows (encoding 0) read the legacy column and compact columns are
	// ignored.
	legacy := []byte(`{"legacy":true}`)
	decoded, err = decodeCompactPayload(compactEncodingLegacy, nil, legacy)
	if err != nil || !bytes.Equal(decoded, legacy) {
		t.Fatalf("legacy decode = %q, %v", decoded, err)
	}
	if _, err := decodeCompactPayload(compactEncodingLegacy, nil, nil); err == nil {
		t.Fatal("NULL legacy payload accepted")
	}
	if _, err := decodeCompactPayload(99, compact, legacy); err == nil {
		t.Fatal("unknown encoding accepted")
	}
	if _, err := decodeCompactPayload(compactEncodingFlate, []byte{0xff, 0xff}, nil); err == nil {
		t.Fatal("truncated flate payload accepted")
	}
}
