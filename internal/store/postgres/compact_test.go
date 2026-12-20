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

func TestCompactDecoderRejectsMalformed(t *testing.T) {
	raw := []byte(`{"ok":true,"data":"` + strings.Repeat("abcdef", 100) + `"}`)
	compact, encoding, err := encodeCompactPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if encoding != compactEncodingFlate {
		t.Fatalf("encoding = %d, want flate", encoding)
	}
	trailing := append(append([]byte(nil), compact...), 0x00, 0x01)
	if _, err := decodeCompactPayload(encoding, trailing, nil); err == nil ||
		!strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("trailing compressed data error = %v, want trailing data rejection", err)
	}
	for _, corrupt := range [][]byte{{0xff}, {0x06, 0xff, 0xff, 0xff}} {
		if _, err := decodeCompactPayload(compactEncodingFlate, corrupt, nil); err == nil {
			t.Fatalf("corrupt flate %x accepted", corrupt)
		}
	}
	if _, err := decodeCompactPayload(99, compact, raw); err == nil {
		t.Fatal("unknown encoding accepted")
	}
	if _, err := decodeCompactPayload(compactEncodingLegacy, nil, nil); err == nil {
		t.Fatal("NULL legacy payload accepted")
	}
	if _, err := decodeCompactPayload(compactEncodingLegacy, nil, []byte(`{"bad":`)); err == nil {
		t.Fatal("invalid legacy JSON accepted")
	}
	if _, err := decodeCompactPayload(compactEncodingRaw, []byte{}, nil); err == nil {
		t.Fatal("empty audit payload accepted")
	}
	if _, err := decodeCompactPayload(compactEncodingRaw, []byte(`{"ok":true} trailing`), nil); err == nil {
		t.Fatal("trailing garbage raw payload accepted")
	}
	if _, err := decodeCompactPayload(compactEncodingRaw, []byte{0xff, 0xfe}, nil); err == nil {
		t.Fatal("invalid UTF-8 payload accepted")
	}
	if _, err := decodeCompactResponse(compactEncodingRaw, []byte(`not json`), nil); err == nil {
		t.Fatal("invalid idempotency response accepted")
	}
	if _, err := decodeCompactCanonical(compactEncodingRaw, []byte(`not json`), nil); err == nil {
		t.Fatal("invalid canonical batch bytes accepted")
	}

	// Expansion bomb: a tiny valid DEFLATE value expanding past the cap must
	// fail closed without unbounded allocation.
	bomb := make([]byte, compactMaxDecodedBytes+1024)
	for i := range bomb {
		bomb[i] = 'a'
	}
	bomb[0] = '"'
	bomb[len(bomb)-1] = '"'
	compactBomb, bombEnc, err := encodeCompactValue(bomb)
	if err != nil {
		t.Fatal(err)
	}
	if bombEnc != compactEncodingFlate || len(compactBomb) >= len(bomb)/4 {
		t.Fatalf("bomb fixture encoding=%d len=%d, want small flate", bombEnc, len(compactBomb))
	}
	if _, err := decodeCompactPayload(bombEnc, compactBomb, nil); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expansion bomb error = %v, want size cap rejection", err)
	}
}
