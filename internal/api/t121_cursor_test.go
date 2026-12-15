package api

import (
	"encoding/base64"
	"testing"
)

func TestT121CursorDecodersRejectTrailingGarbage(t *testing.T) {
	requestCursor := base64.RawURLEncoding.EncodeToString([]byte(
		`{"created_at":"2026-12-15T08:00:00Z","request_id":"11111111-1111-4111-8111-111111111111"}garbage`))
	if _, err := decodeCursor(requestCursor); err == nil {
		t.Fatal("decodeCursor accepted trailing garbage")
	}

	deviceCursor := base64.RawURLEncoding.EncodeToString([]byte(
		`{"created_at":"2026-12-15T08:00:00Z","event_id":"e0000000-0000-4000-8000-000000000101"}{"x":1}`))
	if _, err := decodeDeviceEventCursor(deviceCursor); err == nil {
		t.Fatal("decodeDeviceEventCursor accepted trailing JSON/garbage")
	}

	validRequest := base64.RawURLEncoding.EncodeToString([]byte(
		`{"created_at":"2026-12-15T08:00:00Z","request_id":"11111111-1111-4111-8111-111111111111"}`))
	if _, err := decodeCursor(validRequest); err != nil {
		t.Fatalf("decodeCursor rejected valid cursor: %v", err)
	}
	validDevice := base64.RawURLEncoding.EncodeToString([]byte(
		`{"created_at":"2026-12-15T08:00:00Z","event_id":"e0000000-0000-4000-8000-000000000101"}`))
	if _, err := decodeDeviceEventCursor(validDevice); err != nil {
		t.Fatalf("decodeDeviceEventCursor rejected valid cursor: %v", err)
	}
}
