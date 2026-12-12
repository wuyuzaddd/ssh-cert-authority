package domain

import (
	"testing"
	"time"
)

func TestDeviceRevoked(t *testing.T) {
	// A missing device cannot be proven live, so the zero value is revoked
	// (fail-closed). Callers that already guard a lookup error never observe a
	// nil device being treated as usable.
	var nilDevice *Device
	if !nilDevice.Revoked() {
		t.Fatal("nil device reported not revoked, want fail-closed true")
	}

	device := &Device{}
	if device.Revoked() {
		t.Fatal("device without RevokedAt reported revoked")
	}

	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	device.RevokedAt = &now
	if !device.Revoked() {
		t.Fatal("device with RevokedAt reported active")
	}
}
