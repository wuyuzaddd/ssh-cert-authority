package domain

import (
	"testing"
	"time"
)

func TestDeviceRevoked(t *testing.T) {
	var nilDevice *Device
	if nilDevice.Revoked() {
		t.Fatal("nil device reported revoked")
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
