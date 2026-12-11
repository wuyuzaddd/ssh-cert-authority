package devicetoken

import (
	"strings"
	"testing"
	"time"
)

const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newTestManager(t *testing.T, now time.Time) *Manager {
	t.Helper()
	m, err := NewManager([]byte("0123456789abcdef0123456789abcdef"), time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return m.WithClock(func() time.Time { return now })
}

func TestDeviceTokenBinding(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	m := newTestManager(t, now)
	uuid := "d0000000-0000-4000-8000-000000000001"

	token, expiresAt, err := m.IssueDeviceToken(uuid, fp)
	if err != nil {
		t.Fatal(err)
	}
	if !expiresAt.After(now) {
		t.Fatal("expiry not in the future")
	}
	got, err := m.VerifyDeviceToken(token, fp)
	if err != nil || got != uuid {
		t.Fatalf("verify: got %q err %v", got, err)
	}
	if _, err := m.VerifyDeviceToken(token, strings.Repeat("a", 64)); err == nil {
		t.Fatal("token accepted with a different mTLS fingerprint")
	}
	if _, err := m.VerifyDeviceToken(token, fp); err != nil {
		t.Fatal(err)
	}
	// Admin verifier must reject a device token.
	if _, err := m.VerifyAdminToken(token); err == nil {
		t.Fatal("device token accepted as admin token")
	}
}

func TestTokenTamperAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	m := newTestManager(t, now)
	token, _, err := m.IssueDeviceToken("d0000000-0000-4000-8000-000000000001", fp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyDeviceToken(token+"x", fp); err == nil {
		t.Fatal("tampered token accepted")
	}

	later := m.WithClock(func() time.Time { return now.Add(2 * time.Minute) })
	if _, err := later.VerifyDeviceToken(token, fp); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestAdminToken(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	m := newTestManager(t, now)
	token, _, err := m.IssueAdminToken("admin@corp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := m.VerifyAdminToken(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "admin@corp.example.com" || claims.Role != roleAdmin {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := m.VerifyDeviceToken(token, fp); err == nil {
		t.Fatal("admin token accepted as device token")
	}
}

func TestApproverTokenBinding(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	m := newTestManager(t, now)
	device := "d0000000-0000-4000-8000-000000000002"
	token, _, err := m.IssueApproverToken("CORP\\alice", device, "WINDOWS_HELLO", fp)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := m.VerifyApproverToken(token, fp)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "CORP\\alice" || claims.DeviceUUID != device || claims.AMR != "WINDOWS_HELLO" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := m.VerifyApproverToken(token, strings.Repeat("a", 64)); err == nil {
		t.Fatal("approver token accepted with a different mTLS fingerprint")
	}
	if _, err := m.VerifyDeviceToken(token, fp); err == nil {
		t.Fatal("approver token accepted as device token")
	}
}
