package devicetoken

import (
	"strings"
	"testing"
	"time"
)

const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newTestManager(t *testing.T, now time.Time) *Manager {
	t.Helper()
	m, err := NewManager([]byte("0123456789abcdef0123456789abcdef"), TTLs{
		Device:   time.Minute,
		Admin:    time.Minute,
		Approver: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m.WithClock(func() time.Time { return now })
}

// TestTokenLifetimesAreIndependent locks that device, admin and approver
// tokens each use their own configured lifetime. The approver token used to
// borrow the admin TTL, silently extending approval sessions.
func TestTokenLifetimesAreIndependent(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	ttls := TTLs{
		Device:   1 * time.Minute,
		Admin:    2 * time.Minute,
		Approver: 3 * time.Minute,
	}
	m, err := NewManager([]byte("0123456789abcdef0123456789abcdef"), ttls)
	if err != nil {
		t.Fatal(err)
	}
	m = m.WithClock(func() time.Time { return now })

	if got := m.TTLs(); got != ttls {
		t.Fatalf("TTLs() = %+v, want %+v", got, ttls)
	}

	deviceToken, deviceExpiry, err := m.IssueDeviceToken("d0000000-0000-4000-8000-000000000001", fp)
	if err != nil {
		t.Fatal(err)
	}
	adminToken, adminExpiry, err := m.IssueAdminToken("admin@corp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	approverToken, approverExpiry, err := m.IssueApproverToken("CORP\\alice", "d0000000-0000-4000-8000-000000000001", "WINDOWS_HELLO", fp)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		token   string
		expiry  time.Time
		wantTTL time.Duration
		verify  func() error
	}{
		{"device", deviceToken, deviceExpiry, ttls.Device, func() error {
			_, err := m.VerifyDeviceToken(deviceToken, fp)
			return err
		}},
		{"admin", adminToken, adminExpiry, ttls.Admin, func() error {
			_, err := m.VerifyAdminToken(adminToken)
			return err
		}},
		{"approver", approverToken, approverExpiry, ttls.Approver, func() error {
			_, err := m.VerifyApproverToken(approverToken, fp)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.expiry.Sub(now); got != tc.wantTTL {
				t.Fatalf("lifetime = %s, want %s", got, tc.wantTTL)
			}
			if err := tc.verify(); err != nil {
				t.Fatalf("verify: %v", err)
			}
			// The token must stop being accepted exactly at its own TTL, not
			// at another role's TTL.
			atExpiry := m.WithClock(func() time.Time { return tc.expiry })
			switch tc.name {
			case "device":
				if _, err := atExpiry.VerifyDeviceToken(tc.token, fp); err == nil {
					t.Fatal("device token accepted at expiry")
				}
			case "admin":
				if _, err := atExpiry.VerifyAdminToken(tc.token); err == nil {
					t.Fatal("admin token accepted at expiry")
				}
			case "approver":
				if _, err := atExpiry.VerifyApproverToken(tc.token, fp); err == nil {
					t.Fatal("approver token accepted at expiry")
				}
			}
		})
	}

	if ttls.Device == ttls.Admin || ttls.Device == ttls.Approver || ttls.Admin == ttls.Approver {
		t.Fatal("test must use three distinct lifetimes")
	}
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

// TestFingerprintBindingIsShared locks that device and approver tokens go
// through the same constant-time comparison: case/whitespace normalization
// applies to both, and a different value is rejected for both.
func TestFingerprintBindingIsShared(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	m := newTestManager(t, now)
	device := "d0000000-0000-4000-8000-000000000002"

	deviceToken, _, err := m.IssueDeviceToken(device, fp)
	if err != nil {
		t.Fatal(err)
	}
	approverToken, _, err := m.IssueApproverToken("CORP\\alice", device, "WINDOWS_HELLO", fp)
	if err != nil {
		t.Fatal(err)
	}

	presented := "  " + strings.ToUpper(fp) + "\n"
	if _, err := m.VerifyDeviceToken(deviceToken, presented); err != nil {
		t.Fatalf("device token should normalize the presented fingerprint: %v", err)
	}
	if _, err := m.VerifyApproverToken(approverToken, presented); err != nil {
		t.Fatalf("approver token should normalize the presented fingerprint: %v", err)
	}

	// A fingerprint that differs in exactly one character must be rejected for
	// both token kinds.
	near := fp[:len(fp)-1] + "e"
	if near == fp {
		t.Fatal("test fingerprint mutation did not change the value")
	}
	if _, err := m.VerifyDeviceToken(deviceToken, near); err == nil {
		t.Fatal("device token accepted a near-miss fingerprint")
	}
	if _, err := m.VerifyApproverToken(approverToken, near); err == nil {
		t.Fatal("approver token accepted a near-miss fingerprint")
	}
}

// TestTokenRolesAreNotInterchangeable covers replay of a token against a
// verifier it was not issued for.
func TestTokenRolesAreNotInterchangeable(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	m := newTestManager(t, now)
	device := "d0000000-0000-4000-8000-000000000002"

	deviceToken, _, err := m.IssueDeviceToken(device, fp)
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := m.IssueAdminToken("admin@corp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	approverToken, _, err := m.IssueApproverToken("CORP\\alice", device, "WINDOWS_HELLO", fp)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := m.VerifyApproverToken(deviceToken, fp); err == nil {
		t.Fatal("device token replayed as an approver token")
	}
	if _, err := m.VerifyAdminToken(deviceToken); err == nil {
		t.Fatal("device token replayed as an admin token")
	}
	if _, err := m.VerifyDeviceToken(adminToken, fp); err == nil {
		t.Fatal("admin token replayed as a device token")
	}
	if _, err := m.VerifyApproverToken(adminToken, fp); err == nil {
		t.Fatal("admin token replayed as an approver token")
	}
	if _, err := m.VerifyDeviceToken(approverToken, fp); err == nil {
		t.Fatal("approver token replayed as a device token")
	}
	if _, err := m.VerifyAdminToken(approverToken); err == nil {
		t.Fatal("approver token replayed as an admin token")
	}
}
