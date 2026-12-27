package domain_test

import (
	"context"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// TestT157HeartbeatThrottlePreservesStaleRefreshAndSkipsRecent writes the
// per-device heartbeat update at most once per minute so a busy 1k req/s load
// does not turn every authenticated request into a synchronous WAL commit,
// while still recording a stale or missing heartbeat.
func TestT157HeartbeatThrottlePreservesStaleRefreshAndSkipsRecent(t *testing.T) {
	h := newDeviceHarness(t)
	result := h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	fingerprint := sha256HexTest([]byte("-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----"))

	ctx := context.Background()
	if _, err := h.dev.AuthenticateDevice(ctx, result.DeviceToken, fingerprint); err != nil {
		t.Fatalf("authenticate initial: %v", err)
	}
	stored, err := h.store.GetDevice(ctx, devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastSeenAt == nil || !stored.LastSeenAt.Equal(h.now) {
		t.Fatalf("initial last_seen_at = %v, want %s", stored.LastSeenAt, h.now)
	}

	h.now = h.now.Add(20 * time.Second)
	if _, err := h.dev.AuthenticateDevice(ctx, result.DeviceToken, fingerprint); err != nil {
		t.Fatalf("authenticate recent: %v", err)
	}
	stored, err = h.store.GetDevice(ctx, devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastSeenAt == nil || !stored.LastSeenAt.Equal(h.now.Add(-20*time.Second)) {
		t.Fatalf("recent last_seen_at = %v, want unchanged initial value", stored.LastSeenAt)
	}

	h.now = h.now.Add(2 * time.Minute)
	if _, err := h.dev.AuthenticateDevice(ctx, result.DeviceToken, fingerprint); err != nil {
		t.Fatalf("authenticate stale: %v", err)
	}
	stored, err = h.store.GetDevice(ctx, devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastSeenAt == nil || !stored.LastSeenAt.Equal(h.now) {
		t.Fatalf("stale last_seen_at = %v, want refreshed %s", stored.LastSeenAt, h.now)
	}
}

// TestT157ApprovalActivityThrottlePreservesLifecycleFreshness verifies that
// last_approval_at is still recorded when missing/stale for the 60-day idle
// rule, but recent repeats do not emit a per-decision UPDATE commit.
func TestT157ApprovalActivityThrottlePreservesLifecycleFreshness(t *testing.T) {
	h := newDeviceHarness(t)
	h.enroll(devGUI, string(domain.ClientTypeWindowsGUI), subjHuman, h.issueToken(humanSpec(devGUI, domain.ClientTypeWindowsGUI)))
	ctx := context.Background()

	if err := h.dev.RecordApprovalActivity(ctx, devGUI); err != nil {
		t.Fatalf("record initial approval activity: %v", err)
	}
	stored, err := h.store.GetDevice(ctx, devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastApprovalAt == nil || !stored.LastApprovalAt.Equal(h.now) {
		t.Fatalf("initial last_approval_at = %v, want %s", stored.LastApprovalAt, h.now)
	}

	h.now = h.now.Add(10 * time.Minute)
	if err := h.dev.RecordApprovalActivity(ctx, devGUI); err != nil {
		t.Fatalf("record recent approval activity: %v", err)
	}
	stored, err = h.store.GetDevice(ctx, devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastApprovalAt == nil || !stored.LastApprovalAt.Equal(h.now.Add(-10*time.Minute)) {
		t.Fatalf("recent last_approval_at = %v, want unchanged initial value", stored.LastApprovalAt)
	}

	h.now = h.now.Add(2 * time.Hour)
	if err := h.dev.RecordApprovalActivity(ctx, devGUI); err != nil {
		t.Fatalf("record stale approval activity: %v", err)
	}
	stored, err = h.store.GetDevice(ctx, devGUI)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastApprovalAt == nil || !stored.LastApprovalAt.Equal(h.now) {
		t.Fatalf("stale last_approval_at = %v, want refreshed %s", stored.LastApprovalAt, h.now)
	}
}
