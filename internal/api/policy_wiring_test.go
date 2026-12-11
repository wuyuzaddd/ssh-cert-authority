package api

import (
	"context"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestCreatePersistsPolicyRoutingAndSingleDeviceFields(t *testing.T) {
	h := newS5Harness(t, 1)
	h.policy.decision.ApproverFallback = 42 * time.Second
	h.policy.decision.SingleDeviceMode = true

	receipt := h.create(s5Approver1)
	stored, err := h.store.GetRequest(context.Background(), string(receipt.RequestID))
	if err != nil {
		t.Fatalf("load request: %v", err)
	}
	if stored.ApproverFallbackSeconds != 42 {
		t.Fatalf("fallback seconds = %d, want 42", stored.ApproverFallbackSeconds)
	}
	if !stored.SingleDeviceMode {
		t.Fatalf("single-device mode was not persisted from the policy decision")
	}
}

func TestPolicyFallbackControlsApproverWindow(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	target := "11111111-1111-4111-8111-111111111111"
	otherApprover := "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	req := &domain.Request{
		Status:    domain.StatusPending,
		CreatedAt: now,
		Audit: domain.AuditContext{
			SubjectUUID:        target,
			ApproverDeviceUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		},
		RequiredApprovals:       1,
		ApproverFallbackSeconds: 42,
		ApproverFallbackEnabled: true,
	}
	device := &domain.Device{
		UUID:        otherApprover,
		SubjectUUID: target,
		ClientType:  domain.ClientTypeWindowsGUI,
	}

	if canApproveRequest(req, device, nil, now.Add(16*time.Second), 15*time.Second, req.ApproverFallbackEnabled) {
		t.Fatalf("fallback opened at 16s; policy said 42s")
	}
	if !canApproveRequest(req, device, nil, now.Add(43*time.Second), 15*time.Second, req.ApproverFallbackEnabled) {
		t.Fatalf("fallback did not open after the policy window")
	}

	item := pendingFromDomain(req, 15*time.Second)
	if item.ApprovalFallbackAt == nil || !item.ApprovalFallbackAt.Equal(now.Add(42*time.Second)) {
		t.Fatalf("approval_fallback_at = %v, want %v", item.ApprovalFallbackAt, now.Add(42*time.Second))
	}
}
