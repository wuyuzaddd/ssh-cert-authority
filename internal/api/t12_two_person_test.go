package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// T12: a two-person approval is not a free-for-all. The routed primary device
// must make the first decision; a different Subject cannot jump the routing
// window just because it has an approval-capable GUI.
func TestTwoPersonFirstDecisionMustUseRoutedDevice(t *testing.T) {
	h := newS5Harness(t, 2)
	h.policy.decision.ApproverDeviceUUIDs = []string{s5Approver1, s5Approver2}
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", 0), "t12-cross-subject-first-0001")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	// The routed primary can still make the first decision.
	resp, payload = h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", 0), "t12-primary-first-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("primary decision status=%d body=%s", resp.StatusCode, payload)
	}
	var first contract.ApprovalDecisionResponse
	if err := json.Unmarshal(payload, &first); err != nil {
		t.Fatal(err)
	}
	if first.Status != "APPROVED" || first.CertificateReady {
		t.Fatalf("unexpected first decision: %+v", first)
	}
}

// T12: the second approver must be in the policy's routed approver set. Any
// approval-capable GUI of another Subject is not enough.
func TestTwoPersonSecondApproverMustBeRouted(t *testing.T) {
	h := newS5Harness(t, 2)
	h.policy.decision.ApproverDeviceUUIDs = []string{s5Approver1}
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", 0), "t12-primary-only-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("primary decision status=%d body=%s", resp.StatusCode, payload)
	}

	resp, payload = h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", 1), "t12-unrouted-second-01")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	req, err := h.svc.GetRequest(t.Context(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	if req.Status != "PENDING" {
		t.Fatalf("status = %s, want PENDING", req.Status)
	}
}

// T12: two approvals from the same Subject are rejected even when both devices
// are approval-capable and routed.
func TestTwoPersonSameSubjectSecondApprovalRejected(t *testing.T) {
	h := newS5Harness(t, 2)
	h.policy.decision.ApproverDeviceUUIDs = []string{s5Approver1, s5Initiator}
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", 0), "t12-same-subject-first-1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first decision status=%d body=%s", resp.StatusCode, payload)
	}

	resp, payload = h.postDecision(requestID, "appr:"+s5Initiator,
		h.signedDecision(s5Initiator, requestID, "APPROVE", 1), "t12-same-subject-second-2")
	requireProblemCode(t, resp, payload, http.StatusConflict, "APPROVAL_ALREADY_DECIDED")
}

// T12: the routed second approver must see the request in its pending inbox even
// though the request Subject is different.
func TestTwoPersonRoutedSecondApproverSeesPendingInbox(t *testing.T) {
	h := newS5Harness(t, 2)
	h.policy.decision.ApproverDeviceUUIDs = []string{s5Approver1, s5Approver2}
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", 0), "t12-inbox-first-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first decision status=%d body=%s", resp.StatusCode, payload)
	}

	resp, payload = h.request(http.MethodGet, "/v1/approvals/pending", "appr:"+s5Approver2, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pending status=%d body=%s", resp.StatusCode, payload)
	}
	var list contract.PendingApprovalList
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || string(list.Items[0].RequestID) != requestID {
		t.Fatalf("pending inbox = %+v, want request %s", list.Items, requestID)
	}

	// The first approver no longer sees the request after approving.
	resp, payload = h.request(http.MethodGet, "/v1/approvals/pending", "appr:"+s5Approver1, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first approver pending status=%d body=%s", resp.StatusCode, payload)
	}
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 0 {
		t.Fatalf("first approver still sees decided request: %+v", list.Items)
	}
}

// T12: fallback is policy-gated. Disabled fallback blocks an unrouted device
// even after the configured window; enabled fallback opens only after the
// window and only to a GUI device of the same Subject.
func TestFallbackRequiresPolicyEnableAndTimeout(t *testing.T) {
	h := newS5Harness(t, 1)
	h.policy.decision.ApproverFallback = 15 * time.Second
	h.policy.decision.ApproverFallbackEnabled = false
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	h.now = h.now.Add(30 * time.Second)
	resp, payload := h.postDecision(requestID, "appr:"+s5Initiator,
		h.signedDecision(s5Initiator, requestID, "APPROVE", 0), "t12-fallback-disabled-1")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	h2 := newS5Harness(t, 1)
	h2.policy.decision.ApproverFallback = 15 * time.Second
	h2.policy.decision.ApproverFallbackEnabled = true
	receipt = h2.create(s5Approver1)
	requestID = string(receipt.RequestID)

	h2.now = h2.now.Add(5 * time.Second)
	resp, payload = h2.postDecision(requestID, "appr:"+s5Initiator,
		h2.signedDecision(s5Initiator, requestID, "APPROVE", 0), "t12-fallback-too-early-01")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	h2.now = h2.now.Add(11 * time.Second)
	resp, payload = h2.postDecision(requestID, "appr:"+s5Initiator,
		h2.signedDecision(s5Initiator, requestID, "APPROVE", 0), "t12-fallback-open-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fallback decision status=%d body=%s", resp.StatusCode, payload)
	}
}

// T12: both approvals are audited as separate events with the authenticated
// approver device, Subject and reason.
func TestTwoPersonApprovalAuditsBothApprovers(t *testing.T) {
	h := newS5Harness(t, 2)
	h.policy.decision.ApproverDeviceUUIDs = []string{s5Approver1, s5Approver2}
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	first := h.signedDecision(s5Approver1, requestID, "APPROVE", 0)
	first.Reason = "first-change"
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, first, "t12-audit-first-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first decision status=%d body=%s", resp.StatusCode, payload)
	}
	second := h.signedDecision(s5Approver2, requestID, "APPROVE", 1)
	second.Reason = "second-change"
	resp, payload = h.postDecision(requestID, "appr:"+s5Approver2, second, "t12-audit-second-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second decision status=%d body=%s", resp.StatusCode, payload)
	}

	var granted []map[string]any
	for _, event := range h.store.Events() {
		if event.EventType != audit.EventTypeApprovalGranted {
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(event.Payload, &body); err != nil {
			t.Fatal(err)
		}
		granted = append(granted, body)
	}
	if len(granted) != 2 {
		t.Fatalf("approval audit events = %d, want 2", len(granted))
	}
	want := map[string]string{
		s5Subject1: s5Approver1,
		s5Subject2: s5Approver2,
	}
	for _, body := range granted {
		subject, _ := body["Approver_UUID"].(string)
		device, _ := body["Approver_Device_UUID"].(string)
		if want[subject] != device {
			t.Fatalf("audit approver = %s/%s, want %v", subject, device, want)
		}
		if body["reason"] == "" {
			t.Fatalf("audit event lost approval reason: %+v", body)
		}
	}
}
