package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

// createForPolicyDecision posts a certificate request and returns the raw
// response. It intentionally does not assert 202 so rejection paths can use it.
func (h *s5Harness) createForPolicyDecision(key string) (*http.Response, []byte) {
	h.t.Helper()
	return h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, createBody(s5Approver1),
		map[string]string{"Idempotency-Key": key})
}

func decodeProblem(t *testing.T, payload []byte) Problem {
	t.Helper()
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatalf("decode problem: %v (%s)", err, payload)
	}
	return problem
}

func assertNoIssuance(t *testing.T, h *s5Harness) {
	t.Helper()
	if h.issuer.calls != 0 {
		t.Fatalf("issuer called %d times; zero-approval/two-person rejection must not sign", h.issuer.calls)
	}
	for _, event := range h.store.Events() {
		if event.EventType == audit.EventTypeCertificateIssued || event.EventType == audit.EventTypeApprovalGranted {
			t.Fatalf("unexpected %s audit event for a rejected request", event.EventType)
		}
	}
}

func TestPolicyDenialIsNotRewrittenAsApprovalSemantics(t *testing.T) {
	h := newS5Harness(t, 1)
	h.policy.decision = policy.Denied("test-policy", policy.ReasonTargetNotAllowed)

	resp, payload := h.createForPolicyDecision("denied-not-rewritten")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	problem := decodeProblem(t, payload)
	if strings.Contains(problem.Detail, policy.ReasonZeroApprovalsRequiresAutoSign) {
		t.Fatalf("policy denial was rewritten as an approval-semantics failure: %s", problem.Detail)
	}
	if !strings.Contains(problem.Detail, policy.ReasonTargetNotAllowed) {
		t.Fatalf("policy denial reason missing: %s", problem.Detail)
	}
}

func TestCreateRejectsZeroApprovalsWithoutAutoSign(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision.AutoSignAllowed = false

	resp, payload := h.createForPolicyDecision("zero-not-allowed-key")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	problem := decodeProblem(t, payload)
	if problem.Code != "FORBIDDEN" || !strings.Contains(problem.Detail, policy.ReasonZeroApprovalsRequiresAutoSign) {
		t.Fatalf("problem = %+v", problem)
	}
	assertNoIssuance(t, h)
}

func TestCreateRejectsZeroApprovalsUntilLocalGrantVerification(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision.AutoSignAllowed = true

	resp, payload := h.createForPolicyDecision("zero-auto-sign-key")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	problem := decodeProblem(t, payload)
	if problem.Code != "FORBIDDEN" || !strings.Contains(problem.Detail, policy.ReasonAutoSignUnavailable) {
		t.Fatalf("problem = %+v", problem)
	}
	assertNoIssuance(t, h)
}

func TestCreateRejectsSingleDeviceWithTwoApprovals(t *testing.T) {
	h := newS5Harness(t, 2)
	h.policy.decision.SingleDeviceMode = true

	resp, payload := h.createForPolicyDecision("single-device-two-key")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	problem := decodeProblem(t, payload)
	if problem.Code != "FORBIDDEN" || !strings.Contains(problem.Detail, policy.ReasonSingleDeviceRequiresOne) {
		t.Fatalf("problem = %+v", problem)
	}
	assertNoIssuance(t, h)
}

func TestCreateRejectsSingleDeviceWithZeroApprovals(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision.SingleDeviceMode = true
	h.policy.decision.AutoSignAllowed = true

	resp, payload := h.createForPolicyDecision("single-device-zero-key")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	problem := decodeProblem(t, payload)
	if problem.Code != "FORBIDDEN" || !strings.Contains(problem.Detail, policy.ReasonSingleDeviceRequiresOne) {
		t.Fatalf("problem = %+v", problem)
	}
	assertNoIssuance(t, h)
}

func TestSingleDeviceApprovalMarksAuditException(t *testing.T) {
	h := newS5Harness(t, 1)
	h.policy.decision.SingleDeviceMode = true

	receipt := h.create(s5Approver1)
	resp, payload := h.request(http.MethodPost, "/v1/approvals/"+string(receipt.RequestID)+"/decision", "appr:"+s5Approver1,
		decisionBody(s5Approver1, "APPROVE", 0), map[string]string{"Idempotency-Key": "single-device-approve-key"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
	}
	var decision contract.ApprovalDecisionResponse
	if err := json.Unmarshal(payload, &decision); err != nil {
		t.Fatal(err)
	}
	if decision.Status != "ISSUED" {
		t.Fatalf("status = %s, want ISSUED", decision.Status)
	}

	for _, event := range h.store.Events() {
		if event.EventType != audit.EventTypeApprovalGranted {
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(event.Payload, &body); err != nil {
			t.Fatal(err)
		}
		reasons, _ := body["Policy_Reasons"].([]any)
		for _, reason := range reasons {
			if reason == "SINGLE_DEVICE_EXCEPTION" {
				return
			}
		}
		t.Fatalf("Policy_Reasons = %#v, want SINGLE_DEVICE_EXCEPTION", body["Policy_Reasons"])
	}
	t.Fatal("missing APPROVAL_GRANTED audit event")
}
