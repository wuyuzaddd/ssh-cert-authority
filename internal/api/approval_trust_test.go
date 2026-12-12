package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func publicKeyPEM(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func signApproval(t *testing.T, key ed25519.PrivateKey, requestID string, revision int64, decision string) string {
	t.Helper()
	payload := approvalassert.CanonicalPayload(requestID, revision, decision)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))
}

// signedDecision builds a decision body whose assertion is signed by the
// device key registered for deviceUUID.
func (h *s5Harness) signedDecision(deviceUUID, requestID, decision string, revision int) contract.ApprovalDecisionRequest {
	h.t.Helper()
	body := decisionBody(deviceUUID, decision, revision)
	body.Approver.Assertion = signApproval(h.t, h.keys[deviceUUID], requestID, int64(revision), decision)
	return body
}

func (h *s5Harness) postDecision(requestID, token string, body contract.ApprovalDecisionRequest, idemKey string) (*http.Response, []byte) {
	h.t.Helper()
	return h.request(http.MethodPost, "/v1/approvals/"+requestID+"/decision", token, body, map[string]string{"Idempotency-Key": idemKey})
}

// requireProblemCode asserts the contract-level problem status and code, and
// returns the decoded envelope so callers can also inspect details and errors.
func requireProblemCode(t *testing.T, resp *http.Response, payload []byte, status int, code string) Problem {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d: %s", resp.StatusCode, status, payload)
	}
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatalf("decode problem: %v (%s)", err, payload)
	}
	if problem.Code != code {
		t.Fatalf("problem code = %s, want %s (%s)", problem.Code, code, payload)
	}
	return problem
}

// requireProblemFieldCode asserts the contract-level code plus the precise
// machine code carried in errors[]. The frozen problem schema has no
// ASSERTION_* top-level codes, so the taxonomy lives at field level.
func requireProblemFieldCode(t *testing.T, resp *http.Response, payload []byte, status int, code, field, fieldCode string) Problem {
	t.Helper()
	problem := requireProblemCode(t, resp, payload, status, code)
	for _, item := range problem.Errors {
		if item.Field == field && item.Code == fieldCode {
			return problem
		}
	}
	t.Fatalf("problem errors = %+v, want field %q code %q (%s)", problem.Errors, field, fieldCode, payload)
	return problem
}

func TestDecisionUsesAuthenticatedIdentityAndAuditsTrustChain(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	body := h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision)
	// Body account, auth method and hostname are display-only. The CA audit
	// must use the approver token/device record instead.
	body.Approver.Account = "CORP\\mallory"
	body.Approver.AuthMethod = "PASSWORD"
	body.Approver.Hostname = "attacker-host"
	body.Reason = "CHG-20261211-001"

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "trusted-identity-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	var decision contract.ApprovalDecisionResponse
	if err := json.Unmarshal(payload, &decision); err != nil {
		t.Fatal(err)
	}
	if decision.DecidedBy != "CORP\\aaaa" {
		t.Fatalf("decided_by = %q, want authenticated token account", decision.DecidedBy)
	}

	event := firstEvent(t, h, audit.EventTypeApprovalGranted)
	if event["Approver_Account"] != "CORP\\aaaa" {
		t.Fatalf("Approver_Account = %v, want authenticated token account", event["Approver_Account"])
	}
	if event["Approver_UUID"] != s5Subject1 {
		t.Fatalf("Approver_UUID = %v, want authenticated device Subject", event["Approver_UUID"])
	}
	if event["Approver_Device_UUID"] != s5Approver1 {
		t.Fatalf("Approver_Device_UUID = %v, want authenticated device", event["Approver_Device_UUID"])
	}
	if event["Approval_Method"] != "WINDOWS_HELLO" {
		t.Fatalf("Approval_Method = %v, want token auth method", event["Approval_Method"])
	}
	if event["reason"] != body.Reason {
		t.Fatalf("reason = %v, want %q", event["reason"], body.Reason)
	}
	if event["Approval_Assertion_Verified"] != true {
		t.Fatalf("Approval_Assertion_Verified = %v, want true", event["Approval_Assertion_Verified"])
	}
	authAt, ok := event["Approval_Authenticated_At"].(string)
	if !ok || authAt == "" {
		t.Fatalf("Approval_Authenticated_At = %v, want timestamp", event["Approval_Authenticated_At"])
	}
}

// TestDecisionAllowsMissingAssertionWhenPolicyDisablesIt covers the
// policy-gated mode: the contract field stays optional, an explicit policy
// switch can accept a token-only decision, and the audit records that the
// assertion was not verified instead of claiming it was.
func TestDecisionAllowsMissingAssertionWhenPolicyDisablesIt(t *testing.T) {
	disabled := false
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.RequireApprovalAssertion = &disabled
	})
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		decisionBody(s5Approver1, "APPROVE", receipt.Revision), "disabled-assertion-1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, payload)
	}
	event := firstEvent(t, h, audit.EventTypeApprovalGranted)
	if event["Approval_Assertion_Verified"] != false {
		t.Fatalf("Approval_Assertion_Verified = %v, want false", event["Approval_Assertion_Verified"])
	}
}

// TestDecisionStillRejectsInvalidAssertionWhenPolicyDisablesIt pins that the
// policy switch only relaxes the required-when-absent rule; a presented
// assertion is always verified.
func TestDecisionStillRejectsInvalidAssertionWhenPolicyDisablesIt(t *testing.T) {
	disabled := false
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.RequireApprovalAssertion = &disabled
	})
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	body := decisionBody(s5Approver1, "APPROVE", receipt.Revision)
	body.Approver.Assertion = base64.StdEncoding.EncodeToString([]byte("not-the-device-signature"))
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "disabled-invalid-assert")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.assertion", "ASSERTION_INVALID")
}

// TestDecisionStillRejectsStaleAuthenticatedAtWhenPolicyDisablesIt keeps the
// freshness check independent from the signature gate.
func TestDecisionStillRejectsStaleAuthenticatedAtWhenPolicyDisablesIt(t *testing.T) {
	disabled := false
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.RequireApprovalAssertion = &disabled
	})
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	body := decisionBody(s5Approver1, "APPROVE", receipt.Revision)
	body.Approver.AuthenticatedAt = time.Date(2026, 12, 9, 7, 50, 0, 0, time.UTC)
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "disabled-stale-auth-1")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.authenticated_at", "ASSERTION_EXPIRED")
}

func TestDecisionRejectsMissingAssertion(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		decisionBody(s5Approver1, "APPROVE", receipt.Revision), "missing-assertion-01")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.assertion", "ASSERTION_REQUIRED")

	req, err := h.svc.GetRequest(t.Context(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	if req.Status != domain.StatusPending {
		t.Fatalf("request status = %s, want PENDING", req.Status)
	}
	approvals, err := h.svc.ListApprovals(t.Context(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	if len(approvals) != 0 {
		t.Fatalf("approvals = %d, want 0", len(approvals))
	}
}

func TestDecisionRejectsAssertionBoundToAnotherRequest(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	body := h.signedDecision(s5Approver1, "99999999-9999-4999-8999-999999999999", "APPROVE", receipt.Revision)
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "wrong-request-binding-01")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.assertion", "ASSERTION_INVALID")
}

func TestDecisionRejectsAssertionBoundToAnotherRevision(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	// The body claims the current revision, but the signature covers a
	// different one; this is cross-revision replay, not just a stale read.
	body := decisionBody(s5Approver1, "APPROVE", receipt.Revision)
	body.Approver.Assertion = signApproval(t, h.keys[s5Approver1], requestID, int64(receipt.Revision)+1, "APPROVE")
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "wrong-revision-binding")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.assertion", "ASSERTION_INVALID")
}

func TestDecisionRejectsAssertionBoundToAnotherDecision(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	body := decisionBody(s5Approver1, "DENY", receipt.Revision)
	body.Reason = "not approved"
	body.Approver.Assertion = signApproval(t, h.keys[s5Approver1], requestID, int64(receipt.Revision), "APPROVE")
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "wrong-decision-binding")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.assertion", "ASSERTION_INVALID")
}

func TestDecisionRejectsAssertionFromUnregisteredKey(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := decisionBody(s5Approver1, "APPROVE", receipt.Revision)
	body.Approver.Assertion = signApproval(t, otherKey, requestID, int64(receipt.Revision), "APPROVE")
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "unregistered-key-0001")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.assertion", "ASSERTION_INVALID")
}

func TestDecisionRejectsExpiredAuthenticatedAt(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	body := h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision)
	body.Approver.AuthenticatedAt = time.Date(2026, 12, 9, 7, 50, 0, 0, time.UTC)
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "stale-auth-time-0001")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.authenticated_at", "ASSERTION_EXPIRED")
}

func TestDecisionRejectsFutureAuthenticatedAt(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	body := h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision)
	body.Approver.AuthenticatedAt = time.Date(2026, 12, 9, 8, 5, 0, 0, time.UTC)
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "future-auth-time-0001")
	requireProblemFieldCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN", "approver.authenticated_at", "ASSERTION_EXPIRED")
}

func TestHeadlessDeviceCannotDecide(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	body := h.signedDecision(s5Headless, requestID, "APPROVE", receipt.Revision)
	resp, payload := h.postDecision(requestID, "appr:"+s5Headless, body, "headless-decision-01")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")
}

func TestGUINotApprovalCapableCannotDecide(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	h.devs.byUUID[s5Approver1].ApprovalCapable = false
	body := h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision)
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "not-capable-decision")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")
}
