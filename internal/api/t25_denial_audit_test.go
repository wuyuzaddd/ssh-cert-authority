package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

// denialEvidence is the persisted request plus the audit payloads a denial must
// produce. Policy and routing denials must leave the same audit shape even
// though their HTTP detail differs.
type denialEvidence struct {
	request       *domain.Request
	received      map[string]any
	issuanceFails map[string]any
}

func collectDenialEvidence(t *testing.T, h *s5Harness) denialEvidence {
	t.Helper()
	evidence := denialEvidence{}
	for _, event := range h.store.Events() {
		var payload map[string]any
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			t.Fatalf("decode %s payload: %v", event.EventType, err)
		}
		switch event.EventType {
		case audit.EventTypeRequestReceived:
			evidence.received = payload
		case audit.EventTypeIssuanceFailed:
			evidence.issuanceFails = payload
		}
	}
	if evidence.received == nil {
		t.Fatal("denial did not emit REQUEST_RECEIVED")
	}
	if evidence.issuanceFails == nil {
		t.Fatal("denial did not emit ISSUANCE_FAILED")
	}
	requestID := ""
	for _, event := range h.store.Events() {
		if event.EventType == audit.EventTypeRequestReceived {
			requestID = event.RequestID
			break
		}
	}
	if requestID == "" {
		t.Fatal("REQUEST_RECEIVED has no request id")
	}
	req, err := h.store.GetRequest(context.Background(), requestID)
	if err != nil {
		t.Fatalf("load denied request %s: %v", requestID, err)
	}
	evidence.request = req
	return evidence
}

func requireDeniedAuditShape(t *testing.T, evidence denialEvidence) {
	t.Helper()
	req := evidence.request
	if req.Status != domain.StatusDenied {
		t.Fatalf("request status = %s, want DENIED", req.Status)
	}
	if !req.PolicyDenied {
		t.Fatal("request.PolicyDenied = false, want true")
	}
	if req.PolicyDecision != string(policy.EffectDeny) {
		t.Fatalf("PolicyDecision = %q, want %q", req.PolicyDecision, policy.EffectDeny)
	}
	if req.PolicyID == "" {
		t.Fatal("PolicyID is empty")
	}
	if len(req.PolicyReasons) == 0 {
		t.Fatal("PolicyReasons is empty")
	}
	for name, payload := range map[string]map[string]any{
		"REQUEST_RECEIVED": evidence.received,
		"ISSUANCE_FAILED":  evidence.issuanceFails,
	} {
		if payload["Policy_ID"] != req.PolicyID {
			t.Fatalf("%s Policy_ID = %v, want %q", name, payload["Policy_ID"], req.PolicyID)
		}
		if payload["Policy_Decision"] != req.PolicyDecision {
			t.Fatalf("%s Policy_Decision = %v, want %q", name, payload["Policy_Decision"], req.PolicyDecision)
		}
		reasons, ok := payload["Policy_Reasons"].([]any)
		if !ok {
			t.Fatalf("%s Policy_Reasons = %v, want array", name, payload["Policy_Reasons"])
		}
		if len(reasons) != len(req.PolicyReasons) {
			t.Fatalf("%s Policy_Reasons = %v, want %v", name, reasons, req.PolicyReasons)
		}
		for i, reason := range reasons {
			if reason != req.PolicyReasons[i] {
				t.Fatalf("%s Policy_Reasons[%d] = %v, want %q", name, i, reason, req.PolicyReasons[i])
			}
		}
	}
	if evidence.issuanceFails["failure_code"] != "POLICY_DENIED" {
		t.Fatalf("ISSUANCE_FAILED failure_code = %v, want POLICY_DENIED", evidence.issuanceFails["failure_code"])
	}
}

// T25: policy denials and approver-routing denials share one persistence path,
// so both are stored as DENIED and project the same Policy_* fields into the
// audit outbox. Only the detail/reason list differs.
func TestPolicyAndRoutingDenialsPersistTheSameAuditShape(t *testing.T) {
	t.Run("policy denial", func(t *testing.T) {
		h := newS5Harness(t, 1)
		h.policy.decision.Effect = policy.EffectDeny
		h.policy.decision.Reasons = []string{policy.ReasonTargetNotAllowed}

		resp, payload := h.postCertificate("t25-policy-denial", createBody(s5Approver1), "dev:"+s5Initiator)
		problem := requireProblemCodeDetail(t, resp, payload, http.StatusForbidden, "FORBIDDEN")
		if !strings.Contains(problem.Detail, policy.ReasonTargetNotAllowed) {
			t.Fatalf("problem detail = %q, want %s", problem.Detail, policy.ReasonTargetNotAllowed)
		}

		evidence := collectDenialEvidence(t, h)
		requireDeniedAuditShape(t, evidence)
		if len(evidence.request.PolicyReasons) != 1 || evidence.request.PolicyReasons[0] != policy.ReasonTargetNotAllowed {
			t.Fatalf("PolicyReasons = %v, want [%s]", evidence.request.PolicyReasons, policy.ReasonTargetNotAllowed)
		}
	})

	t.Run("routing denial", func(t *testing.T) {
		h := newS5Harness(t, 1)
		h.policy.decision.ApproverDeviceUUID = s5Approver2
		h.policy.decision.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteRule}

		resp, payload := h.postCertificate("t25-routing-denial", createBody(s5Approver2), "dev:"+s5Initiator)
		problem := requireProblemCodeDetail(t, resp, payload, http.StatusForbidden, "FORBIDDEN")
		if problem.Detail != "cross-Subject approval routing is disabled by policy" {
			t.Fatalf("problem detail = %q, want routing denial detail", problem.Detail)
		}

		evidence := collectDenialEvidence(t, h)
		requireDeniedAuditShape(t, evidence)
		if len(evidence.request.PolicyReasons) != 3 ||
			evidence.request.PolicyReasons[1] != policy.ReasonApproverRoutingDenied ||
			evidence.request.PolicyReasons[2] != "cross-Subject approval routing is disabled by policy" {
			t.Fatalf("PolicyReasons = %v, want policy reasons followed by %s and a detail",
				evidence.request.PolicyReasons, policy.ReasonApproverRoutingDenied)
		}
	})
}

// requireProblemCodeDetail mirrors approval_trust_test's assertion helper but
// returns the envelope so a test can inspect the detail.
func requireProblemCodeDetail(t *testing.T, resp *http.Response, payload []byte, status int, code string) Problem {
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

// T25: a pending/decide routing denial has no contract audit event, so the
// service log is the audit trail. Lock the authenticated identity and the
// stable machine reason code (never the prose detail).
func TestRoutingDenialLogsAuthenticatedIdentityAndStableReasonCode(t *testing.T) {
	var logs bytes.Buffer
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	})
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.request(http.MethodGet, "/v1/approvals/"+requestID, "appr:"+s5Approver2, nil, nil)
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	var record map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var candidate map[string]any
		if err := json.Unmarshal([]byte(line), &candidate); err != nil {
			continue
		}
		if candidate["msg"] == "approval routing denied" {
			record = candidate
			break
		}
	}
	if record == nil {
		t.Fatalf("no routing-denial log record: %s", logs.String())
	}
	if record["request_id"] != requestID {
		t.Fatalf("request_id = %v, want %s", record["request_id"], requestID)
	}
	if record["approver_subject_uuid"] != s5Subject2 {
		t.Fatalf("approver_subject_uuid = %v, want authenticated Subject %s", record["approver_subject_uuid"], s5Subject2)
	}
	if record["approver_device_uuid"] != s5Approver2 {
		t.Fatalf("approver_device_uuid = %v, want authenticated device %s", record["approver_device_uuid"], s5Approver2)
	}
	if record["reason_code"] != policy.ReasonApproverRoutingDenied {
		t.Fatalf("reason_code = %v, want stable code %s", record["reason_code"], policy.ReasonApproverRoutingDenied)
	}
}
