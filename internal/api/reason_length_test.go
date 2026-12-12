package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// TestDecisionAcceptsReasonAtRuneLimit pins the inclusive contract boundary
// through HTTP: 1024 Unicode code points are accepted and persisted verbatim.
func TestDecisionAcceptsReasonAtRuneLimit(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)
	reason := strings.Repeat("界", 1024)

	body := h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision)
	body.Reason = reason
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "reason-at-limit-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}

	approvals, err := h.svc.ListApprovals(t.Context(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	if len(approvals) != 1 || approvals[0].Reason != reason {
		t.Fatalf("approval reason was not preserved exactly: %+v", approvals)
	}
}

func TestDecisionRejectsOverlongReasonWithoutSideEffects(t *testing.T) {
	cases := []struct {
		name       string
		decision   string
		validAgain string
	}{
		{name: "approve", decision: "APPROVE", validAgain: "approved"},
		{name: "deny", decision: "DENY", validAgain: "not approved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newS5Harness(t, 1)
			receipt := h.create(s5Approver1)
			requestID := string(receipt.RequestID)
			eventsBefore := len(h.store.Events())

			body := h.signedDecision(s5Approver1, requestID, tc.decision, receipt.Revision)
			body.Reason = strings.Repeat("界", 1025)
			resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "overlong-reason-0001")
			requireProblemCode(t, resp, payload, http.StatusUnprocessableEntity, "VALIDATION_FAILED")

			stored, err := h.svc.GetRequest(t.Context(), requestID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Status != domain.StatusPending || stored.Revision != int64(receipt.Revision) {
				t.Fatalf("request changed to %s/%d, want PENDING/%d", stored.Status, stored.Revision, receipt.Revision)
			}
			approvals, err := h.svc.ListApprovals(t.Context(), requestID)
			if err != nil {
				t.Fatal(err)
			}
			if len(approvals) != 0 {
				t.Fatalf("approvals = %d, want 0", len(approvals))
			}
			if got := len(h.store.Events()); got != eventsBefore {
				t.Fatalf("audit events = %d, want unchanged at %d", got, eventsBefore)
			}

			// The rejection must not claim the Idempotency-Key, so a valid
			// decision can reuse it.
			body.Reason = tc.validAgain
			resp, payload = h.postDecision(requestID, "appr:"+s5Approver1, body, "overlong-reason-0001")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("valid retry status=%d body=%s", resp.StatusCode, payload)
			}
		})
	}
}

func TestDecisionRejectsOverlongReasonBeforeRouting(t *testing.T) {
	h := newS5Harness(t, 1)
	// The request does not exist and no assertion is presented. A transport
	// check after decode must reject on length before request lookup, routing,
	// assertion verification or audit.
	requestID := "99999999-9999-4999-8999-999999999999"
	body := decisionBody(s5Approver1, "APPROVE", 0)
	body.Reason = strings.Repeat("界", 1025)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "overlong-before-routing")
	requireProblemCode(t, resp, payload, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	if events := h.store.Events(); len(events) != 0 {
		t.Fatalf("audit events = %d, want 0", len(events))
	}
}

func TestDecisionAllowsEmptyApproveReason(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)

	body := h.signedDecision(s5Approver1, string(receipt.RequestID), "APPROVE", receipt.Revision)
	body.Reason = ""
	resp, payload := h.postDecision(string(receipt.RequestID), "appr:"+s5Approver1, body, "empty-reason-000001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
}
