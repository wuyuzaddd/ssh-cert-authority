package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
)

// T115: accepted LOCAL_GRANT auto-sign must project the v1.4.0 grant evidence
// on APPROVAL_GRANTED, and must not leak Auto_Sign=true to any other event or
// human-only approval trust fields onto the machine approval.
func TestT115AutoSignAuditProjection(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision.AutoSignAllowed = true
	grant := h.signedLocalGrant(h.now, h.localGrant(h.now))

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		createBodyWithGrant(grant), map[string]string{"Idempotency-Key": "t115-auto-sign-0001"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}

	approved := 0
	for _, event := range h.store.Events() {
		assertProjectsToContract(t, event)
		var body map[string]any
		if err := json.Unmarshal(event.Payload, &body); err != nil {
			t.Fatal(err)
		}
		if event.EventType == audit.EventTypeApprovalGranted {
			approved++
			if body["Grant_ID"] != s5GrantID {
				t.Fatalf("Grant_ID = %v, want %s", body["Grant_ID"], s5GrantID)
			}
			if body["Grant_Type"] != "LOCAL_GRANT" {
				t.Fatalf("Grant_Type = %v, want LOCAL_GRANT", body["Grant_Type"])
			}
			if body["Local_Grant_Status"] != "VERIFIED" {
				t.Fatalf("Local_Grant_Status = %v, want VERIFIED", body["Local_Grant_Status"])
			}
			if body["Auto_Sign"] != true {
				t.Fatalf("Auto_Sign = %v, want true", body["Auto_Sign"])
			}
			if body["Approval_Method"] != "LOCAL_GRANT" {
				t.Fatalf("Approval_Method = %v, want LOCAL_GRANT", body["Approval_Method"])
			}
			if _, ok := body["Approval_Assertion_Verified"]; ok {
				t.Fatalf("LOCAL_GRANT approval must omit Approval_Assertion_Verified: %v", body["Approval_Assertion_Verified"])
			}
			if _, ok := body["Approval_Authenticated_At"]; ok {
				t.Fatalf("LOCAL_GRANT approval must omit Approval_Authenticated_At: %v", body["Approval_Authenticated_At"])
			}
			continue
		}
		if v, ok := body["Auto_Sign"]; ok && v == true {
			t.Fatalf("%s must not carry Auto_Sign=true", event.EventType)
		}
	}
	if approved != 1 {
		t.Fatalf("APPROVAL_GRANTED events = %d, want 1", approved)
	}
}

// T115: a rejected grant (including zero/negative/>24h lifetime) must write a
// contract-valid ISSUANCE_FAILED with REJECTED:<REASON>, and no other event may
// carry the rejected status or the human-only approval trust fields.
func TestT115RejectedGrantAuditProjection(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		mutate func(*time.Time, *time.Time)
		reason string
	}{
		"expired": {
			mutate: func(issued, expires *time.Time) {
				*issued = now.Add(-20 * time.Minute)
				*expires = now.Add(-time.Minute)
			},
			reason: localgrant.ReasonExpired,
		},
		"zero lifetime": {
			mutate: func(issued, expires *time.Time) {
				*expires = *issued
			},
			reason: localgrant.ReasonLifetimeInvalid,
		},
		"negative lifetime": {
			mutate: func(issued, expires *time.Time) {
				*expires = issued.Add(-time.Second)
			},
			reason: localgrant.ReasonLifetimeInvalid,
		},
		"over 24h lifetime": {
			mutate: func(issued, expires *time.Time) {
				*expires = issued.Add(24*time.Hour + time.Second)
			},
			reason: localgrant.ReasonLifetimeInvalid,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newS5Harness(t, 0)
			h.policy.decision.AutoSignAllowed = true
			grant := h.localGrant(now)
			tc.mutate(&grant.IssuedAt, &grant.ExpiresAt)
			signed := h.signedLocalGrant(now, grant)
			grant.Signature = signed.Signature

			resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
				createBodyWithGrant(&grant), map[string]string{"Idempotency-Key": "t115-reject-" + strings.ReplaceAll(name, " ", "-")})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, payload)
			}
			problem := decodeProblem(t, payload)
			if problem.Code != "FORBIDDEN" || !strings.Contains(problem.Detail, tc.reason) {
				t.Fatalf("problem = %+v, want FORBIDDEN with %s", problem, tc.reason)
			}

			rejected := 0
			for _, event := range h.store.Events() {
				assertProjectsToContract(t, event)
				var body map[string]any
				if err := json.Unmarshal(event.Payload, &body); err != nil {
					t.Fatal(err)
				}
				if _, ok := body["Approval_Assertion_Verified"]; ok {
					t.Fatalf("%s must omit Approval_Assertion_Verified for a rejected grant", event.EventType)
				}
				if _, ok := body["Approval_Authenticated_At"]; ok {
					t.Fatalf("%s must omit Approval_Authenticated_At for a rejected grant", event.EventType)
				}
				if event.EventType != audit.EventTypeIssuanceFailed {
					if status, _ := body["Local_Grant_Status"].(string); strings.HasPrefix(status, "REJECTED:") {
						t.Fatalf("%s must not carry rejected Local_Grant_Status %q", event.EventType, status)
					}
					continue
				}
				rejected++
				if body["Grant_ID"] != s5GrantID {
					t.Fatalf("Grant_ID = %v, want %s", body["Grant_ID"], s5GrantID)
				}
				if body["Grant_Type"] != "LOCAL_GRANT" {
					t.Fatalf("Grant_Type = %v, want LOCAL_GRANT", body["Grant_Type"])
				}
				wantStatus := "REJECTED:" + tc.reason
				if body["Local_Grant_Status"] != wantStatus {
					t.Fatalf("Local_Grant_Status = %v, want %s", body["Local_Grant_Status"], wantStatus)
				}
				if v, ok := body["Auto_Sign"]; ok && v == true {
					t.Fatalf("Auto_Sign = %v, must not be true for rejected grant", v)
				}
			}
			if rejected != 1 {
				t.Fatalf("ISSUANCE_FAILED rejected-grant events = %d, want 1", rejected)
			}
		})
	}
}

// T115: human approvals still carry the human trust evidence and never inherit
// LocalGrant fields.
func TestT115HumanApprovalAuditCarriesTrustEvidence(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t115-human-approval")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	events := t46EventsOfType(h.store.Events(), audit.EventTypeApprovalGranted)
	if len(events) != 1 {
		t.Fatalf("APPROVAL_GRANTED events = %d, want 1", len(events))
	}
	assertProjectsToContract(t, events[0])
	body := t46Payload(t, events[0])
	if body["Approval_Assertion_Verified"] != true {
		t.Fatalf("Approval_Assertion_Verified = %v, want true", body["Approval_Assertion_Verified"])
	}
	if authAt, _ := body["Approval_Authenticated_At"].(string); authAt == "" {
		t.Fatalf("Approval_Authenticated_At = %v, want timestamp", body["Approval_Authenticated_At"])
	}
	for _, key := range []string{"Grant_ID", "Grant_Type", "Local_Grant_Status", "Auto_Sign"} {
		if _, ok := body[key]; ok {
			t.Fatalf("human approval must not carry %s: %v", key, body[key])
		}
	}
}
