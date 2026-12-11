package domain_test

import (
	"encoding/json"
	"testing"
)

// TestPolicyMetadataIsWrittenToAuditOutbox locks the S3/S5 boundary: the policy
// provider returns PolicyID/Reasons, and the request aggregate carries them into
// the same audit outbox transaction as REQUEST_RECEIVED.
func TestPolicyMetadataIsWrittenToAuditOutbox(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.PolicyID = "default-v1"
	req.PolicyDecision = "DENY"
	req.PolicyReasons = []string{"TARGET_NOT_ALLOWED"}

	h.create(req)

	events := h.store.Events()
	if len(events) == 0 {
		t.Fatal("no audit events")
	}
	var payload map[string]any
	if err := json.Unmarshal(events[0].Payload, &payload); err != nil {
		t.Fatalf("decode audit payload: %v", err)
	}
	if payload["Policy_ID"] != "default-v1" {
		t.Fatalf("Policy_ID = %v", payload["Policy_ID"])
	}
	if payload["Policy_Decision"] != "DENY" {
		t.Fatalf("Policy_Decision = %v", payload["Policy_Decision"])
	}
	reasons, ok := payload["Policy_Reasons"].([]any)
	if !ok || len(reasons) != 1 || reasons[0] != "TARGET_NOT_ALLOWED" {
		t.Fatalf("Policy_Reasons = %#v", payload["Policy_Reasons"])
	}
}
