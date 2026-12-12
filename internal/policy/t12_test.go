package policy

import (
	"context"
	"testing"
)

// T12: fallback is a policy decision, not a hard-coded 15 second window. The
// safe default keeps the historical 15 second behaviour, while an explicit
// fallback_enabled=false must reach S5 unchanged.
func TestPolicyFallbackEnabledDefaultAndOverride(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate default: %v", err)
	}
	if !decision.ApproverFallbackEnabled {
		t.Fatal("fallback_enabled must default to true")
	}
	if decision.ApproverFallback == 0 {
		t.Fatal("fallback_after_seconds must default to a non-zero window")
	}

	doc := copyDocument(t, provider)
	disabled := false
	doc.ApproverRouting.FallbackEnabled = &disabled
	noFallback, err := NewYAMLProvider(doc, nil)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	decision, err = noFallback.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate disabled fallback: %v", err)
	}
	if decision.ApproverFallbackEnabled {
		t.Fatal("fallback_enabled=false was not propagated to the decision")
	}
}

// T12: a two-person request can name routed secondary approvers. They are
// eligibility inputs for S5, which must not accept an arbitrary GUI device.
func TestPolicySecondaryApproverRouting(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	doc := copyDocument(t, provider)
	doc.ApproverRouting.SecondaryDeviceUUIDs = []string{approver2}
	provider2, err := NewYAMLProvider(doc, nil)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}

	decision, err := provider2.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() {
		t.Fatalf("effect = %s reasons=%v", decision.Effect, decision.Reasons)
	}
	if decision.ApproverDeviceUUID != approver1 {
		t.Fatalf("primary approver = %q, want %q", decision.ApproverDeviceUUID, approver1)
	}
	if len(decision.ApproverDeviceUUIDs) != 2 ||
		decision.ApproverDeviceUUIDs[0] != approver1 ||
		decision.ApproverDeviceUUIDs[1] != approver2 {
		t.Fatalf("eligible approvers = %v, want [%s %s]", decision.ApproverDeviceUUIDs, approver1, approver2)
	}
}

func TestPolicyRejectsInvalidSecondaryApprover(t *testing.T) {
	doc := &Document{
		Version:  "1",
		PolicyID: "invalid-secondary",
		ApproverRouting: ApproverRouting{
			SecondaryDeviceUUIDs: []string{"not-a-uuid"},
		},
		TargetGroups: []TargetGroup{{
			Name:        "prod",
			TargetUUIDs: []string{targetUUID},
		}},
	}
	if _, err := NewYAMLProvider(doc, nil); err == nil {
		t.Fatal("invalid secondary_device_uuids entry was accepted")
	}
}
