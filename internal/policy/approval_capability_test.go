package policy

import (
	"context"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func approvalInput(clientType domain.ClientType) domain.ApprovalCapabilityInput {
	return domain.ApprovalCapabilityInput{
		DeviceUUID:  "d0000000-0000-4000-8000-000000000001",
		SubjectUUID: "c0000000-0000-4000-8000-000000000001",
		SubjectType: domain.SubjectTypeHuman,
		ClientType:  clientType,
		Platform:    domain.PlatformWindows,
	}
}

func TestApprovalCapabilityDefaultAllowsGUI(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	decision, err := provider.EvaluateApprovalCapability(context.Background(), approvalInput(domain.ClientTypeWindowsGUI))
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed || decision.PolicyID != "default-v1" {
		t.Fatalf("unexpected decision: %+v", decision)
	}
}

func TestApprovalCapabilityPolicyCanDenyGUI(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	deny := false
	provider.doc.ApprovalCapability.Allow = &deny

	decision, err := provider.EvaluateApprovalCapability(context.Background(), approvalInput(domain.ClientTypeWindowsGUI))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed {
		t.Fatal("policy should deny GUI approval capability")
	}
	if len(decision.Reasons) != 1 || decision.Reasons[0] != ReasonApprovalCapabilityDenied {
		t.Fatalf("unexpected reasons: %+v", decision.Reasons)
	}
}

func TestApprovalCapabilityNeverGrantsHeadless(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	allow := true
	provider.doc.ApprovalCapability.Allow = &allow

	decision, err := provider.EvaluateApprovalCapability(context.Background(), approvalInput(domain.ClientTypeLinuxHeadless))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed {
		t.Fatal("policy must never grant approval capability to a headless device")
	}
	if len(decision.Reasons) != 1 || decision.Reasons[0] != domain.ReasonApprovalCapabilityClientTypeNotGUI {
		t.Fatalf("unexpected reasons: %+v", decision.Reasons)
	}
}

func TestGuardedApprovalCapabilityDelegatesToPrimary(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	deny := false
	provider.doc.ApprovalCapability.Allow = &deny

	guarded := NewGuardedProvider(provider)
	decision, err := guarded.EvaluateApprovalCapability(context.Background(), approvalInput(domain.ClientTypeWindowsGUI))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed {
		t.Fatal("guarded provider should use the primary denial")
	}
}
