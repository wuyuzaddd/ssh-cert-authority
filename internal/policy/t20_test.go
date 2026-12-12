package policy

import (
	"context"
	"strings"
	"testing"
)

// T20: approver_routing.allow_cross_subject is a monotonic routing switch. It
// defaults to false so a policy that predates the key keeps the historical
// same-Subject primary route.
func TestApproverRoutingAllowCrossSubjectDefaultsFalse(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	if provider.doc.ApproverRouting.AllowCrossSubject == nil {
		t.Fatal("allow_cross_subject was not defaulted")
	}
	if *provider.doc.ApproverRouting.AllowCrossSubject {
		t.Fatal("allow_cross_subject must default to false")
	}
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision.PrimaryApproverRoute.AllowCrossSubject {
		t.Fatal("decision enabled cross-Subject routing without the policy key")
	}
}

func TestApproverRoutingAllowCrossSubjectEnabled(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	doc := copyDocument(t, provider)
	enabled := true
	doc.ApproverRouting.AllowCrossSubject = &enabled
	updated, err := NewYAMLProvider(doc, nil)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}

	decision, err := updated.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.PrimaryApproverRoute.AllowCrossSubject {
		t.Fatal("decision did not carry allow_cross_subject=true")
	}
}

// T20: the API must distinguish a device the policy resolved (rule /
// designated) from a device supplied by the request body. Only the former is
// policy authorization for a cross-Subject primary route.
func TestApproverRoutingReasonClassifiesPrimaryRoute(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)

	selfInput := baseInput()
	selfInput.TargetUUID = devTarget
	selfInput.CMDBGroups = []string{"dev"}

	explicitInput := baseInput()
	explicitInput.ApproverDeviceUUID = approver2

	designatedInput := baseInput()
	designatedInput.InitiatorPlatform = "LINUX"
	designatedInput.InitiatorClientType = "LINUX_HEADLESS"
	designatedInput.InitiatorApprovalCapable = false
	designatedInput.TargetUUID = restrictedTgt
	designatedInput.Principals = []string{"dba"}

	tests := []struct {
		name      string
		input     Input
		device    string
		wantClass bool
	}{
		{name: "self approval", input: selfInput, device: initiatorUUID, wantClass: false},
		{name: "explicit body device", input: explicitInput, device: approver2, wantClass: false},
		{name: "policy rule", input: baseInput(), device: approver1, wantClass: true},
		{name: "designated device", input: designatedInput, device: approver2, wantClass: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := provider.Evaluate(context.Background(), tc.input)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if decision.ApproverDeviceUUID != tc.device {
				t.Fatalf("approver = %q, want %q", decision.ApproverDeviceUUID, tc.device)
			}
			if got := decision.PrimaryApproverRoute.PolicyAuthorized(); got != tc.wantClass {
				t.Fatalf("route %+v policy-authorized=%t, want %t", decision.PrimaryApproverRoute, got, tc.wantClass)
			}
		})
	}
}

// T20: the reason taxonomy must not treat an explicit body device or self
// approval as policy authorization even when the policy enables the switch.
func TestPolicyResolvedApproverTaxonomy(t *testing.T) {
	for _, reason := range []string{ApproverRoutingExplicit, ApproverRoutingSelf, ApproverRoutingGuard, ""} {
		if PolicyResolvedApprover(reason) {
			t.Fatalf("reason %q was treated as policy-resolved", reason)
		}
	}
	for _, reason := range []string{ApproverRoutingRule, ApproverRoutingRule + ":prod-windows", ApproverRoutingDesignated} {
		if !PolicyResolvedApprover(reason) {
			t.Fatalf("reason %q was not treated as policy-resolved", reason)
		}
	}
	if !strings.HasPrefix(ApproverRoutingRule+":prod-windows", ApproverRoutingRule) {
		t.Fatal("rule reason prefix drifted")
	}
}
