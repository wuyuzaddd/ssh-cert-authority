package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	subjectUUID   = "11111111-1111-4111-8111-111111111111"
	initiatorUUID = "22222222-2222-4222-8222-222222222222"
	targetUUID    = "33333333-3333-4333-8333-333333333333"
	hopUUID       = "44444444-4444-4444-8444-444444444444"
	restrictedTgt = "55555555-5555-4555-8555-555555555555"
	noBreakGlass  = "66666666-6666-4666-8666-666666666666"
	devTarget     = "77777777-7777-4777-8777-777777777777"
	idpTarget     = "99999999-9999-4999-8999-999999999999"
	approver1     = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	approver2     = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

func loadDefaultPolicy(t *testing.T, attrs AttributeProvider) *YAMLProvider {
	t.Helper()
	provider, err := LoadYAMLFile("testdata/default-policy.yaml", attrs)
	if err != nil {
		t.Fatalf("load default policy: %v", err)
	}
	return provider
}

func baseInput() Input {
	return Input{
		SubjectUUID:              subjectUUID,
		SubjectType:              "HUMAN",
		InitiatorUUID:            initiatorUUID,
		InitiatorPlatform:        "WINDOWS",
		InitiatorClientType:      "WINDOWS_GUI",
		InitiatorApprovalCapable: true,
		TargetUUID:               targetUUID,
		ConnectionMode:           "DIRECT",
		AppContext:               "ssh",
		Principals:               []string{"deploy"},
		CertificatePurpose:       "STANDARD",
		RequestedTTL:             300 * time.Second,
	}
}

func copyDocument(t *testing.T, provider *YAMLProvider) *Document {
	t.Helper()
	doc := *provider.doc
	doc.TargetGroups = append([]TargetGroup(nil), provider.doc.TargetGroups...)
	for i := range doc.TargetGroups {
		group := provider.doc.TargetGroups[i]
		group.TargetUUIDs = append([]string(nil), group.TargetUUIDs...)
		group.CMDBGroups = append([]string(nil), group.CMDBGroups...)
		group.IDPGroups = append([]string(nil), group.IDPGroups...)
		group.Principals = append([]string(nil), group.Principals...)
		doc.TargetGroups[i] = group
	}
	return &doc
}

func TestEvaluateDefaultPolicyVector(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	in := baseInput()

	decision, err := provider.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() {
		t.Fatalf("effect = %s, want ALLOW (reasons=%v)", decision.Effect, decision.Reasons)
	}
	if decision.PolicyID != "default-v1" {
		t.Fatalf("policy id = %q", decision.PolicyID)
	}
	if decision.TTLCap != 300*time.Second {
		t.Fatalf("ttl cap = %v, want 300s", decision.TTLCap)
	}
	if got := decision.EffectiveTTL(in.RequestedTTL); got != 300*time.Second {
		t.Fatalf("effective ttl = %v, want 300s", got)
	}
	if decision.RequiredApprovals != 2 {
		t.Fatalf("required approvals = %d, want 2", decision.RequiredApprovals)
	}
	if decision.AutoSignAllowed {
		t.Fatalf("auto sign must be disabled for prod-db")
	}
	if decision.ApproverDeviceUUID != approver1 {
		t.Fatalf("approver = %q, want %q", decision.ApproverDeviceUUID, approver1)
	}
	if decision.ApproverFallback != 15*time.Second {
		t.Fatalf("fallback = %v, want 15s", decision.ApproverFallback)
	}
	if decision.SingleDeviceMode {
		t.Fatalf("single-device mode should be off by default")
	}
}

func TestEvaluateTTLIsCapped(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	in := baseInput()
	in.TargetUUID = devTarget
	in.CMDBGroups = []string{"dev"}
	in.InitiatorClientType = "LINUX_GUI"
	in.RequestedTTL = 1800 * time.Second
	in.LocalGrantPresented = true
	in.LocalGrantValid = true

	decision, err := provider.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() {
		t.Fatalf("effect = %s, want ALLOW", decision.Effect)
	}
	if decision.TTLCap != 900*time.Second {
		t.Fatalf("ttl cap = %v, want 900s", decision.TTLCap)
	}
	if got := decision.EffectiveTTL(in.RequestedTTL); got != 900*time.Second {
		t.Fatalf("effective ttl = %v, want 900s", got)
	}
	if !contains(decision.Reasons, ReasonTTLCapped) {
		t.Fatalf("reasons = %v, want %s", decision.Reasons, ReasonTTLCapped)
	}
	if decision.ApproverDeviceUUID != initiatorUUID {
		t.Fatalf("approver = %q, want GUI initiator %q", decision.ApproverDeviceUUID, initiatorUUID)
	}
	if !decision.AutoSignAllowed {
		t.Fatalf("dev group should allow auto sign with a valid LocalGrant")
	}
}

func TestEvaluateDenies(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)

	t.Run("unknown target", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = "88888888-8888-4888-8888-888888888888"
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertDenied(t, decision, ReasonTargetNotAllowed)
	})

	t.Run("principal not allowed", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = restrictedTgt
		in.Principals = []string{"alice"}
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertDenied(t, decision, ReasonPrincipalNotAllowed)
	})

	t.Run("global principal whitelist", func(t *testing.T) {
		in := baseInput()
		in.Principals = []string{"mallory"}
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertDenied(t, decision, ReasonPrincipalNotAllowed)
	})

	t.Run("break glass not allowed", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = noBreakGlass
		in.CertificatePurpose = "BREAK_GLASS_CACHE"
		in.RequestedTTL = 3600 * time.Second
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertDenied(t, decision, ReasonBreakGlassNotAllowed)
	})

	t.Run("headless without approver", func(t *testing.T) {
		in := baseInput()
		in.InitiatorPlatform = "LINUX"
		in.InitiatorClientType = "LINUX_HEADLESS"
		in.InitiatorApprovalCapable = false
		in.TargetUUID = restrictedTgt
		in.Principals = []string{"dba"}
		// restricted has 1 approval; remove the designated fallback so policy
		// must deny rather than silently route.
		doc := copyDocument(t, provider)
		doc.ApproverRouting.Designated = ""
		doc.ApproverRouting.DesignatedDeviceUUID = ""
		noDesignated, err := NewYAMLProvider(doc, nil)
		if err != nil {
			t.Fatalf("provider: %v", err)
		}
		decision, err := noDesignated.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertDenied(t, decision, ReasonApproverNotResolved)
	})

	t.Run("invalid principal uuid", func(t *testing.T) {
		in := baseInput()
		in.Principals = []string{"11111111-1111-4111-8111-111111111111"}
		decision, err := provider.Evaluate(context.Background(), in)
		if err == nil {
			t.Fatalf("expected fail-closed error")
		}
		assertDenied(t, decision, ReasonInvalidInput)
		if !errors.Is(err, ErrProviderError) {
			t.Fatalf("error = %v, want ErrProviderError", err)
		}
	})

	t.Run("headless cannot be approval capable", func(t *testing.T) {
		in := baseInput()
		in.InitiatorClientType = "LINUX_HEADLESS"
		in.InitiatorApprovalCapable = true
		decision, err := provider.Evaluate(context.Background(), in)
		if err == nil {
			t.Fatalf("expected fail-closed error")
		}
		assertDenied(t, decision, ReasonInvalidInput)
	})

	t.Run("invalid app context", func(t *testing.T) {
		in := baseInput()
		in.AppContext = "SSH"
		decision, err := provider.Evaluate(context.Background(), in)
		if err == nil {
			t.Fatalf("expected fail-closed error")
		}
		assertDenied(t, decision, ReasonInvalidInput)
	})

	t.Run("invalid certificate purpose", func(t *testing.T) {
		in := baseInput()
		in.CertificatePurpose = "OTHER"
		decision, err := provider.Evaluate(context.Background(), in)
		if err == nil {
			t.Fatalf("expected fail-closed error")
		}
		assertDenied(t, decision, ReasonInvalidInput)
	})
}

func TestEvaluateBreakGlass(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)

	t.Run("allowed with cap", func(t *testing.T) {
		in := baseInput()
		in.CertificatePurpose = "BREAK_GLASS_CACHE"
		in.RequestedTTL = 7 * 24 * time.Hour
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() {
			t.Fatalf("effect = %s, reasons=%v", decision.Effect, decision.Reasons)
		}
		if decision.TTLCap != 7*24*time.Hour {
			t.Fatalf("ttl cap = %v, want 7d", decision.TTLCap)
		}
		if decision.RequiredApprovals != 2 {
			t.Fatalf("required approvals = %d, want 2", decision.RequiredApprovals)
		}
		if !contains(decision.Reasons, "BREAK_GLASS_ALLOWED") {
			t.Fatalf("reasons = %v, want BREAK_GLASS_ALLOWED", decision.Reasons)
		}
	})

	t.Run("group cap is stricter", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = devTarget
		in.CMDBGroups = []string{"dev"}
		in.CertificatePurpose = "BREAK_GLASS_CACHE"
		in.RequestedTTL = 7 * 24 * time.Hour
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if decision.TTLCap != time.Hour {
			t.Fatalf("ttl cap = %v, want 1h", decision.TTLCap)
		}
		if got := decision.EffectiveTTL(in.RequestedTTL); got != time.Hour {
			t.Fatalf("effective ttl = %v, want 1h", got)
		}
	})

	t.Run("below break-glass minimum", func(t *testing.T) {
		in := baseInput()
		in.CertificatePurpose = "BREAK_GLASS_CACHE"
		in.RequestedTTL = 60 * time.Second
		decision, _ := provider.Evaluate(context.Background(), in)
		assertDenied(t, decision, ReasonTTLBelowMinimum)
	})
}

func TestEvaluateBreakGlassApprovalBypassAndLocalGrantIgnored(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)

	t.Run("required approvals zero without LocalGrant is allowed for break glass", func(t *testing.T) {
		doc := copyDocument(t, provider)
		zero := 0
		allowAutoSign := true
		doc.RequiredApprovals = &zero
		doc.AutoSignAllowed = &allowAutoSign
		for i := range doc.TargetGroups {
			doc.TargetGroups[i].RequiredApprovals = nil
			doc.TargetGroups[i].AutoSignAllowed = nil
		}
		p, err := NewYAMLProvider(doc, nil)
		if err != nil {
			t.Fatalf("provider: %v", err)
		}
		in := baseInput()
		in.CertificatePurpose = "BREAK_GLASS_CACHE"
		in.RequestedTTL = 3600 * time.Second
		decision, err := p.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() {
			t.Fatalf("break glass zero approvals denied: %s reasons=%v", decision.Effect, decision.Reasons)
		}
		if !decision.BreakGlassAllowed || decision.PolicyID != "default-v1" || decision.TTLCap != 7*24*time.Hour {
			t.Fatalf("policy output lost break-glass fields: %+v", decision)
		}
		if decision.AutoSignAllowed {
			t.Fatal("break glass must not use LocalGrant auto-sign")
		}
		if !contains(decision.Reasons, "BREAK_GLASS_ALLOWED") {
			t.Fatalf("reasons = %v, want BREAK_GLASS_ALLOWED", decision.Reasons)
		}
	})

	t.Run("required approvals two without approver and invalid LocalGrant is allowed", func(t *testing.T) {
		doc := copyDocument(t, provider)
		noSelf := false
		doc.ApproverRouting.DefaultSelf = &noSelf
		doc.ApproverRouting.Designated = ""
		doc.ApproverRouting.DesignatedDeviceUUID = ""
		doc.ApproverRouting.SecondaryDeviceUUIDs = nil
		doc.ApproverRouting.Rules = nil
		p, err := NewYAMLProvider(doc, nil)
		if err != nil {
			t.Fatalf("provider: %v", err)
		}
		in := baseInput()
		in.CertificatePurpose = "BREAK_GLASS_CACHE"
		in.InitiatorPlatform = "LINUX"
		in.InitiatorClientType = "LINUX_HEADLESS"
		in.InitiatorApprovalCapable = false
		in.RequestedTTL = 3600 * time.Second
		in.LocalGrantPresented = true
		in.LocalGrantValid = false
		decision, err := p.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() {
			t.Fatalf("break glass two-person request denied: %s reasons=%v", decision.Effect, decision.Reasons)
		}
		if decision.RequiredApprovals != 2 || !decision.BreakGlassAllowed || decision.ApproverDeviceUUID != "" {
			t.Fatalf("unexpected break-glass policy output: %+v", decision)
		}
		if contains(decision.Reasons, ReasonLocalGrantInvalid) || contains(decision.Reasons, ReasonApproverNotResolved) {
			t.Fatalf("break-glass reasons leaked approval/grant gates: %v", decision.Reasons)
		}
	})

	t.Run("break_glass_allowed false still fails closed", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = noBreakGlass
		in.CertificatePurpose = "BREAK_GLASS_CACHE"
		in.RequestedTTL = 3600 * time.Second
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertDenied(t, decision, ReasonBreakGlassNotAllowed)
	})

	t.Run("standard zero approval still requires LocalGrant", func(t *testing.T) {
		doc := copyDocument(t, provider)
		zero := 0
		doc.RequiredApprovals = &zero
		for i := range doc.TargetGroups {
			doc.TargetGroups[i].RequiredApprovals = nil
		}
		p, err := NewYAMLProvider(doc, nil)
		if err != nil {
			t.Fatalf("provider: %v", err)
		}
		in := baseInput()
		in.TargetUUID = devTarget
		in.CMDBGroups = []string{"dev"}
		decision, err := p.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertDenied(t, decision, ReasonLocalGrantRequired)
	})
}

func TestEvaluateReportsBreakGlassAllowed(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)

	t.Run("default denies when no group overrides", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = idpTarget
		in.IDPGroups = []string{"team-a"}
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() {
			t.Fatalf("effect = %s, reasons=%v", decision.Effect, decision.Reasons)
		}
		if decision.BreakGlassAllowed {
			t.Fatal("BreakGlassAllowed = true, want the disabled default")
		}
	})

	t.Run("group override enables break glass", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = devTarget
		in.CMDBGroups = []string{"dev"}
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() {
			t.Fatalf("effect = %s, reasons=%v", decision.Effect, decision.Reasons)
		}
		if !decision.BreakGlassAllowed {
			t.Fatal("BreakGlassAllowed = false, want the dev group override")
		}
	})

	t.Run("group override cannot widen an enabled default", func(t *testing.T) {
		doc := copyDocument(t, provider)
		allow := true
		doc.BreakGlassAllowed = &allow
		override, err := NewYAMLProvider(doc, nil)
		if err != nil {
			t.Fatalf("provider: %v", err)
		}
		in := baseInput()
		in.TargetUUID = noBreakGlass
		decision, err := override.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() {
			t.Fatalf("effect = %s, reasons=%v", decision.Effect, decision.Reasons)
		}
		if decision.BreakGlassAllowed {
			t.Fatal("BreakGlassAllowed = true, want the per-group false override")
		}
	})
}

func TestEvaluateSingleDeviceModeFromPolicy(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	doc := copyDocument(t, provider)
	doc.SingleDeviceMode = true
	one := 1
	for i := range doc.TargetGroups {
		if doc.TargetGroups[i].Name == "prod-db" {
			doc.TargetGroups[i].RequiredApprovals = &one
		}
	}
	provider2, err := NewYAMLProvider(doc, nil)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}

	decision, err := provider2.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() {
		t.Fatalf("effect = %s, reasons=%v", decision.Effect, decision.Reasons)
	}
	if !decision.SingleDeviceMode {
		t.Fatalf("single_device_mode must be echoed in the decision")
	}
	if decision.RequiredApprovals != 1 {
		t.Fatalf("required approvals = %d, want 1", decision.RequiredApprovals)
	}
	if contains(decision.Reasons, "SINGLE_DEVICE_APPROVALS_CAPPED") {
		t.Fatalf("single-device mode must not silently cap a configured count: %v", decision.Reasons)
	}
}

func singleDeviceYAML(requiredApprovals int, groupOverrides string) string {
	return fmt.Sprintf(`version: "1"
policy_id: single-device
single_device_mode: true
required_approvals: %d
auto_sign_allowed: true
target_groups:
  - name: prod
    target_uuids: ["33333333-3333-4333-8333-333333333333"]
%s`, requiredApprovals, groupOverrides)
}

func TestSingleDeviceModeRejectsInvalidApprovalCountsAtLoad(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{name: "zero approvals", yaml: singleDeviceYAML(0, "")},
		{name: "two approvals", yaml: singleDeviceYAML(2, "")},
		{name: "group two approvals", yaml: singleDeviceYAML(1, "    required_approvals: 2\n")},
		{name: "group zero approvals", yaml: singleDeviceYAML(1, "    required_approvals: 0\n    auto_sign_allowed: true\n")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseYAML([]byte(tc.yaml), nil); err == nil {
				t.Fatalf("single_device_mode accepted an invalid required_approvals value")
			}
		})
	}
}

func TestSingleDeviceModeLoadsWithExactlyOneApproval(t *testing.T) {
	provider, err := ParseYAML([]byte(singleDeviceYAML(1, "")), nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() || decision.RequiredApprovals != 1 || !decision.SingleDeviceMode {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestZeroApprovalsRequireAutoSignAtLoad(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "global zero without auto sign",
			yaml: `version: "1"
policy_id: zero
required_approvals: 0
auto_sign_allowed: false
target_groups:
  - name: prod
    target_uuids: ["33333333-3333-4333-8333-333333333333"]
`,
		},
		{
			name: "group zero with auto sign disabled",
			yaml: `version: "1"
policy_id: zero
auto_sign_allowed: true
target_groups:
  - name: prod
    target_uuids: ["33333333-3333-4333-8333-333333333333"]
    required_approvals: 0
    auto_sign_allowed: false
`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseYAML([]byte(tc.yaml), nil); err == nil {
				t.Fatalf("required_approvals=0 was accepted without auto_sign_allowed=true")
			}
		})
	}
}

func TestEvaluateZeroApprovalsWithAutoSignDisabledDenies(t *testing.T) {
	provider, err := ParseYAML([]byte(`version: "1"
policy_id: zero
required_approvals: 0
auto_sign_allowed: true
target_groups:
  - name: prod
    target_uuids: ["33333333-3333-4333-8333-333333333333"]
    auto_sign_allowed: false
`), nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	assertDenied(t, decision, ReasonZeroApprovalsRequiresAutoSign)
}

func TestEvaluateExplicitApprover(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	in := baseInput()
	in.InitiatorPlatform = "LINUX"
	in.InitiatorClientType = "LINUX_HEADLESS"
	in.InitiatorApprovalCapable = false
	in.ApproverDeviceUUID = approver2

	decision, err := provider.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() || decision.ApproverDeviceUUID != approver2 {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestEvaluateDesignatedApprover(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	in := baseInput()
	in.InitiatorPlatform = "LINUX"
	in.InitiatorClientType = "LINUX_HEADLESS"
	in.InitiatorApprovalCapable = false
	in.TargetUUID = restrictedTgt
	in.Principals = []string{"dba"}

	decision, err := provider.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision.ApproverDeviceUUID != approver2 {
		t.Fatalf("approver = %q, want designated %q", decision.ApproverDeviceUUID, approver2)
	}
	if !contains(decision.Reasons, "APPROVER_DESIGNATED") {
		t.Fatalf("reasons = %v", decision.Reasons)
	}
}

func TestEvaluatePolicyFallbackAfterSeconds(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	doc := copyDocument(t, provider)
	fallback := 42
	doc.ApproverRouting.FallbackAfterSeconds = &fallback
	provider2, err := NewYAMLProvider(doc, nil)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	decision, err := provider2.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision.ApproverFallback != 42*time.Second {
		t.Fatalf("fallback = %v, want 42s", decision.ApproverFallback)
	}
}

func TestEvaluateTwoPersonDisablesAutoSign(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	doc := copyDocument(t, provider)
	for i := range doc.TargetGroups {
		if doc.TargetGroups[i].Name == "prod-db" {
			trueValue := true
			doc.TargetGroups[i].AutoSignAllowed = &trueValue
		}
	}
	provider2, err := NewYAMLProvider(doc, nil)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}

	in := baseInput()
	in.LocalGrantPresented = true
	in.LocalGrantValid = true
	decision, err := provider2.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision.RequiredApprovals != 2 {
		t.Fatalf("required approvals = %d, want 2", decision.RequiredApprovals)
	}
	if decision.AutoSignAllowed {
		t.Fatalf("auto sign must be disabled for two-person approval")
	}
	if !contains(decision.Reasons, ReasonTwoPersonAutoSignDeny) {
		t.Fatalf("reasons = %v, want %s", decision.Reasons, ReasonTwoPersonAutoSignDeny)
	}
}

func TestEvaluateLocalGrantCombination(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)

	devInput := func() Input {
		in := baseInput()
		in.TargetUUID = devTarget
		in.CMDBGroups = []string{"dev"}
		return in
	}

	t.Run("policy allows and grant valid", func(t *testing.T) {
		in := devInput()
		in.LocalGrantPresented = true
		in.LocalGrantValid = true
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.AutoSignAllowed {
			t.Fatalf("auto sign = false, reasons=%v", decision.Reasons)
		}
		if !contains(decision.Reasons, ReasonAutoSignAllowed) {
			t.Fatalf("reasons = %v", decision.Reasons)
		}
	})

	t.Run("policy allows but grant absent", func(t *testing.T) {
		decision, err := provider.Evaluate(context.Background(), devInput())
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if decision.AutoSignAllowed {
			t.Fatalf("auto sign must require a LocalGrant assertion")
		}
		if !contains(decision.Reasons, ReasonLocalGrantRequired) {
			t.Fatalf("reasons = %v, want %s", decision.Reasons, ReasonLocalGrantRequired)
		}
	})

	t.Run("invalid grant is denied", func(t *testing.T) {
		in := devInput()
		in.LocalGrantPresented = true
		in.LocalGrantValid = false
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertDenied(t, decision, ReasonLocalGrantInvalid)
	})

	t.Run("policy forbids auto sign", func(t *testing.T) {
		in := baseInput()
		in.LocalGrantPresented = true
		in.LocalGrantValid = true
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if decision.AutoSignAllowed {
			t.Fatalf("prod-db must not auto-sign")
		}
	})
}

func TestEvaluateZeroApprovalsAutoSignRequiresGrant(t *testing.T) {
	provider := loadDefaultPolicy(t, nil)
	doc := copyDocument(t, provider)
	zero := 0
	doc.RequiredApprovals = &zero
	provider2, err := NewYAMLProvider(doc, nil)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}

	zeroInput := func() Input {
		in := baseInput()
		in.InitiatorPlatform = "LINUX"
		in.InitiatorClientType = "LINUX_HEADLESS"
		in.InitiatorApprovalCapable = false
		in.TargetUUID = noBreakGlass
		return in
	}

	t.Run("without a grant the request is denied", func(t *testing.T) {
		decision, err := provider2.Evaluate(context.Background(), zeroInput())
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertDenied(t, decision, ReasonLocalGrantRequired)
		if decision.RequiredApprovals != 0 || decision.AutoSignAllowed {
			t.Fatalf("denied zero-approval decision must not expose auto-sign: %+v", decision)
		}
	})

	t.Run("with a valid grant auto-sign is a candidate", func(t *testing.T) {
		in := zeroInput()
		in.LocalGrantPresented = true
		in.LocalGrantValid = true
		decision, err := provider2.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() || !decision.AutoSignAllowed || decision.RequiredApprovals != 0 {
			t.Fatalf("decision = %+v", decision)
		}
	})
}

func TestEvaluateUsesCMDBAndIDPAttributes(t *testing.T) {
	attrs := StaticAttributeProvider{
		BySubject: map[string]Attributes{
			subjectUUID: {IDPGroups: []string{"team-a"}},
		},
		ByTarget: map[string]Attributes{
			devTarget: {CMDBGroups: []string{"dev"}},
		},
	}
	provider := loadDefaultPolicy(t, attrs)

	t.Run("cmdb group matches target", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = devTarget
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() {
			t.Fatalf("effect = %s, reasons=%v", decision.Effect, decision.Reasons)
		}
		if decision.RequiredApprovals != 1 {
			t.Fatalf("required approvals = %d, want 1", decision.RequiredApprovals)
		}
	})

	t.Run("idp group matches target", func(t *testing.T) {
		in := baseInput()
		in.TargetUUID = idpTarget
		in.InitiatorPlatform = "LINUX"
		in.InitiatorClientType = "LINUX_GUI"
		decision, err := provider.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if !decision.Allowed() {
			t.Fatalf("effect = %s, reasons=%v", decision.Effect, decision.Reasons)
		}
	})

	t.Run("idp group missing denies", func(t *testing.T) {
		withoutIDP := loadDefaultPolicy(t, nil)
		in := baseInput()
		in.TargetUUID = idpTarget
		decision, err := withoutIDP.Evaluate(context.Background(), in)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertDenied(t, decision, ReasonTargetNotAllowed)
	})
}

func TestEvaluateAttributeFailureIsFailClosed(t *testing.T) {
	attrs := AttributeProviderFunc(func(context.Context, Input) (Attributes, error) {
		return Attributes{}, errors.New("cmdb unavailable")
	})
	provider := loadDefaultPolicy(t, attrs)
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err == nil {
		t.Fatalf("expected error")
	}
	if !errors.Is(err, ErrProviderError) {
		t.Fatalf("error = %v, want ErrProviderError", err)
	}
	assertDenied(t, decision, ReasonAttributesUnavailable)
}

func TestDedupePreserveOrder(t *testing.T) {
	got := dedupePreserveOrder([]string{" b ", "a", "b", "", "a", "c"})
	want := []string{"b", "a", "c"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestEffectiveTTL(t *testing.T) {
	decision := Decision{TTLCap: 5 * time.Minute}
	if got := decision.EffectiveTTL(2 * time.Minute); got != 2*time.Minute {
		t.Fatalf("got %v, want 2m", got)
	}
	if got := decision.EffectiveTTL(10 * time.Minute); got != 5*time.Minute {
		t.Fatalf("got %v, want 5m", got)
	}
	zero := Decision{}
	if got := zero.EffectiveTTL(time.Minute); got != 0 {
		t.Fatalf("unexpected %v", got)
	}
}

func TestDefaultPolicyTTLCapIs900WhenOmitted(t *testing.T) {
	provider, err := ParseYAML([]byte(`version: "1"
policy_id: test
target_groups:
  - name: prod
    target_uuids: ["33333333-3333-4333-8333-333333333333"]
`), nil)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatal(err)
	}
	if decision.TTLCap != 900*time.Second {
		t.Fatalf("default ttl cap = %v, want 900s", decision.TTLCap)
	}
}

func TestPolicyDocumentValidation(t *testing.T) {
	valid := func() string {
		return `version: "1"
policy_id: test
target_groups:
  - name: prod
    target_uuids: ["33333333-3333-4333-8333-333333333333"]
`
	}
	tests := []struct {
		name string
		yaml string
	}{
		{name: "unknown key", yaml: valid() + "unknown_field: true\n"},
		{name: "missing version", yaml: strings.Replace(valid(), "version: \"1\"\n", "", 1)},
		{name: "missing policy id", yaml: strings.Replace(valid(), "policy_id: test\n", "", 1)},
		{name: "no target groups", yaml: "version: \"1\"\npolicy_id: test\n"},
		{name: "match-all group", yaml: "version: \"1\"\npolicy_id: test\ntarget_groups:\n  - name: all\n"},
		{name: "bad uuid", yaml: "version: \"1\"\npolicy_id: test\ntarget_groups:\n  - name: x\n    target_uuids: [not-a-uuid]\n"},
		{name: "bad approvals", yaml: valid() + "required_approvals: 3\n"},
		{name: "bad ttl cap", yaml: valid() + "defaults:\n  ttl_cap_seconds: 10\n"},
		{name: "ttl cap above hard max", yaml: valid() + "defaults:\n  ttl_cap_seconds: 3601\n"},
		{name: "bad fallback", yaml: valid() + "approver_routing:\n  fallback_after_seconds: 301\n"},
		{name: "duplicate group", yaml: valid() + "  - name: prod\n    cmdb_groups: [dev]\n"},
		{name: "bad principal pattern", yaml: valid() + "principals:\n  allow: [1bad]\n"},
		{name: "bad match app context", yaml: valid() + "approver_routing:\n  rules:\n    - device_uuid: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n      match:\n        app_context: SSH\n"},
		{name: "bad approver uuid", yaml: valid() + "approver_routing:\n  rules:\n    - device_uuid: nope\n"},
		{name: "unknown target group in rule", yaml: valid() + "approver_routing:\n  rules:\n    - device_uuid: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n      match:\n        target_groups: [missing]\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseYAML([]byte(tc.yaml), nil); err == nil {
				t.Fatalf("expected validation error")
			}
		})
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want || strings.HasPrefix(v, want+":") {
			return true
		}
	}
	return false
}

func assertDenied(t *testing.T, decision Decision, reason string) {
	t.Helper()
	if decision.Effect != EffectDeny {
		t.Fatalf("effect = %s, want DENY", decision.Effect)
	}
	if !contains(decision.Reasons, reason) {
		t.Fatalf("reasons = %v, want %s", decision.Reasons, reason)
	}
	if decision.PolicyID == "" {
		t.Fatalf("deny decision must carry a policy id")
	}
}
