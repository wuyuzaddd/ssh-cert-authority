package policy

import (
	"context"
	"errors"
	"testing"
	"time"
)

type stubProvider struct {
	decision Decision
	err      error
}

func (s stubProvider) Evaluate(context.Context, Input) (Decision, error) {
	return s.decision, s.err
}

func TestGuardedProviderFailClosed(t *testing.T) {
	primary := stubProvider{decision: Decision{
		Effect:            EffectAllow,
		PolicyID:          "yaml",
		TTLCap:            5 * 60,
		RequiredApprovals: 1,
	}}
	allow := stubProvider{decision: Decision{Effect: EffectAllow, PolicyID: "opa"}}
	deny := stubProvider{decision: Denied("opa", "denied by rego")}
	failing := stubProvider{err: errors.New("opa timeout")}

	decision, err := NewGuardedProvider(primary, allow).Evaluate(context.Background(), baseInput())
	if err != nil || !decision.Allowed() || decision.TTLCap != primary.decision.TTLCap {
		t.Fatalf("guard allow changed the primary decision: %+v err=%v", decision, err)
	}

	decision, err = NewGuardedProvider(primary, deny).Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Effect != EffectDeny || decision.PolicyID != "opa" {
		t.Fatalf("guard deny not enforced: %+v", decision)
	}

	decision, err = NewGuardedProvider(primary, failing).Evaluate(context.Background(), baseInput())
	if err == nil {
		t.Fatal("expected fail-closed error")
	}
	if decision.Effect != EffectDeny {
		t.Fatalf("fail-closed decision = %+v", decision)
	}
}

func TestGuardedProviderCanOnlyTighten(t *testing.T) {
	primary := stubProvider{decision: Decision{
		Effect:             EffectAllow,
		PolicyID:           "yaml",
		Reasons:            []string{"YAML_ALLOW"},
		TTLCap:             10 * time.Minute,
		RequiredApprovals:  1,
		AutoSignAllowed:    true,
		ApproverDeviceUUID: approver1,
		ApproverFallback:   15 * time.Second,
	}}
	tighten := stubProvider{decision: Decision{
		Effect:             EffectAllow,
		PolicyID:           "opa",
		Reasons:            []string{"OPA_TIGHTEN"},
		TTLCap:             5 * time.Minute,
		RequiredApprovals:  2,
		AutoSignAllowed:    false,
		ApproverDeviceUUID: approver2,
	}}

	decision, err := NewGuardedProvider(primary, tighten).Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() {
		t.Fatalf("decision = %+v", decision)
	}
	if decision.TTLCap != 5*time.Minute {
		t.Fatalf("ttl cap = %v, want the stricter guard cap", decision.TTLCap)
	}
	if decision.RequiredApprovals != 2 || decision.ApproverDeviceUUID != approver2 {
		t.Fatalf("approvals/routing = %+v", decision)
	}
	if decision.AutoSignAllowed {
		t.Fatalf("guard must be able to disable auto-sign")
	}
	if !contains(decision.Reasons, "YAML_ALLOW") || !contains(decision.Reasons, "OPA_TIGHTEN") {
		t.Fatalf("reasons = %v, want primary and guard reasons", decision.Reasons)
	}

	loosen := stubProvider{decision: Decision{
		Effect:            EffectAllow,
		PolicyID:          "opa",
		TTLCap:            20 * time.Minute,
		RequiredApprovals: 0,
		AutoSignAllowed:   true,
	}}
	decision, err = NewGuardedProvider(primary, loosen).Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision.TTLCap != 10*time.Minute || decision.RequiredApprovals != 1 {
		t.Fatalf("guard loosened the primary decision: %+v", decision)
	}
	if decision.ApproverDeviceUUID != approver1 {
		t.Fatalf("approver = %q, want primary %q", decision.ApproverDeviceUUID, approver1)
	}
}

func TestGuardedProviderRequiresPrimary(t *testing.T) {
	decision, err := NewGuardedProvider(nil).Evaluate(context.Background(), baseInput())
	if err == nil || decision.Effect != EffectDeny {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
}
