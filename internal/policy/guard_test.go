package policy

import (
	"context"
	"errors"
	"testing"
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

func TestGuardedProviderRequiresPrimary(t *testing.T) {
	decision, err := NewGuardedProvider(nil).Evaluate(context.Background(), baseInput())
	if err == nil || decision.Effect != EffectDeny {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
}
