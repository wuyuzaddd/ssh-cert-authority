package policy

import (
	"context"
	"fmt"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// EvaluateApprovalCapability applies the policy's device-level approval gate.
// The caller has already established the token client type; this method can
// only restrict GUI capability, never grant it to a headless device.
func (p *YAMLProvider) EvaluateApprovalCapability(_ context.Context, input domain.ApprovalCapabilityInput) (domain.ApprovalCapabilityDecision, error) {
	if p == nil || p.doc == nil {
		return domain.ApprovalCapabilityDecision{
			Allowed: false,
			Reasons: []string{ReasonProviderUnavailable},
		}, fmt.Errorf("%w: uninitialized YAML provider", ErrProviderError)
	}
	if !input.ClientType.IsGUI() {
		return domain.ApprovalCapabilityDecision{
			Allowed:  false,
			PolicyID: p.doc.PolicyID,
			Reasons:  []string{domain.ReasonApprovalCapabilityClientTypeNotGUI},
		}, nil
	}
	allow := true
	if p.doc.ApprovalCapability.Allow != nil {
		allow = *p.doc.ApprovalCapability.Allow
	}
	decision := domain.ApprovalCapabilityDecision{
		Allowed:  allow,
		PolicyID: p.doc.PolicyID,
	}
	if !allow {
		decision.Reasons = []string{ReasonApprovalCapabilityDenied}
	}
	return decision, nil
}

// EvaluateApprovalCapability delegates to the primary provider when it supports
// device capability policy. Guards cannot grant capability; if the primary does
// not implement the seam, GUI eligibility remains the default and OPA approval
// gating is not available (see TODO.md).
func (g *GuardedProvider) EvaluateApprovalCapability(ctx context.Context, input domain.ApprovalCapabilityInput) (domain.ApprovalCapabilityDecision, error) {
	if g == nil || g.Primary == nil {
		return domain.ApprovalCapabilityDecision{
			Allowed: false,
			Reasons: []string{ReasonProviderUnavailable},
		}, fmt.Errorf("%w: guarded provider has no primary", ErrProviderError)
	}
	if provider, ok := g.Primary.(domain.ApprovalCapabilityPolicy); ok {
		return provider.EvaluateApprovalCapability(ctx, input)
	}
	return domain.ApprovalCapabilityDecision{Allowed: true}, nil
}

// Compile-time assertions: the built-in providers must satisfy both seams.
var (
	_ domain.ApprovalCapabilityPolicy = (*YAMLProvider)(nil)
	_ domain.ApprovalCapabilityPolicy = (*GuardedProvider)(nil)
)
