package policy

import (
	"context"
	"fmt"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// GuardedProvider evaluates a primary provider (the built-in YAML policy) and
// then one or more guards (for example OPA). A guard can only restrict the
// primary decision:
//   - any guard error returns the primary denial plus a fail-closed error;
//   - any guard DENY denies the request;
//   - a guard cannot raise TTL caps, lower approval counts or enable auto-sign.
//
// This is how OPA is enabled at runtime without replacing the YAML defaults.
type GuardedProvider struct {
	Primary Provider
	Guards  []Provider
}

// NewGuardedProvider returns a fail-closed composite provider.
func NewGuardedProvider(primary Provider, guards ...Provider) *GuardedProvider {
	return &GuardedProvider{Primary: primary, Guards: guards}
}

// RequireApprovalAssertion delegates to the primary provider. Guards may only
// restrict policy decisions, so they cannot weaken the approval trust chain.
// An unrecognized primary keeps the secure default of true.
func (g *GuardedProvider) RequireApprovalAssertion() bool {
	if g == nil || g.Primary == nil {
		return true
	}
	if provider, ok := g.Primary.(interface{ RequireApprovalAssertion() bool }); ok {
		return provider.RequireApprovalAssertion()
	}
	return true
}

// Evaluate implements Provider.
func (g *GuardedProvider) Evaluate(ctx context.Context, input Input) (Decision, error) {
	if g == nil || g.Primary == nil {
		return Denied("", ReasonProviderUnavailable), fmt.Errorf("%w: guarded provider has no primary", ErrProviderError)
	}
	decision, err := g.Primary.Evaluate(ctx, input)
	if err != nil {
		return decision, err
	}
	if !decision.Allowed() {
		return decision, nil
	}
	for _, guard := range g.Guards {
		if guard == nil {
			return Denied(decision.PolicyID, ReasonProviderUnavailable), fmt.Errorf("%w: nil policy guard", ErrProviderError)
		}
		guardDecision, guardErr := guard.Evaluate(ctx, input)
		if guardErr != nil {
			reasons := append([]string{}, decision.Reasons...)
			reasons = append(reasons, guardDecision.Reasons...)
			return Denied(decision.PolicyID, reasons...), guardErr
		}
		if !guardDecision.Allowed() {
			reasons := append([]string{}, guardDecision.Reasons...)
			reasons = append(reasons, decision.Reasons...)
			return Denied(guardDecision.PolicyID, reasons...), nil
		}
		var tightenErr error
		decision, tightenErr = tighten(decision, guardDecision, input)
		if tightenErr != nil {
			return decision, tightenErr
		}
	}
	return decision, nil
}

// tighten merges an ALLOW guard into the primary decision. Only stricter values
// are accepted: a guard may lower the TTL cap, raise the approval count, supply
// the approver for the raised count, or disable auto-sign. A guard can never
// raise the cap, lower approvals, or re-enable auto-sign.
func tighten(primary, guard Decision, in Input) (Decision, error) {
	merged := primary
	breakGlass := in.CertificatePurpose == string(domain.PurposeBreakGlassCache)
	for _, reason := range guard.Reasons {
		merged.Reasons = appendReason(merged.Reasons, reason)
	}
	if guard.TTLCap > 0 && (merged.TTLCap <= 0 || guard.TTLCap < merged.TTLCap) {
		merged.TTLCap = guard.TTLCap
	}
	if guard.RequiredApprovals > merged.RequiredApprovals {
		if guard.RequiredApprovals > 0 && guard.ApproverDeviceUUID == "" && !breakGlass {
			return Denied(primary.PolicyID, appendReason(merged.Reasons, ReasonApproverNotResolved)...),
				fmt.Errorf("%w: guard raised approvals without an approver", ErrProviderError)
		}
		merged.RequiredApprovals = guard.RequiredApprovals
		if guard.ApproverDeviceUUID != "" {
			merged.ApproverDeviceUUID = guard.ApproverDeviceUUID
			merged.ApproverDeviceUUIDs = dedupePreserveOrder(append(append([]string(nil), guard.ApproverDeviceUUIDs...), guard.ApproverDeviceUUID))
			// A guard-supplied approver is not one of the policy rule /
			// designated routes, and a guard may never widen routing. Keep the
			// primary-route subject check fail closed.
			merged.PrimaryApproverRoute = domain.ApproverRoute{Kind: domain.ApproverRouteGuard}
		}
	}
	if !guard.AutoSignAllowed {
		merged.AutoSignAllowed = false
	}
	// A guard may tighten the fallback switch but can never re-enable it. A
	// guard that does not express the field leaves the primary decision alone.
	if primary.ApproverFallbackEnabled && !guard.ApproverFallbackEnabled && guard.ApproverFallback > 0 {
		merged.ApproverFallbackEnabled = false
	}
	if guard.SingleDeviceMode {
		merged.SingleDeviceMode = true
	}
	if !breakGlass && merged.SingleDeviceMode && merged.RequiredApprovals != 1 {
		return Denied(primary.PolicyID, ReasonSingleDeviceRequiresOne), nil
	}
	return merged, nil
}
