package policy

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// YAMLProvider evaluates a request against the built-in YAML policy document.
// The provider fails closed: invalid configuration is rejected at load time and
// any attribute lookup or evaluation error returns a DENY decision plus error.
type YAMLProvider struct {
	doc        *Document
	attributes AttributeProvider
}

// PolicyID returns the configured policy identifier.
func (p *YAMLProvider) PolicyID() string { return p.doc.PolicyID }

// RequireApprovalAssertion reports whether a decision must carry a device
// signature. The zero-value/uninitialized provider returns true so a wiring
// mistake can never weaken the approval trust chain.
func (p *YAMLProvider) RequireApprovalAssertion() bool {
	if p == nil || p.doc == nil || p.doc.RequireApprovalAssertion == nil {
		return true
	}
	return *p.doc.RequireApprovalAssertion
}

// Evaluate implements Provider.
func (p *YAMLProvider) Evaluate(ctx context.Context, in Input) (Decision, error) {
	if p == nil || p.doc == nil {
		return Denied("", ReasonProviderUnavailable), fmt.Errorf("%w: uninitialized provider", ErrProviderError)
	}
	if err := validateInput(in); err != nil {
		// Policy_Reasons is persisted and audited; keep it to stable codes and
		// never copy validation/provider error text into the decision.
		return Denied(p.doc.PolicyID, ReasonInvalidInput), fmt.Errorf("%w: %v", ErrProviderError, err)
	}

	if p.attributes != nil {
		attrs, err := p.attributes.Lookup(ctx, in)
		if err != nil {
			return Denied(p.doc.PolicyID, ReasonAttributesUnavailable), fmt.Errorf("%w: attributes: %v", ErrProviderError, err)
		}
		in.IDPGroups = dedupePreserveOrder(append(in.IDPGroups, attrs.IDPGroups...))
		in.CMDBGroups = dedupePreserveOrder(append(in.CMDBGroups, attrs.CMDBGroups...))
	}
	in.IDPGroups = dedupePreserveOrder(in.IDPGroups)
	in.CMDBGroups = dedupePreserveOrder(in.CMDBGroups)

	matched := p.matchingGroups(in)
	if len(matched) == 0 {
		return Denied(p.doc.PolicyID, ReasonTargetNotAllowed), nil
	}

	reasons := make([]string, 0, 8)
	groupNames := make([]string, 0, len(matched))
	for _, group := range matched {
		groupNames = append(groupNames, group.Name)
		reasons = appendReason(reasons, "TARGET_GROUP_MATCHED:"+group.Name)
	}

	if principal, ok := p.disallowedPrincipal(in.Principals, matched); !ok {
		return Denied(p.doc.PolicyID, ReasonPrincipalNotAllowed, principal), nil
	}

	limits := p.ttlLimits(in.CertificatePurpose, matched)
	if limits.DenyReason != "" {
		return Denied(p.doc.PolicyID, limits.DenyReason), nil
	}
	if in.RequestedTTL < limits.Minimum {
		return Denied(p.doc.PolicyID, ReasonTTLBelowMinimum), nil
	}
	if in.RequestedTTL > limits.Cap {
		reasons = appendReason(reasons, ReasonTTLCapped)
	}
	if limits.AllowReason != "" {
		reasons = appendReason(reasons, limits.AllowReason)
	}

	requiredApprovals := p.requiredApprovals(matched)
	singleDeviceMode := p.doc.SingleDeviceMode
	if requiredApprovals < 0 {
		requiredApprovals = 0
	}
	if requiredApprovals > 2 {
		requiredApprovals = 2
	}
	breakGlass := in.CertificatePurpose == string(domain.PurposeBreakGlassCache)
	// Single-device mode must never silently cap or drop the configured count:
	// it requires exactly one approver, so any other value is a contradiction
	// that must fail closed instead of being reinterpreted by the caller.
	// BREAK_GLASS_CACHE is authorized by its entitlement and is explicitly not
	// blocked by required_approvals or single-device approval semantics.
	if !breakGlass && singleDeviceMode && requiredApprovals != 1 {
		return Denied(p.doc.PolicyID, ReasonSingleDeviceRequiresOne), nil
	}

	autoSign := p.autoSignAllowed(matched)
	if !breakGlass {
		// Zero approvals are only meaningful as an explicit auto-sign candidate.
		// When the matched groups disable auto-sign the policy is contradictory;
		// deny rather than return an ALLOW that could be issued without approval.
		if requiredApprovals == 0 && !autoSign {
			return Denied(p.doc.PolicyID, ReasonZeroApprovalsRequiresAutoSign), nil
		}
		if in.LocalGrantPresented && !in.LocalGrantValid {
			return Denied(p.doc.PolicyID, ReasonLocalGrantInvalid), nil
		}
		// Zero approvals have no human fallback: without a LocalGrant assertion the
		// request can never be satisfied, so deny instead of returning an ALLOW
		// that a caller might issue or leave pending forever.
		if requiredApprovals == 0 && !in.LocalGrantPresented {
			return Denied(p.doc.PolicyID, ReasonLocalGrantRequired), nil
		}
		if requiredApprovals > 1 {
			autoSign = false
			reasons = appendReason(reasons, ReasonTwoPersonAutoSignDeny)
		} else if autoSign {
			if in.LocalGrantPresented {
				reasons = appendReason(reasons, ReasonAutoSignAllowed)
			} else {
				autoSign = false
				reasons = appendReason(reasons, ReasonLocalGrantRequired)
			}
		}
	} else {
		// BreakGlass cache issuance never uses the LocalGrant auto-sign path.
		autoSign = false
	}

	approver := ""
	route := domain.ApproverRoute{}
	if requiredApprovals > 0 {
		approver = in.ApproverDeviceUUID
		if approver != "" {
			route = domain.ApproverRoute{Kind: domain.ApproverRouteExplicit}
		} else {
			approver, route = p.resolveApprover(in, groupNames)
		}
		if approver == "" && !breakGlass {
			return Denied(p.doc.PolicyID, ReasonApproverNotResolved), nil
		}
		if approver != "" {
			route.AllowCrossSubject = p.allowCrossSubject()
			reasons = appendReason(reasons, route.Reason())
		}
	}

	return Decision{
		Effect:                  EffectAllow,
		PolicyID:                p.doc.PolicyID,
		Reasons:                 reasons,
		TTLCap:                  limits.Cap,
		RequiredApprovals:       requiredApprovals,
		AutoSignAllowed:         autoSign,
		ApproverDeviceUUID:      approver,
		PrimaryApproverRoute:    route,
		ApproverDeviceUUIDs:     p.approverDeviceUUIDs(in, approver, groupNames),
		ApproverFallback:        p.approverFallback(),
		ApproverFallbackEnabled: p.fallbackEnabled(),
		SingleDeviceMode:        singleDeviceMode,
		BreakGlassAllowed:       p.breakGlassAllowed(matched),
	}, nil
}

// allowCrossSubject returns the monotonic primary-route switch. Normalization
// always sets the pointer; a nil document keeps the secure default.
func (p *YAMLProvider) allowCrossSubject() bool {
	if p == nil || p.doc == nil || p.doc.ApproverRouting.AllowCrossSubject == nil {
		return false
	}
	return *p.doc.ApproverRouting.AllowCrossSubject
}

// fallbackEnabled returns the fallback kill switch. Like allowCrossSubject, a
// nil provider or empty document keeps the default (enabled) rather than
// panicking.
func (p *YAMLProvider) fallbackEnabled() bool {
	if p == nil || p.doc == nil || p.doc.ApproverRouting.FallbackEnabled == nil {
		return true
	}
	return *p.doc.ApproverRouting.FallbackEnabled
}

// approverDeviceUUIDs returns the routed approver set, primary first. Rules are
// ordered but every matching rule is a legitimate route, which lets a
// two-person target name a second approver without inventing a second routing
// mechanism. Explicit secondary_device_uuids are appended for deployments that
// route the second person by device identity rather than target attributes.
func (p *YAMLProvider) approverDeviceUUIDs(in Input, primary string, matchedGroups []string) []string {
	groupSet := make(map[string]struct{}, len(matchedGroups))
	for _, name := range matchedGroups {
		groupSet[name] = struct{}{}
	}
	uuids := make([]string, 0, 2+len(p.doc.ApproverRouting.Rules)+len(p.doc.ApproverRouting.SecondaryDeviceUUIDs))
	if primary != "" {
		uuids = append(uuids, primary)
	}
	for _, rule := range p.doc.ApproverRouting.Rules {
		if rule.matches(in, groupSet) {
			uuids = append(uuids, rule.DeviceUUID)
		}
	}
	uuids = append(uuids, p.doc.ApproverRouting.SecondaryDeviceUUIDs...)
	return dedupePreserveOrder(uuids)
}

// approverFallback returns the exclusive-window duration. A nil provider or
// empty document falls back to the process default of 15 seconds.
func (p *YAMLProvider) approverFallback() time.Duration {
	if p == nil || p.doc == nil || p.doc.ApproverRouting.FallbackAfterSeconds == nil {
		return 15 * time.Second
	}
	return time.Duration(*p.doc.ApproverRouting.FallbackAfterSeconds) * time.Second
}

func (p *YAMLProvider) matchingGroups(in Input) []TargetGroup {
	cmdbGroups := make(map[string]struct{}, len(in.CMDBGroups))
	for _, group := range in.CMDBGroups {
		cmdbGroups[group] = struct{}{}
	}
	idpGroups := make(map[string]struct{}, len(in.IDPGroups))
	for _, group := range in.IDPGroups {
		idpGroups[group] = struct{}{}
	}
	var matched []TargetGroup
	for _, group := range p.doc.TargetGroups {
		hit := false
		for _, uuid := range group.TargetUUIDs {
			if strings.EqualFold(uuid, in.TargetUUID) {
				hit = true
				break
			}
		}
		if !hit {
			for _, cmdbGroup := range group.CMDBGroups {
				if _, ok := cmdbGroups[cmdbGroup]; ok {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		if len(group.IDPGroups) > 0 {
			ok := false
			for _, idpGroup := range group.IDPGroups {
				if _, exists := idpGroups[idpGroup]; exists {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		matched = append(matched, group)
	}
	return matched
}

func (p *YAMLProvider) disallowedPrincipal(principals []string, groups []TargetGroup) (string, bool) {
	if len(p.doc.Principals.Allow) > 0 {
		for _, principal := range principals {
			if !matchesAny(principal, p.doc.Principals.Allow) {
				return "GLOBAL:" + principal, false
			}
		}
	}
	for _, group := range groups {
		if len(group.Principals) == 0 {
			continue
		}
		for _, principal := range principals {
			if !matchesAny(principal, group.Principals) {
				return "GROUP " + group.Name + ": " + principal, false
			}
		}
	}
	return "", true
}

type ttlLimitsResult struct {
	Cap         time.Duration
	Minimum     time.Duration
	DenyReason  string
	AllowReason string
}

func (p *YAMLProvider) ttlLimits(purpose string, groups []TargetGroup) ttlLimitsResult {
	switch purpose {
	case string(domain.PurposeBreakGlassCache):
		if !p.breakGlassAllowed(groups) {
			return ttlLimitsResult{DenyReason: ReasonBreakGlassNotAllowed}
		}
		seconds := p.doc.Defaults.BreakGlassTTLCapSeconds
		overridden := false
		for _, group := range groups {
			if group.BreakGlassTTLCapSeconds == nil {
				continue
			}
			if !overridden || *group.BreakGlassTTLCapSeconds < seconds {
				seconds = *group.BreakGlassTTLCapSeconds
			}
			overridden = true
		}
		if seconds > breakGlassHardMaxTTL {
			seconds = breakGlassHardMaxTTL
		}
		return ttlLimitsResult{
			Cap:         time.Duration(seconds) * time.Second,
			Minimum:     time.Duration(minimumBreakGlassTTL) * time.Second,
			AllowReason: "BREAK_GLASS_ALLOWED",
		}
	case string(domain.PurposeStandard):
		seconds := p.doc.Defaults.TTLCapSeconds
		for _, group := range groups {
			if group.TTLCapSeconds != nil && *group.TTLCapSeconds < seconds {
				seconds = *group.TTLCapSeconds
			}
		}
		if seconds > standardHardMaxTTL {
			seconds = standardHardMaxTTL
		}
		return ttlLimitsResult{
			Cap:     time.Duration(seconds) * time.Second,
			Minimum: time.Duration(minimumStandardTTL) * time.Second,
		}
	default:
		return ttlLimitsResult{DenyReason: ReasonInvalidInput}
	}
}

func (p *YAMLProvider) requiredApprovals(groups []TargetGroup) int {
	required := 1
	if p.doc.RequiredApprovals != nil {
		required = *p.doc.RequiredApprovals
	}
	for _, group := range groups {
		if group.RequiredApprovals != nil && *group.RequiredApprovals > required {
			required = *group.RequiredApprovals
		}
	}
	return required
}

// groupBoolAllowed resolves a policy boolean that can be enabled or disabled
// per target group. The base switch is the default; every explicit group value
// participates, and any explicit false always wins so a group can never be
// widened by another group.
func groupBoolAllowed(base *bool, groups []TargetGroup, override func(TargetGroup) *bool) bool {
	allowed := base != nil && *base
	for _, group := range groups {
		value := override(group)
		if value == nil {
			continue
		}
		if !*value {
			return false
		}
		allowed = true
	}
	return allowed
}

func (p *YAMLProvider) autoSignAllowed(groups []TargetGroup) bool {
	return groupBoolAllowed(p.doc.AutoSignAllowed, groups, func(group TargetGroup) *bool {
		return group.AutoSignAllowed
	})
}

func (p *YAMLProvider) breakGlassAllowed(groups []TargetGroup) bool {
	return groupBoolAllowed(p.doc.BreakGlassAllowed, groups, func(group TargetGroup) *bool {
		return group.BreakGlassAllowed
	})
}

func (p *YAMLProvider) resolveApprover(in Input, matchedGroups []string) (string, domain.ApproverRoute) {
	groupSet := make(map[string]struct{}, len(matchedGroups))
	for _, name := range matchedGroups {
		groupSet[name] = struct{}{}
	}
	for _, rule := range p.doc.ApproverRouting.Rules {
		if rule.matches(in, groupSet) {
			return rule.DeviceUUID, domain.ApproverRoute{Kind: domain.ApproverRouteRule, RuleName: rule.Name}
		}
	}
	defaultSelf := p.doc.ApproverRouting.DefaultSelf == nil || *p.doc.ApproverRouting.DefaultSelf
	if defaultSelf && in.InitiatorApprovalCapable && domain.ClientType(in.InitiatorClientType).IsGUI() {
		return in.InitiatorUUID, domain.ApproverRoute{Kind: domain.ApproverRouteSelf}
	}
	if designated := p.designatedApprover(); designated != "" {
		return designated, domain.ApproverRoute{Kind: domain.ApproverRouteDesignated}
	}
	return "", domain.ApproverRoute{}
}

func (p *YAMLProvider) designatedApprover() string {
	routing := p.doc.ApproverRouting
	if routing.DesignatedDeviceUUID != "" {
		return routing.DesignatedDeviceUUID
	}
	return routing.Designated
}

func (r ApproverRule) matches(in Input, matchedGroups map[string]struct{}) bool {
	m := r.Match
	if len(m.TargetGroups) > 0 {
		hit := false
		for _, name := range m.TargetGroups {
			if _, ok := matchedGroups[name]; ok {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if len(m.CMDBGroups) > 0 && !containsAny(in.CMDBGroups, m.CMDBGroups) {
		return false
	}
	if len(m.IDPGroups) > 0 && !containsAny(in.IDPGroups, m.IDPGroups) {
		return false
	}
	if m.SubjectType != "" && m.SubjectType != in.SubjectType {
		return false
	}
	if m.InitiatorPlatform != "" && m.InitiatorPlatform != in.InitiatorPlatform {
		return false
	}
	if m.InitiatorClientType != "" && m.InitiatorClientType != in.InitiatorClientType {
		return false
	}
	if m.AppContext != "" && m.AppContext != in.AppContext {
		return false
	}
	if m.ConnectionMode != "" && m.ConnectionMode != in.ConnectionMode {
		return false
	}
	if len(m.Principals) > 0 {
		hit := false
		for _, principal := range in.Principals {
			if matchesAny(principal, m.Principals) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func matchesAny(value string, patterns []string) bool {
	for _, pattern := range patterns {
		if pattern == "*" || pattern == value {
			return true
		}
		if strings.HasSuffix(pattern, "*") && strings.HasPrefix(value, strings.TrimSuffix(pattern, "*")) {
			return true
		}
	}
	return false
}

func containsAny(values, candidates []string) bool {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	for _, candidate := range candidates {
		if _, ok := set[candidate]; ok {
			return true
		}
	}
	return false
}
