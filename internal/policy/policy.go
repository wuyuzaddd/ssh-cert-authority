// Package policy defines the pluggable PolicyProvider boundary and the
// built-in policy implementations for the /v1 CA service.
//
// Policy providers never sign certificates and never mutate the request
// aggregate. They return an advisory decision that the S5 API layer applies:
// TTL clamping, required approval count, auto-sign eligibility and approver
// routing. Every provider MUST fail closed. A provider error is not an ALLOW;
// callers must deny issuance and persist the returned reasons in the request
// and audit outbox.
//
// The package deliberately has no knowledge of devices, Subjects, targets or
// principals beyond the string identifiers supplied in Input. IdP/CMDB
// adapters only enrich Input with attributes; their output never decides an
// issuance on its own.
package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// Effect is the policy outcome. Anything other than EffectAllow must be treated
// as a denial.
type Effect string

const (
	EffectAllow Effect = "ALLOW"
	EffectDeny  Effect = "DENY"
)

// Stable reason codes. Providers may add free-form reasons after these codes so
// that the request's Policy_Reasons and the audit outbox remain searchable.
const (
	ReasonInvalidInput          = "INVALID_POLICY_INPUT"
	ReasonTargetNotAllowed      = "TARGET_NOT_ALLOWED"
	ReasonPrincipalNotAllowed   = "PRINCIPAL_NOT_ALLOWED"
	ReasonTTLBelowMinimum       = "TTL_BELOW_MINIMUM"
	ReasonTTLCapped             = "TTL_CAPPED"
	ReasonBreakGlassNotAllowed  = "BREAK_GLASS_NOT_ALLOWED"
	ReasonApproverNotResolved   = "APPROVER_NOT_RESOLVED"
	ReasonTwoPersonAutoSignDeny = "AUTO_SIGN_DISABLED_FOR_TWO_PERSON"
	// ReasonAutoSignAllowed records that policy allows the LocalGrant
	// auto-sign path for this request.
	ReasonAutoSignAllowed       = "AUTO_SIGN_ALLOWED"
	ReasonProviderUnavailable   = "POLICY_PROVIDER_UNAVAILABLE"
	ReasonAttributesUnavailable = "POLICY_ATTRIBUTES_UNAVAILABLE"
	ReasonLocalGrantRequired    = "AUTO_SIGN_REQUIRES_LOCAL_GRANT"
	ReasonLocalGrantInvalid     = "LOCAL_GRANT_INVALID"

	// ReasonSingleDeviceRequiresOne means the policy decision contradicts
	// single-device mode. The request must be rejected, never issued.
	ReasonSingleDeviceRequiresOne = "SINGLE_DEVICE_REQUIRES_EXACTLY_ONE_APPROVAL"
	// ReasonZeroApprovalsRequiresAutoSign means zero approvals were configured
	// without an explicit auto-sign allowance, which is a policy contradiction.
	ReasonZeroApprovalsRequiresAutoSign = "ZERO_APPROVALS_REQUIRES_AUTO_SIGN"

	ReasonApprovalCapabilityDenied = "APPROVAL_CAPABILITY_DENIED_BY_POLICY"

	// ReasonApproverRoutingDenied is recorded when the resolved primary
	// approver device violates data-dictionary rule 18b.
	ReasonApproverRoutingDenied = "APPROVER_ROUTING_DENIED"
	// ReasonApproverOwnerRoute records the default SERVICE owner route.
	ReasonApproverOwnerRoute = "APPROVER_OWNER_ROUTE"
	// ReasonApproverCrossSubject records a policy-authorized cross-Subject
	// primary route.
	ReasonApproverCrossSubject = "APPROVER_CROSS_SUBJECT_ALLOWED"
)

// Primary approver routing reasons. Decision carries these as a typed
// domain.ApproverRoute; the constants remain for the persisted string
// vocabulary and compatibility with policy configuration/tests.
const (
	ApproverRoutingExplicit   = string(domain.ApproverRouteExplicit)
	ApproverRoutingSelf       = string(domain.ApproverRouteSelf)
	ApproverRoutingRule       = string(domain.ApproverRouteRule)
	ApproverRoutingDesignated = string(domain.ApproverRouteDesignated)
	// ApproverRoutingGuard marks an approver supplied by an OPA/guard layer.
	// Guards may tighten policy but never authorize a cross-Subject route.
	ApproverRoutingGuard = string(domain.ApproverRouteGuard)
)

// PolicyResolvedApprover reports whether a persisted reason names a device that
// policy resolved independently of the request body. Only these reasons can
// authorize a cross-Subject primary route when allow_cross_subject is enabled.
// Callers that already hold a typed domain.ApproverRoute should use
// ApproverRoute.PolicyAuthorized instead; this helper only exists for persisted
// strings and compatibility.
func PolicyResolvedApprover(reason string) bool {
	return domain.ParseApproverRoute(reason, false).PolicyAuthorized()
}

// Input is the complete decision input. Devices/Subjects are opaque IDs from
// the CA registry; no device UUID is ever a certificate principal.
//
// IDPGroups and CMDBGroups are optional IdP/CMDB attributes supplied by an
// AttributeProvider. They are never derived from the certificate principal list
// and never bypass policy matching.
type Input struct {
	SubjectUUID         string
	SubjectType         string
	IDPGroups           []string
	InitiatorUUID       string
	InitiatorPlatform   string
	InitiatorClientType string
	// InitiatorApprovalCapable must reflect the registered device capability.
	// Only GUI clients set this to true; Linux headless never does.
	InitiatorApprovalCapable bool
	TargetUUID               string
	CMDBGroups               []string
	ConnectionMode           string
	AppContext               string
	Principals               []string
	CertificatePurpose       string
	RequestedTTL             time.Duration
	// LocalGrantPresented/Valid are supplied by S5 once the LocalGrant
	// assertion is verified. The policy provider never verifies the signature;
	// it only decides whether a verified grant may take the auto-sign path.
	LocalGrantPresented bool
	LocalGrantValid     bool
	// ApproverDeviceUUID is an explicit caller/API routing target. When empty
	// the provider applies its configured approver rules and GUI self-approval.
	ApproverDeviceUUID string
}

// Decision is the policy result. TTLCap and RequiredApprovals are applied by
// the domain layer; AutoSignAllowed only permits a LocalGrant fast path while
// the CA is online. An empty ApproverDeviceUUID is invalid when
// RequiredApprovals > 0.
type Decision struct {
	Effect             Effect
	PolicyID           string
	Reasons            []string
	TTLCap             time.Duration
	RequiredApprovals  int
	AutoSignAllowed    bool
	ApproverDeviceUUID string
	// PrimaryApproverRoute is the typed primary approver resolution. It
	// replaces parallel reason/switch fields so a cross-Subject decision and
	// its audit reason cannot drift. Only rule/designated kinds authorize a
	// cross-Subject primary route.
	PrimaryApproverRoute domain.ApproverRoute
	// ApproverDeviceUUIDs lists every device the routing rules consider a
	// valid approver for this request, primary first. Two-person approval uses
	// it to reject an arbitrary GUI device as the second approver.
	ApproverDeviceUUIDs []string
	ApproverFallback    time.Duration
	// ApproverFallbackEnabled is the policy kill switch for the fallback
	// window. S5 only opens a request to another GUI device of the same Subject
	// when this is true and the window has elapsed.
	ApproverFallbackEnabled bool
	SingleDeviceMode        bool
}

// Provider evaluates a request. Implementations MUST fail closed: any error,
// timeout or ambiguous answer is returned as an error and the caller denies.
// Providers SHOULD return a DENY Decision alongside the error so the caller can
// persist Policy_ID and Policy_Reasons in the request and audit outbox.
type Provider interface {
	Evaluate(ctx context.Context, input Input) (Decision, error)
}

// Allowed reports whether the decision permits issuance.
func (d Decision) Allowed() bool { return d.Effect == EffectAllow }

// EffectiveTTL returns the certificate TTL after applying TTLCap. A zero or
// negative cap is invalid and yields zero so callers fail closed rather than
// signing with an unbounded TTL.
func (d Decision) EffectiveTTL(requested time.Duration) time.Duration {
	if requested <= 0 || d.TTLCap <= 0 {
		return 0
	}
	if requested > d.TTLCap {
		return d.TTLCap
	}
	return requested
}

// Denied builds a fail-closed decision with an audit-friendly reason list. It
// trims and truncates reasons so they always fit the audit Policy_Reasons
// contract (max 256 characters per entry).
func Denied(policyID string, reasons ...string) Decision {
	reasons = sanitizeReasons(reasons)
	if len(reasons) == 0 {
		reasons = []string{ReasonProviderUnavailable}
	}
	return Decision{
		Effect:   EffectDeny,
		PolicyID: policyID,
		Reasons:  reasons,
	}
}

// validateInput rejects ambiguous or contract-invalid input before any policy
// rule runs. UUID, Principal and GUI-capability checks are delegated to the
// domain package so there is exactly one implementation of each contract rule.
func validateInput(in Input) error {
	if !domain.IsUUID(in.SubjectUUID) {
		return fmt.Errorf("SubjectUUID must be a canonical UUID")
	}
	if in.SubjectType != string(domain.SubjectTypeHuman) && in.SubjectType != string(domain.SubjectTypeService) {
		return fmt.Errorf("SubjectType must be HUMAN or SERVICE")
	}
	if !domain.IsUUID(in.InitiatorUUID) {
		return fmt.Errorf("InitiatorUUID must be a canonical UUID")
	}
	if !domain.IsUUID(in.TargetUUID) {
		return fmt.Errorf("TargetUUID must be a canonical UUID")
	}
	if in.ConnectionMode != string(domain.ConnectionModeDirect) && in.ConnectionMode != string(domain.ConnectionModeViaTransportHop) {
		return fmt.Errorf("ConnectionMode must be DIRECT or VIA_TRANSPORT_HOP")
	}
	if !domain.ValidAppContext(in.AppContext) {
		return fmt.Errorf("AppContext is invalid")
	}
	if in.InitiatorPlatform != "" && !domain.Platform(in.InitiatorPlatform).Valid() {
		return fmt.Errorf("InitiatorPlatform is invalid")
	}
	clientType := domain.ClientType(in.InitiatorClientType)
	if clientType != "" && !clientType.Valid() {
		return fmt.Errorf("InitiatorClientType is invalid")
	}
	if in.InitiatorApprovalCapable && !clientType.IsGUI() {
		return fmt.Errorf("only GUI clients may be approval-capable")
	}
	if err := domain.ValidatePrincipals(in.Principals); err != nil {
		return fmt.Errorf("principals: %w", err)
	}
	if !domain.CertificatePurpose(in.CertificatePurpose).Valid() {
		return fmt.Errorf("CertificatePurpose must be STANDARD or BREAK_GLASS_CACHE")
	}
	if in.RequestedTTL <= 0 {
		return fmt.Errorf("RequestedTTL must be positive")
	}
	if in.ApproverDeviceUUID != "" && !domain.IsUUID(in.ApproverDeviceUUID) {
		return fmt.Errorf("ApproverDeviceUUID must be a canonical UUID")
	}
	if in.LocalGrantValid && !in.LocalGrantPresented {
		return fmt.Errorf("LocalGrantValid requires LocalGrantPresented")
	}
	return nil
}

// dedupePreserveOrder trims blank entries and removes duplicates while keeping
// the first-seen order. It deliberately does not sort: attribute group order is
// stable so policy reasons and diagnostics stay reproducible.
func dedupePreserveOrder(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func appendReason(reasons []string, reason string) []string {
	for _, existing := range reasons {
		if existing == reason {
			return reasons
		}
	}
	return append(reasons, reason)
}

// ErrProviderError is wrapped by adapters when the upstream dependency is
// unavailable. Callers can use errors.Is for logging while still treating the
// returned Decision as the authoritative DENY.
var ErrProviderError = errors.New("policy provider error")
