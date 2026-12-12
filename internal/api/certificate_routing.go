package api

import (
	"slices"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

func requestFallback(req *domain.Request, fallback time.Duration) time.Duration {
	if req != nil && req.ApproverFallbackSeconds > 0 {
		return time.Duration(req.ApproverFallbackSeconds) * time.Second
	}
	return fallback
}

func normalizeApproverDeviceUUIDs(routed []string, primary string) []string {
	out := make([]string, 0, len(routed)+1)
	if primary != "" {
		out = append(out, primary)
	}
	for _, uuid := range routed {
		if uuid == "" || slices.Contains(out, uuid) {
			continue
		}
		out = append(out, uuid)
	}
	return out
}

// canApproveRequest is the single eligibility entry for listing pending
// approvals. It delegates to approvalRoutingDenial so listing and deciding an
// approval can never diverge.
func canApproveRequest(req *domain.Request, device *domain.Device, approvals []domain.Approval, now time.Time, fallback time.Duration, fallbackEnabled bool) bool {
	return approvalRoutingDenial(req, device, approvals, now, fallback, fallbackEnabled).Allowed()
}

// approvalRoutingResult is the single eligibility outcome shared by listing and
// deciding an approval. Matched reports whether the predicate could evaluate the
// request/device pair (false only for missing inputs); DenialReason is non-empty
// exactly when the device is not eligible. Allowed encodes both conditions, so
// a caller cannot treat an empty denial as a failure or a reason as success.
type approvalRoutingResult struct {
	Matched      bool
	DenialReason string
}

// Allowed reports whether the approver device may decide the request now.
func (r approvalRoutingResult) Allowed() bool { return r.Matched && r.DenialReason == "" }

// routingAllowed is the result for an eligible approver device.
func routingAllowed() approvalRoutingResult { return approvalRoutingResult{Matched: true} }

// routingDenied is a denied decision that still matched the request/device
// pair. The reason is always recorded so the HTTP layer can explain it.
func routingDenied(reason string) approvalRoutingResult {
	return approvalRoutingResult{Matched: true, DenialReason: reason}
}

// routingDeniedNoMatch is a denial produced before the predicate could evaluate
// a request/device pair (nil input).
func routingDeniedNoMatch(reason string) approvalRoutingResult {
	return approvalRoutingResult{DenialReason: reason}
}

// approverSubjectRoute is the outcome of the primary approver subject route
// (data-dictionary §10 rule 18b). It is deliberately not a
// domain.ApproverRoute: that value records how policy resolved the device at
// create time, while this only carries the audit reason for an allowed owner or
// policy-authorized cross-Subject route. The branch that admitted the device is
// not stored; the audit reason is its only consumer.
//
// DenialReason is non-empty whenever an evaluated route is denied, so Allowed
// and the denial detail can never disagree. Matched mirrors
// approvalRoutingResult: the zero value is an unmatched denial, and every real
// outcome of evaluating a request/approver pair sets Matched.
type approverSubjectRoute struct {
	Matched      bool
	AuditReason  string
	DenialReason string
}

// Allowed reports whether the primary route admitted the approver.
func (r approverSubjectRoute) Allowed() bool { return r.Matched && r.DenialReason == "" }

// approverSubjectRoutingDenial enforces data-dictionary §10 rule 18b for the
// primary routing target. An approver device is eligible when:
//
//  1. it belongs to the request Subject (unchanged rule);
//  2. the request Subject is SERVICE and the device belongs to its owner
//     (default owner route — independent of allow_cross_subject);
//  3. it belongs to another Subject only when the policy switch
//     approver_routing.allow_cross_subject is on AND the device was resolved by
//     a policy rule or designated_device_uuid. A body-supplied
//     Approver_Device_UUID (APPROVER_EXPLICIT) never qualifies.
//
// The returned route carries the audit reason when allowed and a non-empty
// DenialReason when denied. Callers must not re-check the conditions. This is
// the primary route only: rule 18a (each approval's authenticated Subject owns
// its device) and the second-approver routing rules remain unchanged.
func approverSubjectRoutingDenial(req *domain.Request, approverSubjectUUID string) approverSubjectRoute {
	if req == nil {
		return approverSubjectRoute{DenialReason: "request is missing"}
	}
	if approverSubjectUUID == "" {
		return approverSubjectRoute{Matched: true, DenialReason: "approver device has no stored Subject"}
	}
	if req.Audit.SubjectIsRequesterOrOwner(approverSubjectUUID) {
		if approverSubjectUUID == req.Audit.SubjectUUID {
			return approverSubjectRoute{Matched: true}
		}
		return approverSubjectRoute{Matched: true, AuditReason: policy.ReasonApproverOwnerRoute}
	}
	if !req.PrimaryApproverRoute.AllowCrossSubject {
		return approverSubjectRoute{Matched: true, DenialReason: "cross-Subject approval routing is disabled by policy"}
	}
	if !req.PrimaryApproverRoute.PolicyAuthorized() {
		return approverSubjectRoute{Matched: true, DenialReason: "cross-Subject approval routing requires a policy rule or designated approver device"}
	}
	return approverSubjectRoute{Matched: true, AuditReason: policy.ReasonApproverCrossSubject}
}

// fallbackSubjectAllowed reports whether subjectUUID may use the post-window
// fallback for req. The default is the request Subject; for a SERVICE request
// the service owner's devices are also eligible. It uses the same shared
// owner/Subject predicate as the primary route and the pending inbox. This only
// feeds the first/primary decision: the second-approver route set (rule 20 /
// T12) is never widened by the fallback.
func fallbackSubjectAllowed(req *domain.Request, subjectUUID string) bool {
	return req != nil && req.Audit.SubjectIsRequesterOrOwner(subjectUUID)
}

// approvalFallbackDenial applies the shared kill-switch and window checks for a
// same-Subject fallback approver.
func approvalFallbackDenial(fallbackEnabled, fallbackOpen bool) approvalRoutingResult {
	if !fallbackEnabled {
		return routingDenied("approval fallback is disabled by policy")
	}
	if !fallbackOpen {
		return routingDenied("the routed approver still has an exclusive approval window")
	}
	return routingAllowed()
}

// firstApprovalRouting evaluates the first-approval route shared by the
// one-approval and two-person paths: the routed primary device, or a
// same-Subject/SERVICE-owner fallback after the policy window. handled is false
// when neither arm applies; the caller then returns its branch-specific denial
// so the one-approval and two-person messages stay byte-for-byte compatible.
func firstApprovalRouting(req *domain.Request, device *domain.Device, routed string, fallbackEnabled, fallbackOpen bool) (result approvalRoutingResult, handled bool) {
	if routed != "" && routed == device.UUID {
		route := approverSubjectRoutingDenial(req, device.SubjectUUID)
		return approvalRoutingResult{Matched: true, DenialReason: route.DenialReason}, true
	}
	if fallbackSubjectAllowed(req, device.SubjectUUID) {
		return approvalFallbackDenial(fallbackEnabled, fallbackOpen), true
	}
	return approvalRoutingResult{}, false
}

// approvalRoutingDenial is the single eligibility decision for listing and
// deciding approvals. It enforces:
//
//   - ONE approval: only the routed GUI device, or another GUI of the same
//     Subject after the policy-enabled fallback window. A SERVICE request also
//     opens the window to devices of Subject_Owner_UUID.
//   - TWO approvals: the first decision must come from the routed device (or a
//     same-Subject/SERVICE-owner fallback). The second must be an explicitly
//     routed approver device from the policy's approver set; an arbitrary GUI
//     is not enough and the owner fallback never applies.
//
// Subject distinctness and the non-initiator rule remain domain invariants so
// they cannot drift between the HTTP and state-machine layers.
func approvalRoutingDenial(req *domain.Request, device *domain.Device, approvals []domain.Approval, now time.Time, fallback time.Duration, fallbackEnabled bool) approvalRoutingResult {
	if req == nil || device == nil {
		return routingDeniedNoMatch("request or device is missing")
	}
	if req.Status != domain.StatusPending {
		return routingDenied("request is no longer pending")
	}
	fallback = requestFallback(req, fallback)
	fallbackOpen := fallbackEnabled && !now.Before(req.CreatedAt.Add(fallback))
	routed := req.Audit.ApproverDeviceUUID
	eligible := slices.Contains(req.ApproverDeviceUUIDs, device.UUID) || (routed != "" && routed == device.UUID)

	approverSubjects := make(map[string]struct{}, len(approvals))
	for _, approval := range approvals {
		if approval.Decision == domain.DecisionApprove {
			approverSubjects[approval.ApproverSubjectUUID] = struct{}{}
		}
	}

	if req.RequiredApprovals < 2 {
		if result, handled := firstApprovalRouting(req, device, routed, fallbackEnabled, fallbackOpen); handled {
			return result
		}
		return routingDenied("approval is routed to another device")
	}

	// Two-person: the primary route owns the first decision. This prevents a
	// cross-Subject GUI from satisfying the first signature just because it is
	// approval-capable.
	if len(approverSubjects) == 0 {
		if result, handled := firstApprovalRouting(req, device, routed, fallbackEnabled, fallbackOpen); handled {
			return result
		}
		return routingDenied("the first approval must come from the routed approver")
	}

	if !eligible {
		return routingDenied("second approver device is not routed for this request")
	}
	return routingAllowed()
}

func alreadyApprovedBy(approvals []domain.Approval, subjectUUID string) bool {
	for _, approval := range approvals {
		if approval.Decision == domain.DecisionApprove && approval.ApproverSubjectUUID == subjectUUID {
			return true
		}
	}
	return false
}
