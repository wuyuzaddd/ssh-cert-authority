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
	_, ok := approvalRoutingDenial(req, device, approvals, now, fallback, fallbackEnabled)
	return ok
}

// approverSubjectRoute is the outcome of the primary approver subject route
// (data-dictionary §10 rule 18b). It is deliberately not a
// domain.ApproverRoute: that value records how policy resolved the device at
// create time, while this only carries the audit reason for an allowed owner or
// policy-authorized cross-Subject route. The branch that admitted the device is
// not stored; the audit reason is its only consumer.
//
// DenialReason is non-empty exactly when the route is denied, so Allowed and
// the denial detail can never disagree.
type approverSubjectRoute struct {
	AuditReason  string
	DenialReason string
}

// Allowed reports whether the primary route admitted the approver.
func (r approverSubjectRoute) Allowed() bool { return r.DenialReason == "" }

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
		return approverSubjectRoute{DenialReason: "approver device has no stored Subject"}
	}
	if req.Audit.SubjectIsRequesterOrOwner(approverSubjectUUID) {
		if approverSubjectUUID == req.Audit.SubjectUUID {
			return approverSubjectRoute{}
		}
		return approverSubjectRoute{AuditReason: policy.ReasonApproverOwnerRoute}
	}
	if !req.PrimaryApproverRoute.AllowCrossSubject {
		return approverSubjectRoute{DenialReason: "cross-Subject approval routing is disabled by policy"}
	}
	if !req.PrimaryApproverRoute.PolicyAuthorized() {
		return approverSubjectRoute{DenialReason: "cross-Subject approval routing requires a policy rule or designated approver device"}
	}
	return approverSubjectRoute{AuditReason: policy.ReasonApproverCrossSubject}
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
func approvalFallbackDenial(fallbackEnabled, fallbackOpen bool) (string, bool) {
	if !fallbackEnabled {
		return "approval fallback is disabled by policy", false
	}
	if !fallbackOpen {
		return "the routed approver still has an exclusive approval window", false
	}
	return "", true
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
func approvalRoutingDenial(req *domain.Request, device *domain.Device, approvals []domain.Approval, now time.Time, fallback time.Duration, fallbackEnabled bool) (string, bool) {
	if req == nil || device == nil {
		return "request or device is missing", false
	}
	if req.Status != domain.StatusPending {
		return "request is no longer pending", false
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
		if routed != "" && routed == device.UUID {
			route := approverSubjectRoutingDenial(req, device.SubjectUUID)
			return route.DenialReason, route.Allowed()
		}
		if !fallbackSubjectAllowed(req, device.SubjectUUID) {
			return "approval is routed to another device", false
		}
		return approvalFallbackDenial(fallbackEnabled, fallbackOpen)
	}

	// Two-person: the primary route owns the first decision. This prevents a
	// cross-Subject GUI from satisfying the first signature just because it is
	// approval-capable.
	if len(approverSubjects) == 0 {
		if routed != "" && routed == device.UUID {
			route := approverSubjectRoutingDenial(req, device.SubjectUUID)
			return route.DenialReason, route.Allowed()
		}
		if fallbackSubjectAllowed(req, device.SubjectUUID) {
			return approvalFallbackDenial(fallbackEnabled, fallbackOpen)
		}
		return "the first approval must come from the routed approver", false
	}

	if !eligible {
		return "second approver device is not routed for this request", false
	}
	return "", true
}

func alreadyApprovedBy(approvals []domain.Approval, subjectUUID string) bool {
	for _, approval := range approvals {
		if approval.Decision == domain.DecisionApprove && approval.ApproverSubjectUUID == subjectUUID {
			return true
		}
	}
	return false
}
