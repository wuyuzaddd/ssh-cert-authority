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

// appendReasonOnce keeps audit reason lists free of duplicates while preserving
// the policy provider's original order.
func appendReasonOnce(reasons []string, reason string) []string {
	if slices.Contains(reasons, reason) {
		return reasons
	}
	return append(reasons, reason)
}

// canApproveRequest is the single eligibility entry for listing pending
// approvals. It delegates to approvalRoutingDenial so listing and deciding an
// approval can never diverge.
func canApproveRequest(req *domain.Request, device *domain.Device, approvals []domain.Approval, now time.Time, fallback time.Duration, fallbackEnabled bool) bool {
	_, ok := approvalRoutingDenial(req, device, approvals, now, fallback, fallbackEnabled)
	return ok
}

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
// This is the primary route only. Rule 18a (each approval's authenticated
// Subject owns its device) and the second-approver routing rules remain
// unchanged.
func approverSubjectRoutingDenial(req *domain.Request, approverSubjectUUID string) (string, bool) {
	if req == nil {
		return "request is missing", false
	}
	if approverSubjectUUID == "" {
		return "approver device has no stored Subject", false
	}
	if approverSubjectUUID == req.Audit.SubjectUUID {
		return "", true
	}
	if req.Audit.SubjectType == domain.SubjectTypeService &&
		req.Audit.SubjectOwnerUUID != "" &&
		approverSubjectUUID == req.Audit.SubjectOwnerUUID {
		return "", true
	}
	if !req.AllowCrossSubjectApprover {
		return "cross-Subject approval routing is disabled by policy", false
	}
	if !policy.PolicyResolvedApprover(req.ApproverRoutingReason) {
		return "cross-Subject approval routing requires a policy rule or designated approver device", false
	}
	return "", true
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
//     Subject after the policy-enabled fallback window.
//   - TWO approvals: the first decision must come from the routed device (or a
//     same-Subject fallback). The second must be an explicitly routed approver
//     device from the policy's approver set; an arbitrary GUI is not enough.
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
			return approverSubjectRoutingDenial(req, device.SubjectUUID)
		}
		if device.SubjectUUID != req.Audit.SubjectUUID {
			return "approval is routed to another device", false
		}
		return approvalFallbackDenial(fallbackEnabled, fallbackOpen)
	}

	// Two-person: the primary route owns the first decision. This prevents a
	// cross-Subject GUI from satisfying the first signature just because it is
	// approval-capable.
	if len(approverSubjects) == 0 {
		if routed != "" && routed == device.UUID {
			return approverSubjectRoutingDenial(req, device.SubjectUUID)
		}
		if device.SubjectUUID == req.Audit.SubjectUUID {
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
