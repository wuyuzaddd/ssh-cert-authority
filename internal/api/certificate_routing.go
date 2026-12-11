package api

import (
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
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
		if uuid == "" || containsString(out, uuid) {
			continue
		}
		out = append(out, uuid)
	}
	return out
}

func containsString(values []string, value string) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}

func canApproveRequest(req *domain.Request, device *domain.Device, approvals []domain.Approval, now time.Time, fallback time.Duration, fallbackEnabled bool) bool {
	_, ok := approvalRoutingDenial(req, device, approvals, now, fallback, fallbackEnabled)
	return ok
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
	eligible := containsString(req.ApproverDeviceUUIDs, device.UUID) || (routed != "" && routed == device.UUID)

	approverSubjects := make(map[string]struct{}, len(approvals))
	for _, approval := range approvals {
		if approval.Decision == domain.DecisionApprove {
			approverSubjects[approval.ApproverSubjectUUID] = struct{}{}
		}
	}

	if req.RequiredApprovals < 2 {
		if routed != "" && routed == device.UUID {
			return "", true
		}
		if device.SubjectUUID != req.Audit.SubjectUUID {
			return "approval is routed to another device", false
		}
		if !fallbackEnabled {
			return "approval fallback is disabled by policy", false
		}
		if !fallbackOpen {
			return "the routed approver still has an exclusive approval window", false
		}
		return "", true
	}

	// Two-person: the primary route owns the first decision. This prevents a
	// cross-Subject GUI from satisfying the first signature just because it is
	// approval-capable.
	if len(approverSubjects) == 0 {
		if routed != "" && routed == device.UUID {
			return "", true
		}
		if device.SubjectUUID == req.Audit.SubjectUUID {
			if !fallbackEnabled {
				return "approval fallback is disabled by policy", false
			}
			if !fallbackOpen {
				return "the routed approver still has an exclusive approval window", false
			}
			return "", true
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
