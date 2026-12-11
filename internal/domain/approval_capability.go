package domain

import "context"

// Stable reason codes recorded when approval capability is decided at
// enrolment. Policy-provided reasons are appended after these.
const (
	ReasonApprovalCapabilityClientTypeNotGUI  = "APPROVAL_CAPABILITY_CLIENT_TYPE_NOT_GUI"
	ReasonApprovalCapabilityPolicyUnavailable = "APPROVAL_CAPABILITY_POLICY_UNAVAILABLE"
)

// ApprovalCapabilityInput is the policy input for device enrolment. It only
// contains registry/token-derived values; caller-supplied body fields (including
// platform) never reach it and cannot influence approval capability.
type ApprovalCapabilityInput struct {
	DeviceUUID  string
	SubjectUUID string
	SubjectType SubjectType
	ClientType  ClientType
}

// ApprovalCapabilityDecision is a policy result. Allowed can only further
// restrict a GUI client type; it can never grant capability to a headless one.
type ApprovalCapabilityDecision struct {
	Allowed  bool
	PolicyID string
	Reasons  []string
}

// ApprovalCapabilityPolicy is the optional policy seam used at device
// enrolment. Implementations must fail closed on error.
type ApprovalCapabilityPolicy interface {
	EvaluateApprovalCapability(ctx context.Context, input ApprovalCapabilityInput) (ApprovalCapabilityDecision, error)
}
