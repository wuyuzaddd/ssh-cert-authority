package domain

import "strings"

// ApproverRouteKind classifies how policy resolved the primary approver
// device. The string values are the persisted vocabulary and must stay stable.
type ApproverRouteKind string

const (
	// ApproverRouteUnspecified is the zero value: policy never resolved a
	// primary approver (for example a zero-approval request).
	ApproverRouteUnspecified ApproverRouteKind = ""
	// ApproverRouteExplicit means the caller supplied Approver_Device_UUID.
	// It is never policy authorization for a cross-Subject route.
	ApproverRouteExplicit ApproverRouteKind = "APPROVER_EXPLICIT"
	// ApproverRouteSelf is the GUI self-approval default.
	ApproverRouteSelf ApproverRouteKind = "SELF_APPROVAL"
	// ApproverRouteRule is an approver_routing.rules[] match.
	ApproverRouteRule ApproverRouteKind = "APPROVER_RULE"
	// ApproverRouteDesignated is designated_device_uuid.
	ApproverRouteDesignated ApproverRouteKind = "APPROVER_DESIGNATED"
	// ApproverRouteGuard marks an approver supplied by an OPA/guard layer.
	// Guards may tighten policy but never authorize a cross-Subject route.
	ApproverRouteGuard ApproverRouteKind = "APPROVER_GUARD"
)

// ApproverRoute is the create-time primary approver routing snapshot. Packing
// the resolution reason and the allow_cross_subject switch in one value stops
// the two persisted columns from drifting apart. The persisted representation
// is the column pair (approver_routing_reason, allow_cross_subject_approver);
// Reason reproduces the historical APPROVER_RULE[:name] string exactly.
type ApproverRoute struct {
	Kind              ApproverRouteKind
	RuleName          string
	AllowCrossSubject bool
}

// ParseApproverRoute rebuilds the typed route from its persisted columns. It is
// the only place that understands the historical APPROVER_RULE[:name] prefix.
func ParseApproverRoute(reason string, allowCrossSubject bool) ApproverRoute {
	kind, name, _ := strings.Cut(reason, ":")
	return ApproverRoute{
		Kind:              ApproverRouteKind(kind),
		RuleName:          name,
		AllowCrossSubject: allowCrossSubject,
	}
}

// Reason returns the persisted reason string.
func (r ApproverRoute) Reason() string {
	if r.Kind == ApproverRouteRule && r.RuleName != "" {
		return string(r.Kind) + ":" + r.RuleName
	}
	return string(r.Kind)
}

// PolicyAuthorized reports whether policy resolved the device independently of
// the request body. Only these kinds may authorize a cross-Subject primary
// route when the policy switch is on.
func (r ApproverRoute) PolicyAuthorized() bool {
	return r.Kind == ApproverRouteRule || r.Kind == ApproverRouteDesignated
}
