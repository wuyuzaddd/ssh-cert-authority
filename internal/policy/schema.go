package policy

import (
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/ttl"
)

// Document is the deployable YAML policy. Unknown YAML keys are rejected so a
// typo cannot silently weaken policy.
type Document struct {
	Version           string          `yaml:"version"`
	PolicyID          string          `yaml:"policy_id"`
	Principals        PrincipalPolicy `yaml:"principals"`
	Defaults          Defaults        `yaml:"defaults"`
	SingleDeviceMode  bool            `yaml:"single_device_mode"`
	RequiredApprovals *int            `yaml:"required_approvals"`
	AutoSignAllowed   *bool           `yaml:"auto_sign_allowed"`
	BreakGlassAllowed *bool           `yaml:"break_glass_allowed"`
	// RequireApprovalAssertion gates the device-signed approval assertion.
	// The contract field stays optional; this policy switch decides whether the
	// CA accepts a decision without it. Defaults to true (secure by default).
	RequireApprovalAssertion *bool           `yaml:"require_approval_assertion"`
	ApproverRouting          ApproverRouting `yaml:"approver_routing"`
	// ApprovalCapability can only restrict the GUI approval capability decided
	// at device enrolment. It never grants capability to a headless client.
	ApprovalCapability ApprovalCapability `yaml:"approval_capability"`
	TargetGroups       []TargetGroup      `yaml:"target_groups"`
}

// ApprovalCapability is the device-enrolment approval gate. The default is true
// for GUI clients; setting allow=false makes every new GUI device non-approver.
type ApprovalCapability struct {
	Allow *bool `yaml:"allow"`
}

// PrincipalPolicy is a global account-name allowlist. An empty allow list means
// "any valid Principal"; every configured pattern must be an exact name or a
// prefix ending in '*'.
type PrincipalPolicy struct {
	Allow []string `yaml:"allow"`
}

// Defaults are the base TTL limits; target groups may tighten them.
type Defaults struct {
	TTLCapSeconds           int `yaml:"ttl_cap_seconds"`
	BreakGlassTTLCapSeconds int `yaml:"break_glass_ttl_cap_seconds"`
}

// TargetGroup matches targets by device UUID and/or CMDB target group. An
// optional IDP group list additionally constrains which subject groups may use
// the target. At least one of target_uuids or cmdb_groups must be present; a
// group that matches every target is rejected at load time.
type TargetGroup struct {
	Name                    string   `yaml:"name"`
	TargetUUIDs             []string `yaml:"target_uuids"`
	CMDBGroups              []string `yaml:"cmdb_groups"`
	IDPGroups               []string `yaml:"idp_groups"`
	Principals              []string `yaml:"principals"`
	TTLCapSeconds           *int     `yaml:"ttl_cap_seconds"`
	BreakGlassTTLCapSeconds *int     `yaml:"break_glass_ttl_cap_seconds"`
	RequiredApprovals       *int     `yaml:"required_approvals"`
	AutoSignAllowed         *bool    `yaml:"auto_sign_allowed"`
	BreakGlassAllowed       *bool    `yaml:"break_glass_allowed"`
}

// ApproverRouting controls default approver resolution and policy-controlled
// fallback timing. GUI self-approval is the architecture default; headless
// initiators need an explicit rule/designated device or a caller-supplied
// Approver_Device_UUID.
type ApproverRouting struct {
	DefaultSelf          *bool  `yaml:"default_self"`
	Designated           string `yaml:"designated"`
	DesignatedDeviceUUID string `yaml:"designated_device_uuid"`
	FallbackAfterSeconds *int   `yaml:"fallback_after_seconds"`
	// FallbackEnabled is the explicit fallback policy switch. When false, a
	// routed device that misses the window blocks approval instead of opening
	// the request to another GUI device.
	FallbackEnabled *bool `yaml:"fallback_enabled"`
	// AllowCrossSubject is the monotonic switch for the primary routing target.
	// It defaults to false, so a policy written before this key existed keeps
	// the same-Subject/owner rule. When true, a different-Subject primary device
	// is still accepted only when a policy rule or designated_device_uuid
	// resolved it; a body-supplied Approver_Device_UUID never qualifies.
	AllowCrossSubject *bool `yaml:"allow_cross_subject"`
	// SecondaryDeviceUUIDs are additional routed approvers for two-person
	// requests. S5 accepts them only as a later approval, never as an
	// arbitrary GUI substitute for the primary route.
	SecondaryDeviceUUIDs []string       `yaml:"secondary_device_uuids"`
	Rules                []ApproverRule `yaml:"rules"`
}

// ApproverRule routes matching requests to a specific GUI device. The first
// matching rule wins.
type ApproverRule struct {
	Name       string        `yaml:"name"`
	Match      ApproverMatch `yaml:"match"`
	DeviceUUID string        `yaml:"device_uuid"`
}

// ApproverMatch is an AND across configured fields; empty fields match all.
type ApproverMatch struct {
	TargetGroups        []string `yaml:"target_groups"`
	CMDBGroups          []string `yaml:"cmdb_groups"`
	IDPGroups           []string `yaml:"idp_groups"`
	SubjectType         string   `yaml:"subject_type"`
	InitiatorPlatform   string   `yaml:"initiator_platform"`
	InitiatorClientType string   `yaml:"initiator_client_type"`
	AppContext          string   `yaml:"app_context"`
	ConnectionMode      string   `yaml:"connection_mode"`
	Principals          []string `yaml:"principals"`
}

const (
	defaultStandardTTLCap   = 900 // stricter default policy cap; independent of the 3600s hard maximum
	defaultBreakGlassTTLCap = int(ttl.BreakGlassDefault / time.Second)
	standardHardMaxTTL      = int(ttl.StandardMax / time.Second)
	breakGlassHardMaxTTL    = int(ttl.BreakGlassMax / time.Second)
	minimumStandardTTL      = int(ttl.StandardMin / time.Second)
	minimumBreakGlassTTL    = int(ttl.BreakGlassMin / time.Second)
)
