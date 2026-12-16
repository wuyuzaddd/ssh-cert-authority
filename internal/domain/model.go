package domain

import "time"

// Status is the certificate request lifecycle state from the frozen contract.
type Status string

const (
	StatusPending   Status = "PENDING"
	StatusApproved  Status = "APPROVED"
	StatusIssued    Status = "ISSUED"
	StatusDenied    Status = "DENIED"
	StatusExpired   Status = "EXPIRED"
	StatusCancelled Status = "CANCELLED"
	StatusFailed    Status = "FAILED"
)

// IsTerminal reports whether the request can no longer change state.
func (s Status) IsTerminal() bool {
	switch s {
	case StatusIssued, StatusDenied, StatusExpired, StatusCancelled, StatusFailed:
		return true
	default:
		return false
	}
}

// Decision is a human approval decision.
type Decision string

const (
	DecisionApprove Decision = "APPROVE"
	DecisionDeny    Decision = "DENY"
)

// CertificatePurpose mirrors the contract enum.
type CertificatePurpose string

const (
	PurposeStandard        CertificatePurpose = "STANDARD"
	PurposeBreakGlassCache CertificatePurpose = "BREAK_GLASS_CACHE"
)

// Valid reports whether the purpose is one of the frozen contract values.
func (p CertificatePurpose) Valid() bool {
	switch p {
	case PurposeStandard, PurposeBreakGlassCache:
		return true
	default:
		return false
	}
}

// ConnectionMode mirrors the contract enum.
type ConnectionMode string

const (
	ConnectionModeDirect          ConnectionMode = "DIRECT"
	ConnectionModeViaTransportHop ConnectionMode = "VIA_TRANSPORT_HOP"
)

// AppContextSource mirrors the contract enum.
type AppContextSource string

const (
	AppContextSourceDeclared    AppContextSource = "DECLARED"
	AppContextSourceProcessTree AppContextSource = "PROCESS_TREE"
	AppContextSourceUnavailable AppContextSource = "UNAVAILABLE"
)

// SubjectType mirrors the contract enum.
type SubjectType string

const (
	SubjectTypeHuman   SubjectType = "HUMAN"
	SubjectTypeService SubjectType = "SERVICE"
)

// Valid reports whether the value is one of the contract subject types.
func (t SubjectType) Valid() bool {
	switch t {
	case SubjectTypeHuman, SubjectTypeService:
		return true
	default:
		return false
	}
}

// Platform mirrors the contract enum.
type Platform string

const (
	PlatformLinux   Platform = "LINUX"
	PlatformWindows Platform = "WINDOWS"
	PlatformMacOS   Platform = "MACOS"
	PlatformOther   Platform = "OTHER"
)

// Valid reports whether p is a platform value defined by the contract enum.
func (p Platform) Valid() bool {
	switch p {
	case PlatformLinux, PlatformWindows, PlatformMacOS, PlatformOther:
		return true
	default:
		return false
	}
}

// PolicyReasonSingleDeviceException is appended to Policy_Reasons for every
// request and audit event produced in single-device mode, so the exception is
// searchable in WORM/SIEM storage without a new contract field.
const PolicyReasonSingleDeviceException = "SINGLE_DEVICE_EXCEPTION"

// IPResolution mirrors the contract enum for §3.5 reconciliation.
type IPResolution string

const (
	IPResolutionMatch                             IPResolution = "MATCH"
	IPResolutionObservedPublicOverPrivate         IPResolution = "OBSERVED_PUBLIC_OVER_PRIVATE"
	IPResolutionDeclaredPublicOverObservedPrivate IPResolution = "DECLARED_PUBLIC_OVER_OBSERVED_PRIVATE"
	IPResolutionVPNegressResolved                 IPResolution = "VPN_EGRESS_RESOLVED"
	IPResolutionAmbiguous                         IPResolution = "AMBIGUOUS"
	IPResolutionDeclaredOnly                      IPResolution = "DECLARED_ONLY"
)

// IPClass mirrors the contract private/public/VPN classification.
type IPClass string

const (
	IPClassPrivate IPClass = "PRIVATE"
	IPClassPublic  IPClass = "PUBLIC"
	IPClassVPN     IPClass = "VPN"
	IPClassUnknown IPClass = "UNKNOWN"
)

// AuditContext is the internal representation of the contract audit object.
// All values are untrusted caller input until reconciled by the API layer.
type AuditContext struct {
	ConnectionMode ConnectionMode

	SubjectUUID        string
	SubjectAccount     string
	SubjectType        SubjectType
	SubjectOwnerUUID   string
	ApproverDeviceUUID string

	InitiatorUUID     string
	InitiatorHostname string
	InitiatorIP       string
	InitiatorPlatform Platform
	InitiatorAccount  string

	TargetUUID     string
	TargetHostname string
	TargetIP       string

	AppContext       string
	AppContextSource AppContextSource

	TransportHopUUID      string
	TransportHopHostname  string
	TransportHopIP        string
	TransportHopSessionID string

	// IP reconciliation values are server observations/derivations, never
	// caller input. InitiatorIP and TransportHopIP keep the declared values.
	ObservedSourceIP  string
	EffectivePublicIP string
	IPResolution      IPResolution
	DeclaredIPClass   IPClass
	ObservedIPClass   IPClass
}

// DecisionSummary records the human decision surfaced in status responses.
type DecisionSummary struct {
	Decision        Decision  `json:"decision"`
	DecidedAt       time.Time `json:"decided_at"`
	ApproverAccount string    `json:"approver_account,omitempty"`
	Reason          string    `json:"reason,omitempty"`
}

// Failure describes a terminal signing failure.
type Failure struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

// CertificateOptions are the requested OpenSSH extensions/critical options.
// Nil booleans mean "use the contract default"; the signer applies the final
// policy enforcement. They are persisted with the request so approval and
// issuance see the exact options the caller asked for.
type CertificateOptions struct {
	ForceCommand          string
	SourceAddress         []string
	PermitPTY             *bool
	PermitPortForwarding  *bool
	PermitAgentForwarding *bool
	PermitX11Forwarding   *bool
}

// Request is the internal certificate request aggregate. It is not an HTTP
// DTO; the API layer maps it to the frozen contract types in S5. Field names
// intentionally follow the contract vocabulary so there is no second, drifting
// naming scheme.
type Request struct {
	ID       string
	Status   Status
	Revision int64

	CreatedAt time.Time
	UpdatedAt time.Time
	ExpiresAt time.Time

	RequestedTTLSeconds int
	EffectiveTTLSeconds int
	CertificatePurpose  CertificatePurpose
	// BreakGlassEntitlementID is required when CertificatePurpose is
	// BREAK_GLASS_CACHE.
	BreakGlassEntitlementID string

	// Principals are target SSH account names only. Device UUIDs are rejected
	// by ValidatePrincipals and must never appear here.
	Principals                 []string
	PublicKey                  string
	PublicKeyFingerprintSHA256 string

	Audit AuditContext

	RequiredApprovals int
	SingleDeviceMode  bool
	// AutoSignAuthorized may only be set after policy allowed auto-sign AND S5
	// verified a LocalGrant assertion. It is the sole gate that lets a
	// RequiredApprovals==0 request move to APPROVED without human approval.
	AutoSignAuthorized bool
	// EntitlementApproved is the internal S12 BreakGlass mark. When true the
	// request is already authorized by an ACTIVE entitlement and policy, so it
	// moves directly to APPROVED without an approval row, LocalGrant or
	// AutoSignAuthorized. It never emits APPROVAL_GRANTED/grant audit fields.
	EntitlementApproved bool
	// LocalGrantID is the verified (or rejected) grant identifier. It is audit
	// metadata, never an authorization input on its own. LocalGrantVerified and
	// LocalGrantFailure record the verifier outcome so the audit outbox can
	// distinguish AUTO_SIGN from a rejected LOCAL_GRANT.
	LocalGrantID       string
	LocalGrantVerified bool
	LocalGrantFailure  string
	// PolicyTTLCapSeconds is the TTL cap returned by the policy provider. S5
	// sets it before CreateRequest so prepareNewRequest can clamp the effective
	// TTL to the policy cap in addition to the process-level maximum.
	PolicyTTLCapSeconds int
	// ApproverFallbackSeconds is the policy-controlled fallback window for the
	// routed GUI. Zero means "use the process default".
	ApproverFallbackSeconds int
	// ApproverFallbackEnabled is the policy kill switch for the fallback
	// window. When false, a routed approver that misses the window blocks
	// instead of opening the request to another GUI device.
	ApproverFallbackEnabled bool
	// ApproverDeviceUUIDs is the ordered set of devices the policy considers
	// routed approvers for this request, primary first. Two-person approval
	// uses it to reject an arbitrary GUI as the second approver.
	ApproverDeviceUUIDs []string
	// PrimaryApproverRoute packs the create-time approver routing snapshot:
	// how policy resolved the primary device plus the allow_cross_subject
	// switch. It only governs the primary routing target; the second approver
	// remains gated by route eligibility (rule 20 / T12). Persisted as the
	// reason/switch column pair.
	PrimaryApproverRoute ApproverRoute

	CertificateOptions *CertificateOptions

	// Policy metadata is filled by the S5 API layer from policy.Decision and
	// persisted with the request and audit outbox. PolicyDecision mirrors the
	// audit enum ALLOW/DENY.
	PolicyID       string
	PolicyDecision string
	PolicyReasons  []string
	// PolicyDenied records a fail-closed policy decision. S5 still persists the
	// request so the denial is auditable; prepareNewRequest turns it into a
	// terminal DENIED request without creating a human approval row.
	PolicyDenied bool

	Decision *DecisionSummary
	Failure  *Failure
	// Certificate is the JSON form of the issued certificate (S4/S5). S1 never
	// populates it.
	Certificate []byte
	// PurgedAt marks an EXPIRED request whose retention window elapsed. The
	// tombstone stays in place so status polling returns 410 REQUEST_EXPIRED
	// instead of 404 REQUEST_NOT_FOUND.
	PurgedAt *time.Time
}

// Approval is one immutable human decision record. A two-person approval is
// represented by two rows with distinct ApproverSubjectUUID values.
type Approval struct {
	ID                  string
	RequestID           string
	ApproverSubjectUUID string
	ApproverAccount     string
	ApproverDeviceUUID  string
	Decision            Decision
	Reason              string
	AuthMethod          string
	DecidedAt           time.Time
	// RequestRevision is the request revision the approver acted on, useful for
	// audit reconstruction and optimistic-concurrency review.
	RequestRevision int64
}

// AuthMethodLocalGrant marks a CA-generated auto-sign decision. It is never a
// client-supplied approval method; clients use the human methods (WINDOWS_HELLO,
// FIDO2, ...) on ApprovalDecisionRequest.
const AuthMethodLocalGrant = "LOCAL_GRANT"

// Actor identifies the subject/device performing a state change. Every field
// except AssertionVerified/AuthenticatedAt comes from authenticated inputs
// (device token, device record, approver token), never from a request body.
type Actor struct {
	SubjectUUID string
	Account     string
	DeviceUUID  string
	AuthMethod  string
	// AssertionVerified records that the approval assertion was verified
	// before the decision was applied. AuthenticatedAt is the device-reported
	// authentication time that was checked for freshness.
	AssertionVerified bool
	AuthenticatedAt   time.Time
}

// RequestCursor is the stable ordering key for the approval inbox. It mirrors
// the (created_at, request_id) tuple so pagination is not offset-based.
type RequestCursor struct {
	CreatedAt time.Time
	RequestID string
}

// IdempotencyRecord stores the first response for an operation scope/key pair.
type IdempotencyRecord struct {
	Scope       string
	Key         string
	RequestHash string
	StatusCode  int
	Response    []byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
}
