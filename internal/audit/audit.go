// Package audit defines the audit event model and the outbox hook used by the
// /v1 CA service.
//
// S1 deliberately stops at durable outbox persistence: audit events are written
// in the same database transaction as the state change that produced them, but
// are not yet forwarded to WORM/SIEM storage (S7). A future WORM/SIEM forwarder
// consumes rows in audit_events whose outbox_state is PENDING.
package audit

import (
	"context"
	"time"
)

// SchemaVersion is the audit event schema version from the frozen contract.
const SchemaVersion = "1.0"

// Audit projection versions. The record hash is computed over the projected
// contract event, so changing the projection allowlist changes the preimage.
// Historical rows must keep the version they were hashed with; only new rows
// use ProjectionVersionCurrent.
const (
	// ProjectionVersionLegacy is the frozen pre-T115 allowlist (contract
	// v1.3.0): the six v1.4.0 approval/LocalGrant fields and the nine v1.5.0
	// BreakGlass activation fields are excluded.
	ProjectionVersionLegacy = 1
	// ProjectionVersionV14 is the frozen v1.4.0 allowlist: it includes the six
	// v1.4.0 approval/LocalGrant fields and excludes every v1.5.0 activation
	// field.
	ProjectionVersionV14 = 2
	// ProjectionVersionCurrent is the v1.5.0 projection allowlist.
	ProjectionVersionCurrent = 3
)

// EventType matches the contract's AuditEvent.EventType enum.
type EventType string

const (
	EventTypeRequestReceived EventType = "REQUEST_RECEIVED"
	EventTypeApprovalGranted EventType = "APPROVAL_GRANTED"
	EventTypeApprovalDenied  EventType = "APPROVAL_DENIED"
	// EventTypeApprovalRoutingDenied records a decide-time routing/eligibility
	// rejection of an authenticated approver. It is not an approval decision:
	// the request stays PENDING and no approval row is written.
	EventTypeApprovalRoutingDenied EventType = "APPROVAL_ROUTING_DENIED"
	EventTypeCertificateIssued     EventType = "CERTIFICATE_ISSUED"
	EventTypeIssuanceFailed        EventType = "ISSUANCE_FAILED"
	EventTypeRequestExpired        EventType = "REQUEST_EXPIRED"
	EventTypeRequestCancelled      EventType = "REQUEST_CANCELLED"
	EventTypeCertificateRevoked    EventType = "CERTIFICATE_REVOKED"
	EventTypeBreakGlassActivation  EventType = "BREAK_GLASS_ACTIVATION"
)

// Event is one immutable outbox record. Payload is the canonical JSON object
// that will later be forwarded to WORM/SIEM; it must not contain private keys,
// tokens or full certificates beyond what the contract's AuditEvent permits.
type Event struct {
	EventID       string
	SchemaVersion string
	RequestID     string
	EventType     EventType
	EventTime     time.Time
	RecordedAt    time.Time
	Payload       []byte

	// ChainSeq, PrevRecordHash and RecordHash are persisted audit_events
	// columns written by AppendAudit. They are chain metadata, not payload: the
	// payload is never rewritten when a record is hashed.
	ChainSeq       int64
	PrevRecordHash string
	RecordHash     string

	// ProjectionVersion is the persisted audit_events.projection_version used
	// to project Payload for RecordHash. Zero on an in-memory event defaults to
	// ProjectionVersionCurrent; persisted rows carry an explicit 1, 2 or 3, and
	// any unknown value fails closed.
	ProjectionVersion int

	// BatchID and Source are persisted audit_events columns. BatchID is empty
	// for CA-originated events and names the audit_batches provenance row for
	// events uploaded by a device through POST /v1/audit/events. Source is
	// "CA" or "DEVICE". Neither field is part of the projected contract event.
	BatchID string
	Source  string

	// PreparedProjection is an optional in-memory cache of the projected hash
	// preimage. It is never persisted or compared; stores clear it before
	// retaining an event. Device batch ingestion builds it once during strict
	// parsing so the bulk append does not decode/canonicalize every event twice.
	PreparedProjection *PreparedEvent

	// WORM forwarder bookkeeping. These fields are only populated when an
	// event is read back for export.
	OutboxState   string
	PublishedAt   *time.Time
	WORMAttempts  int
	NextAttemptAt *time.Time
	LastError     string
}

// Hook is the forwarder boundary. S1 only persists the outbox row through the
// repository; a WORM/SIEM implementation will consume PENDING rows later (S7).
type Hook interface {
	Emit(ctx context.Context, event Event) error
}
