package domain

import (
	"context"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// Repository is the persistence boundary for the request aggregate. All state
// transitions in Service run inside WithTx, so the request update, approval row
// and audit outbox row commit atomically.
//
// UpdateRequest uses optimistic concurrency: it must only apply the write when
// the stored revision still equals expectedRevision, otherwise it returns
// ErrRevisionConflict. This is what makes concurrent approvals deterministic.
type Repository interface {
	WithTx(ctx context.Context, fn func(Repository) error) error

	Ping(ctx context.Context) error

	CreateRequest(ctx context.Context, r *Request) error
	GetRequest(ctx context.Context, id string) (*Request, error)
	UpdateRequest(ctx context.Context, r *Request, expectedRevision int64) error
	ListExpiredRequests(ctx context.Context, now time.Time, limit int) ([]*Request, error)
	// ListExpiredRequestsForPurge returns EXPIRED requests whose retention
	// window ended at or before expiredBefore. Purged rows are excluded.
	ListExpiredRequestsForPurge(ctx context.Context, expiredBefore time.Time, limit int) ([]*Request, error)
	// MarkRequestPurged installs the 410 tombstone for one EXPIRED request. It
	// is idempotent: an already-purged row is not counted again.
	MarkRequestPurged(ctx context.Context, id string, at time.Time) (bool, error)
	// ListPendingRequests returns PENDING requests visible to an approver
	// device (its Subject, its primary route, or a routed secondary approver),
	// ordered by (created_at, request_id). A non-nil after cursor starts
	// strictly after that position. S5 uses it for the approval inbox.
	ListPendingRequests(ctx context.Context, subjectUUID, deviceUUID string, after *RequestCursor, limit int) ([]*Request, error)

	ListApprovals(ctx context.Context, requestID string) ([]Approval, error)
	CreateApproval(ctx context.Context, a *Approval) error

	// LockIdempotency serializes concurrent executions of the same scope/key
	// inside the current transaction. Postgres uses a transaction-scoped
	// advisory lock; the in-memory repository relies on its mutex.
	LockIdempotency(ctx context.Context, scope, key string) error
	GetIdempotency(ctx context.Context, scope, key string) (*IdempotencyRecord, error)
	PutIdempotency(ctx context.Context, rec *IdempotencyRecord) error

	// AppendAudit writes to the audit outbox in the current transaction. S1
	// does not forward to WORM/SIEM.
	AppendAudit(ctx context.Context, event audit.Event) error

	// -------------------------------------------------------- S7 audit -----
	// Audit batch idempotency and WORM export bookkeeping. Batch and event
	// writes participate in the current transaction so a receipt is only
	// committed together with the events it describes.

	CreateAuditBatch(ctx context.Context, batch *AuditBatch) error
	GetAuditBatch(ctx context.Context, batchID string) (*AuditBatch, error)
	UpdateAuditBatchReceipt(ctx context.Context, batchID string, receipt []byte) error

	// GetAuditEvent returns the stored event and its batch provenance. It
	// returns ErrNotFound when the event_id is new.
	GetAuditEvent(ctx context.Context, eventID string) (*audit.Event, *AuditBatch, error)

	// ClaimPendingAuditExport claims exactly one export unit in chain order:
	// one complete device batch, or a contiguous run of CA-originated events
	// bounded by limit. The claim is a contiguous chain range so the file it
	// becomes is a verifiable chain segment; it must only be called inside a
	// transaction that also marks the claimed rows PUBLISHED or FAILED. Claims
	// are serialized (LockIdempotency) so two workers never interleave inside
	// one range.
	ClaimPendingAuditExport(ctx context.Context, now time.Time, limit int) (*AuditExportClaim, error)
	MarkAuditExportPublished(ctx context.Context, eventIDs []string, at time.Time) error
	MarkAuditExportFailed(ctx context.Context, eventIDs []string, at, nextAttempt time.Time, reason string) error

	// GetAuditEventTombstone returns the dedup record left behind when a hot
	// audit row was purged. It returns ErrNotFound when the event was never
	// purged (including events that are still in the hot table).
	GetAuditEventTombstone(ctx context.Context, eventID string) (*AuditEventTombstone, error)

	// PurgePublishedAuditEvents drops hot audit rows that were already exported
	// to WORM and whose hot retention window ended. It writes an
	// audit_event_tombstones row for every deleted event in the same
	// transaction, before the delete, and removes an audit_batches row only
	// once no hot event references it and its tombstone is written. Only the
	// contiguous PUBLISHED prefix is removed, so the surviving chain stays
	// contiguous from the persisted purge anchor. WORM files are purged
	// separately by the export worker.
	PurgePublishedAuditEvents(ctx context.Context, publishedBefore time.Time, limit int) (int, error)

	// ------------------------------------------------------------ devices ---
	// S2 device identity, enrolment and revocation. All methods participate in
	// the current transaction so enrolment/revocation and their audit records
	// commit atomically.

	UpsertSubject(ctx context.Context, s *Subject) error
	GetSubject(ctx context.Context, subjectUUID string) (*Subject, error)

	CreateDevice(ctx context.Context, d *Device) error
	GetDevice(ctx context.Context, deviceUUID string) (*Device, error)
	// UpdateDevice applies an optimistic update. expectedRevision must match the
	// stored devices.revision.
	UpdateDevice(ctx context.Context, d *Device, expectedRevision int64) error
	TouchDevice(ctx context.Context, deviceUUID string, at time.Time) error
	RecordApprovalActivity(ctx context.Context, deviceUUID string, at time.Time) error
	ListStaleApprovalDevices(ctx context.Context, approvalCutoff, heartbeatCutoff time.Time, limit int) ([]*Device, error)

	CreateEnrollmentToken(ctx context.Context, t *EnrollmentToken) error
	// ConsumeEnrollmentToken atomically marks the token used. It returns
	// ErrEnrollmentTokenInvalid if the token is unknown, expired, already used
	// or bound to a different device.
	ConsumeEnrollmentToken(ctx context.Context, tokenHash, deviceUUID string, now time.Time) (*EnrollmentToken, error)

	CreateDeviceEvent(ctx context.Context, e *DeviceEvent) error
	// ListDeviceEvents returns events for one device ordered newest first by
	// (created_at DESC, event_id DESC). A non-nil after cursor starts strictly
	// after that position.
	ListDeviceEvents(ctx context.Context, deviceUUID string, after *DeviceEventCursor, limit int) ([]DeviceEvent, error)

	// CreatePendingRevocation inserts a serial into the next-KRL queue. It
	// returns false when the (ca_key_id, serial) pair was already queued.
	CreatePendingRevocation(ctx context.Context, r *PendingRevocation) (bool, error)
	ListPendingRevocations(ctx context.Context, limit int) ([]PendingRevocation, error)

	ListIssuedCertificatesForDevice(ctx context.Context, deviceUUID string, now time.Time) ([]IssuedCertificateRef, error)

	CreateBreakGlassCacheEntry(ctx context.Context, e *BreakGlassCacheEntry) error
	ListBreakGlassCacheForDevice(ctx context.Context, deviceUUID string, now time.Time) ([]BreakGlassCacheEntry, error)
	ListBreakGlassCacheForEntitlement(ctx context.Context, entitlementID string, now time.Time) ([]BreakGlassCacheEntry, error)
	ClearBreakGlassCacheForDevice(ctx context.Context, deviceUUID string, at time.Time, reason string) (int, error)
	ClearBreakGlassCacheForEntitlement(ctx context.Context, entitlementID string, at time.Time, reason string) (int, error)

	// LockDeviceAuthority and LockBreakGlassEntitlement serialize every
	// transaction that can observe or mutate device authority or BreakGlass
	// cache authorization. LockDeviceAuthority is the general per-device
	// authority lock shared by standard/BreakGlass issuance and device
	// revocation. Callers must always acquire the device lock before the
	// entitlement lock when both are needed (device revoke locks only the
	// device, entitlement revoke locks only the entitlement, MarkIssued locks
	// device then entitlement) so concurrent issuance/revocation cannot
	// deadlock.
	LockDeviceAuthority(ctx context.Context, deviceUUID string) error
	LockBreakGlassEntitlement(ctx context.Context, entitlementID string) error

	// ---------------------------------------------------- S12 breakglass ---
	// BreakGlass entitlement persistence and lookup. Entitlement records are
	// retained indefinitely; status is derived by the domain layer on each read.
	CreateBreakGlassEntitlement(ctx context.Context, e *BreakGlassEntitlement) error
	GetBreakGlassEntitlement(ctx context.Context, entitlementID string) (*BreakGlassEntitlement, error)
	// MarkBreakGlassEntitlementRevoked atomically sets revoked_at/revocation_reason
	// when the row is not yet revoked. It returns false when already revoked and
	// ErrNotFound when the entitlement does not exist.
	MarkBreakGlassEntitlementRevoked(ctx context.Context, entitlementID string, revokedAt time.Time, reason string) (bool, error)

	// ------------------------------------------------------------- trust ---
	// S6 CA key lifecycle, monotonic bundle/KRL versions and the internal
	// trust audit stream. LockTrust takes the exclusive trust advisory lock
	// (Postgres transaction-scoped advisory lock; memory global mutex) and
	// serializes CA-key/bundle/KRL/trust mutations inside the current
	// transaction. Ordinary issuance instead acquires the shared transaction
	// lock through the guarded issuer's LockTrustAndGetCAKey capability: a
	// shared lock blocks exclusive mutations (so revocation/rotation waits for
	// in-flight signers) while allowing concurrent issuers to overlap. Trust
	// transactions take only the trust lock; issuance takes device/entitlement
	// locks later in MarkIssued, so there is no trust-vs-device lock nesting or
	// deadlock.

	LockTrust(ctx context.Context) error
	NextBundleVersion(ctx context.Context) (int64, error)
	NextKRLVersion(ctx context.Context) (int64, error)

	CreateCAKey(ctx context.Context, key *CAKey) error
	GetCAKey(ctx context.Context, keyID string) (*CAKey, error)
	ListCAKeys(ctx context.Context) ([]*CAKey, error)
	UpdateCAKey(ctx context.Context, key *CAKey) error

	CreateTrustEvent(ctx context.Context, event *TrustEvent) error
	ListTrustEvents(ctx context.Context, limit int) ([]TrustEvent, error)

	CreateBundle(ctx context.Context, bundle *Bundle) error
	GetLatestBundle(ctx context.Context) (*Bundle, error)

	CreateKRLVersion(ctx context.Context, krl *KRLVersion) error
	GetLatestKRLVersion(ctx context.Context) (*KRLVersion, error)
	// AssignPendingRevocations stamps every krl_version IS NULL row with version
	// and returns the number assigned. It must run in the KRL generation tx.
	AssignPendingRevocations(ctx context.Context, version int64) (int64, error)
	// ListRevocationsUpTo returns every revocation assigned to version or an
	// earlier KRL. A KRL N is cumulative, not just the newly assigned rows.
	ListRevocationsUpTo(ctx context.Context, version int64) ([]PendingRevocation, error)
}
