// Package postgres implements the S1 persistence layer for the /v1 CA service.
package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// Store owns the connection pool. Repository methods are promoted from
// baseRepo, which uses the pool directly; WithTx starts a transaction and hands
// callers a transaction-scoped Repository.
type Store struct {
	pool *pgxpool.Pool
	*baseRepo
}

type querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type baseRepo struct {
	q    querier
	inTx bool
}

// storageUnavailableError marks a raw driver/connection error as a
// fail-closed storage outage. It unwraps to the original error so existing
// errors.Is/As checks (pgx.ErrNoRows, unique violations, context deadlines)
// keep working, while handlers can map the sentinel to a stable 503 without
// exposing driver details.
type storageUnavailableError struct{ err error }

func (e *storageUnavailableError) Error() string { return "storage unavailable" }
func (e *storageUnavailableError) Unwrap() error { return e.err }
func (e *storageUnavailableError) Is(target error) bool {
	return target == domain.ErrStorageUnavailable
}

func wrapStorageError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, domain.ErrStorageUnavailable) {
		return err
	}
	// Cancellation and request deadlines are caller lifecycle outcomes, not a
	// storage outage. Propagate them unchanged so callers map them explicitly
	// instead of misreporting a client cancellation as a 503 database failure.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	// A missing row is a normal repository outcome, not a storage outage.
	if errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return &storageUnavailableError{err: err}
}

// unavailableQuerier wraps every pool/transaction query so connection,
// timeout and pool-closed errors all surface as domain.ErrStorageUnavailable.
// Context cancellation/deadline errors and pgx.ErrNoRows are preserved as-is.
type unavailableQuerier struct{ q querier }

func (u unavailableQuerier) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, err := u.q.Exec(ctx, sql, args...)
	return tag, wrapStorageError(err)
}

func (u unavailableQuerier) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := u.q.Query(ctx, sql, args...)
	if err != nil {
		return nil, wrapStorageError(err)
	}
	if rows == nil {
		return nil, nil
	}
	return unavailableRows{Rows: rows}, nil
}

func (u unavailableQuerier) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return unavailableRow{row: u.q.QueryRow(ctx, sql, args...)}
}

type unavailableRows struct{ pgx.Rows }

func (r unavailableRows) Scan(dest ...any) error { return wrapStorageError(r.Rows.Scan(dest...)) }
func (r unavailableRows) Err() error             { return wrapStorageError(r.Rows.Err()) }

type unavailableRow struct{ row pgx.Row }

func (r unavailableRow) Scan(dest ...any) error { return wrapStorageError(r.row.Scan(dest...)) }

// unwrapPool returns the underlying pool when q is (or wraps) one. Methods
// that need to begin their own transaction use it so the storage-error wrapper
// stays transparent.
func unwrapPool(q querier) (*pgxpool.Pool, bool) {
	for {
		switch value := q.(type) {
		case *pgxpool.Pool:
			return value, true
		case unavailableQuerier:
			q = value.q
		default:
			return nil, false
		}
	}
}

var _ domain.Repository = (*Store)(nil)

// Open connects to Postgres and verifies connectivity.
func Open(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{pool: pool, baseRepo: &baseRepo{q: unavailableQuerier{q: pool}}}, nil
}

// Close releases all pooled connections.
func (s *Store) Close() { s.pool.Close() }

// Pool exposes the underlying pool to migration/bootstrap commands. Callers
// must not retain it beyond process setup.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Ping reports database readiness.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// WithTx runs fn in a transaction. Nested calls reuse the current transaction.
func (s *Store) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	if s.baseRepo.inTx {
		return fn(s.baseRepo)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return wrapStorageError(err)
	}
	repo := &baseRepo{q: unavailableQuerier{q: tx}, inTx: true}
	if err := fn(repo); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return wrapStorageError(err)
	}
	return nil
}

func (b *baseRepo) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	if b.inTx {
		return fn(b)
	}
	return errors.New("postgres: nested WithTx must be started from Store")
}

// Ping executes a trivial statement so a transaction-scoped repository also
// satisfies domain.Repository.
func (b *baseRepo) Ping(ctx context.Context) error {
	_, err := b.q.Exec(ctx, `SELECT 1`)
	return err
}

const requestColumns = `
	request_id, status, revision, created_at, updated_at, expires_at,
	requested_ttl_seconds, effective_ttl_seconds, certificate_purpose, break_glass_entitlement_id,
	principals, public_key, public_key_fingerprint_sha256,
	subject_uuid, subject_account, subject_type, subject_owner_uuid, approver_device_uuid,
	initiator_uuid, initiator_hostname, initiator_ip, initiator_platform, initiator_account,
	target_uuid, target_hostname, target_ip,
	connection_mode, app_context, app_context_source,
	transport_hop_uuid, transport_hop_hostname, transport_hop_ip, transport_hop_session_id,
	required_approvals, single_device_mode, approver_fallback_seconds, approver_fallback_enabled, approver_device_uuids,
	allow_cross_subject_approver, approver_routing_reason,
	policy_id, policy_reasons, policy_decision, policy_denied,
	certificate_options, decision, failure, certificate, purged_at,
	observed_source_ip, effective_public_ip, ip_resolution, declared_ip_class, observed_ip_class`

func (b *baseRepo) CreateRequest(ctx context.Context, r *domain.Request) error {
	reasons, err := encodeJSON(r.PolicyReasons, []byte("[]"))
	if err != nil {
		return err
	}
	approverUUIDs, err := encodeJSON(r.ApproverDeviceUUIDs, []byte("[]"))
	if err != nil {
		return err
	}
	options, err := encodeJSON(r.CertificateOptions, nil)
	if err != nil {
		return err
	}
	decision, err := encodeJSON(r.Decision, nil)
	if err != nil {
		return err
	}
	failure, err := encodeJSON(r.Failure, nil)
	if err != nil {
		return err
	}
	certificate := rawJSON(r.Certificate)

	_, err = b.q.Exec(ctx, `
		INSERT INTO certificate_requests (`+requestColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,
		        $21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,
		        $41,$42,$43,$44,$45,$46,$47,$48,$49,$50,$51,$52,$53,$54)`,
		r.ID, string(r.Status), r.Revision, r.CreatedAt, r.UpdatedAt, r.ExpiresAt,
		r.RequestedTTLSeconds, r.EffectiveTTLSeconds, string(r.CertificatePurpose), r.BreakGlassEntitlementID,
		r.Principals, r.PublicKey, r.PublicKeyFingerprintSHA256,
		r.Audit.SubjectUUID, r.Audit.SubjectAccount, string(r.Audit.SubjectType),
		nullableText(r.Audit.SubjectOwnerUUID), nullableText(r.Audit.ApproverDeviceUUID),
		r.Audit.InitiatorUUID, r.Audit.InitiatorHostname, r.Audit.InitiatorIP,
		nullableText(string(r.Audit.InitiatorPlatform)), r.Audit.InitiatorAccount,
		r.Audit.TargetUUID, r.Audit.TargetHostname, r.Audit.TargetIP,
		string(r.Audit.ConnectionMode), r.Audit.AppContext, string(r.Audit.AppContextSource),
		nullableText(r.Audit.TransportHopUUID), r.Audit.TransportHopHostname, r.Audit.TransportHopIP, r.Audit.TransportHopSessionID,
		r.RequiredApprovals, r.SingleDeviceMode, r.ApproverFallbackSeconds, r.ApproverFallbackEnabled, approverUUIDs,
		r.PrimaryApproverRoute.AllowCrossSubject, r.PrimaryApproverRoute.Reason(),
		r.PolicyID, reasons, r.PolicyDecision, r.PolicyDenied,
		options, decision, failure, certificate, r.PurgedAt,
		r.Audit.ObservedSourceIP, r.Audit.EffectivePublicIP, string(r.Audit.IPResolution), string(r.Audit.DeclaredIPClass), string(r.Audit.ObservedIPClass))
	if err != nil {
		return fmt.Errorf("insert certificate request: %w", err)
	}
	return nil
}

func (b *baseRepo) GetRequest(ctx context.Context, id string) (*domain.Request, error) {
	row := b.q.QueryRow(ctx, `SELECT `+requestColumns+` FROM certificate_requests WHERE request_id = $1`, id)
	r, err := scanRequest(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return r, err
}

func (b *baseRepo) UpdateRequest(ctx context.Context, r *domain.Request, expectedRevision int64) error {
	decision, err := encodeJSON(r.Decision, nil)
	if err != nil {
		return err
	}
	failure, err := encodeJSON(r.Failure, nil)
	if err != nil {
		return err
	}
	certificate := rawJSON(r.Certificate)

	tag, err := b.q.Exec(ctx, `
		UPDATE certificate_requests
		SET status = $2, revision = $3, updated_at = $4,
		    decision = $5, failure = $6, certificate = $7
		WHERE request_id = $1 AND revision = $8`,
		r.ID, string(r.Status), r.Revision, r.UpdatedAt, decision, failure, certificate, expectedRevision)
	if err != nil {
		return fmt.Errorf("update certificate request: %w", err)
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		if err := b.q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificate_requests WHERE request_id = $1)`, r.ID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return domain.ErrNotFound
		}
		return domain.ErrRevisionConflict
	}
	return nil
}

func (b *baseRepo) ListExpiredRequests(ctx context.Context, now time.Time, limit int) ([]*domain.Request, error) {
	rows, err := b.q.Query(ctx, `
		SELECT `+requestColumns+`
		FROM certificate_requests
		WHERE status = 'PENDING' AND expires_at <= $1
		ORDER BY expires_at
		LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*domain.Request
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (b *baseRepo) ListExpiredRequestsForPurge(ctx context.Context, expiredBefore time.Time, limit int) ([]*domain.Request, error) {
	rows, err := b.q.Query(ctx, `
		SELECT `+requestColumns+`
		FROM certificate_requests
		WHERE status = 'EXPIRED' AND purged_at IS NULL AND updated_at <= $1
		ORDER BY updated_at, request_id
		LIMIT $2`, expiredBefore, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*domain.Request
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (b *baseRepo) MarkRequestPurged(ctx context.Context, id string, at time.Time) (bool, error) {
	tag, err := b.q.Exec(ctx, `
		UPDATE certificate_requests
		SET purged_at = $2
		WHERE request_id = $1 AND status = 'EXPIRED' AND purged_at IS NULL`, id, at)
	if err != nil {
		return false, fmt.Errorf("mark certificate request purged: %w", err)
	}
	if tag.RowsAffected() > 0 {
		return true, nil
	}
	var exists bool
	if err := b.q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificate_requests WHERE request_id = $1)`, id).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, domain.ErrNotFound
	}
	return false, nil
}

func (b *baseRepo) ListPendingRequests(ctx context.Context, subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, error) {
	// Validate the device UUID in Go so a malformed value is an application
	// error rather than a Postgres ::uuid cast failure, and so memory and
	// Postgres return the same sentinel.
	if deviceUUID != "" && !domain.IsUUID(deviceUUID) {
		return nil, domain.ErrInvalidRequest
	}
	// The Subject/owner arm mirrors domain.AuditContext.SubjectIsRequesterOrOwner:
	// a NULL subject or owner never matches, the owner fallback applies only to
	// SERVICE requests, and an empty device UUID leaves only the Subject/owner
	// arms. SQL cannot call the Go helper, so the null/empty guards are explicit
	// here and covered by a memory/Postgres parity test.
	rows, err := b.q.Query(ctx, `
		SELECT `+requestColumns+`
		FROM certificate_requests
		WHERE status = 'PENDING'
		  AND (subject_uuid = $1::uuid
		       OR (subject_type = 'SERVICE'
		           AND subject_owner_uuid IS NOT NULL
		           AND subject_owner_uuid = $1::uuid)
		       OR ($2::uuid IS NOT NULL
		           AND (approver_device_uuid = $2::uuid
		                OR approver_device_uuids ? $2::text)))
		  AND ($3::timestamptz IS NULL
		       OR (created_at, request_id) > ($3::timestamptz, $4::uuid))
		ORDER BY created_at, request_id
		LIMIT $5`,
		nullableText(subjectUUID), nullableText(deviceUUID), cursorCreatedAt(after), cursorRequestID(after), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*domain.Request
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func cursorCreatedAt(after *domain.RequestCursor) *time.Time {
	if after == nil {
		return nil
	}
	return &after.CreatedAt
}

func cursorRequestID(after *domain.RequestCursor) *string {
	if after == nil {
		return nil
	}
	return &after.RequestID
}

func (b *baseRepo) ListApprovals(ctx context.Context, requestID string) ([]domain.Approval, error) {
	rows, err := b.q.Query(ctx, `
		SELECT approval_id, request_id, approver_subject_uuid, approver_account, approver_device_uuid,
		       decision, reason, auth_method, decided_at, request_revision
		FROM approvals
		WHERE request_id = $1
		ORDER BY decided_at, approval_id`, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.Approval
	for rows.Next() {
		var (
			a           domain.Approval
			decision    string
			approverDev *string
		)
		if err := rows.Scan(&a.ID, &a.RequestID, &a.ApproverSubjectUUID, &a.ApproverAccount,
			&approverDev, &decision, &a.Reason, &a.AuthMethod, &a.DecidedAt, &a.RequestRevision); err != nil {
			return nil, err
		}
		a.Decision = domain.Decision(decision)
		if approverDev != nil {
			a.ApproverDeviceUUID = *approverDev
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListApprovalsForRequests is the batched form used by the pending inbox: one
// query serves a whole candidate page. Unknown IDs simply have no rows.
func (b *baseRepo) ListApprovalsForRequests(ctx context.Context, requestIDs []string) (map[string][]domain.Approval, error) {
	out := make(map[string][]domain.Approval, len(requestIDs))
	if len(requestIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(requestIDs))
	args := make([]any, len(requestIDs))
	for i, requestID := range requestIDs {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = requestID
		out[requestID] = nil
	}
	rows, err := b.q.Query(ctx, `
		SELECT approval_id, request_id, approver_subject_uuid, approver_account, approver_device_uuid,
		       decision, reason, auth_method, decided_at, request_revision
		FROM approvals
		WHERE request_id IN (`+strings.Join(placeholders, ", ")+`)
		ORDER BY request_id, decided_at, approval_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			a           domain.Approval
			decision    string
			approverDev *string
		)
		if err := rows.Scan(&a.ID, &a.RequestID, &a.ApproverSubjectUUID, &a.ApproverAccount,
			&approverDev, &decision, &a.Reason, &a.AuthMethod, &a.DecidedAt, &a.RequestRevision); err != nil {
			return nil, err
		}
		a.Decision = domain.Decision(decision)
		if approverDev != nil {
			a.ApproverDeviceUUID = *approverDev
		}
		out[a.RequestID] = append(out[a.RequestID], a)
	}
	return out, rows.Err()
}

func (b *baseRepo) CreateApproval(ctx context.Context, a *domain.Approval) error {
	_, err := b.q.Exec(ctx, `
		INSERT INTO approvals (approval_id, request_id, approver_subject_uuid, approver_account,
		                       approver_device_uuid, decision, reason, auth_method, decided_at, request_revision)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		a.ID, a.RequestID, a.ApproverSubjectUUID, a.ApproverAccount, nullableText(a.ApproverDeviceUUID),
		string(a.Decision), a.Reason, a.AuthMethod, a.DecidedAt, a.RequestRevision)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrDuplicateApproval
		}
		return fmt.Errorf("insert approval: %w", err)
	}
	return nil
}

func (b *baseRepo) LockIdempotency(ctx context.Context, scope, key string) error {
	return b.lockAdvisory(ctx, scope, key)
}

// lockAdvisory takes a transaction-scoped Postgres advisory lock keyed by a
// namespaced string. Distinct scope prefixes keep independent lock domains
// (idempotency, audit batch, device authority via the legacy
// "break_glass_device" prefix, BreakGlass entitlement) from colliding.
func (b *baseRepo) lockAdvisory(ctx context.Context, scope, key string) error {
	sum := sha256.Sum256([]byte(scope + "\x00" + key))
	_, err := b.q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, hex.EncodeToString(sum[:]))
	return err
}

func (b *baseRepo) GetIdempotency(ctx context.Context, scope, key string) (*domain.IdempotencyRecord, error) {
	var rec domain.IdempotencyRecord
	err := b.q.QueryRow(ctx, `
		SELECT scope, idempotency_key, request_hash, status_code, response, created_at, expires_at
		FROM idempotency_keys WHERE scope = $1 AND idempotency_key = $2`, scope, key).
		Scan(&rec.Scope, &rec.Key, &rec.RequestHash, &rec.StatusCode, &rec.Response, &rec.CreatedAt, &rec.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (b *baseRepo) PutIdempotency(ctx context.Context, rec *domain.IdempotencyRecord) error {
	tag, err := b.q.Exec(ctx, `
		INSERT INTO idempotency_keys (scope, idempotency_key, request_hash, status_code, response, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (scope, idempotency_key) DO NOTHING`,
		rec.Scope, rec.Key, rec.RequestHash, rec.StatusCode, rec.Response, rec.CreatedAt, rec.ExpiresAt)
	if err != nil {
		return fmt.Errorf("insert idempotency key: %w", err)
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	existing, err := b.GetIdempotency(ctx, rec.Scope, rec.Key)
	if err != nil {
		return err
	}
	if existing.RequestHash != rec.RequestHash {
		return domain.ErrIdempotencyConflict
	}
	return nil
}

// AppendAudit writes to the audit outbox and serializes on the single
// audit_chain row, so every transaction sees the same predecessor. Direct calls
// on Store are wrapped in a transaction; calls inside WithTx reuse it.
func (s *Store) AppendAudit(ctx context.Context, event audit.Event) error {
	if s.baseRepo.inTx {
		return s.baseRepo.appendAudit(ctx, event)
	}
	return s.WithTx(ctx, func(repo domain.Repository) error {
		return repo.AppendAudit(ctx, event)
	})
}

func (b *baseRepo) AppendAudit(ctx context.Context, event audit.Event) error {
	return b.appendAudit(ctx, event)
}

func (b *baseRepo) appendAudit(ctx context.Context, event audit.Event) error {
	if _, err := audit.NormalizeProjectionVersion(event.ProjectionVersion); err != nil {
		return err
	}
	// Every new row is written with the current projection, regardless of the
	// caller's zero-value in-memory field. Historical rows keep their stored
	// version when read/backfilled/exported.
	event.ProjectionVersion = audit.ProjectionVersionCurrent
	if _, err := b.q.Exec(ctx, `
		INSERT INTO audit_chain (id, last_seq, last_hash)
		VALUES (1, 0, $1)
		ON CONFLICT (id) DO NOTHING`, audit.GenesisHash); err != nil {
		return fmt.Errorf("initialize audit chain: %w", err)
	}

	var (
		lastSeq  int64
		lastHash string
	)
	if err := b.q.QueryRow(ctx, `
		SELECT last_seq, last_hash FROM audit_chain WHERE id = 1 FOR UPDATE`).
		Scan(&lastSeq, &lastHash); err != nil {
		return fmt.Errorf("lock audit chain head: %w", err)
	}

	projected, err := audit.ProjectEvent(event)
	if err != nil {
		return err
	}
	recordHash, err := audit.RecordHash(projected, lastHash)
	if err != nil {
		return err
	}
	nextSeq := lastSeq + 1

	if _, err := b.q.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, batch_id, source,
			 projection_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'PENDING',$11,$12,$13)`,
		event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
		event.EventTime, event.RecordedAt, event.Payload, nextSeq, lastHash, recordHash,
		nullableText(event.BatchID), auditSource(event.Source), event.ProjectionVersion); err != nil {
		// Two devices can pass the S7 pre-flight event_id check concurrently.
		// The loser hits the primary key, which is an event_id conflict (422),
		// not an internal error. The caller's transaction rolls back, so no
		// batch receipt or partial event survives.
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "audit_events_pkey" {
			return domain.ErrAuditEventConflict
		}
		return fmt.Errorf("append audit outbox: %w", err)
	}
	if _, err := b.q.Exec(ctx, `
		UPDATE audit_chain SET last_seq = $1, last_hash = $2, updated_at = now() WHERE id = 1`,
		nextSeq, recordHash); err != nil {
		return fmt.Errorf("advance audit chain head: %w", err)
	}
	return nil
}

func scanRequest(row pgx.Row) (*domain.Request, error) {
	var (
		r domain.Request

		status, purpose, subjectType                 string
		connectionMode, appContext, appContextSource string

		principals                   []string
		subjectOwner, approverDevice *string
		initiatorPlatform            *string
		transportHopUUID             *string

		policyReasons     []byte
		approverUUIDs     []byte
		options, decision []byte
		failure, certJSON []byte
		purgedAt          *time.Time

		observedSourceIP, effectivePublicIP            string
		ipResolution, declaredIPClass, observedIPClass string

		allowCrossSubject bool
		routingReason     string
	)
	err := row.Scan(
		&r.ID, &status, &r.Revision, &r.CreatedAt, &r.UpdatedAt, &r.ExpiresAt,
		&r.RequestedTTLSeconds, &r.EffectiveTTLSeconds, &purpose, &r.BreakGlassEntitlementID,
		&principals, &r.PublicKey, &r.PublicKeyFingerprintSHA256,
		&r.Audit.SubjectUUID, &r.Audit.SubjectAccount, &subjectType, &subjectOwner, &approverDevice,
		&r.Audit.InitiatorUUID, &r.Audit.InitiatorHostname, &r.Audit.InitiatorIP, &initiatorPlatform, &r.Audit.InitiatorAccount,
		&r.Audit.TargetUUID, &r.Audit.TargetHostname, &r.Audit.TargetIP,
		&connectionMode, &appContext, &appContextSource,
		&transportHopUUID, &r.Audit.TransportHopHostname, &r.Audit.TransportHopIP, &r.Audit.TransportHopSessionID,
		&r.RequiredApprovals, &r.SingleDeviceMode, &r.ApproverFallbackSeconds, &r.ApproverFallbackEnabled, &approverUUIDs,
		&allowCrossSubject, &routingReason,
		&r.PolicyID, &policyReasons, &r.PolicyDecision, &r.PolicyDenied,
		&options, &decision, &failure, &certJSON, &purgedAt,
		&observedSourceIP, &effectivePublicIP, &ipResolution, &declaredIPClass, &observedIPClass,
	)
	if err != nil {
		return nil, err
	}

	r.Status = domain.Status(status)
	r.PrimaryApproverRoute = domain.ParseApproverRoute(routingReason, allowCrossSubject)
	r.CertificatePurpose = domain.CertificatePurpose(purpose)
	r.Audit.SubjectType = domain.SubjectType(subjectType)
	r.Audit.ConnectionMode = domain.ConnectionMode(connectionMode)
	r.Audit.AppContext = appContext
	r.Audit.AppContextSource = domain.AppContextSource(appContextSource)
	r.Principals = principals
	if subjectOwner != nil {
		r.Audit.SubjectOwnerUUID = *subjectOwner
	}
	if approverDevice != nil {
		r.Audit.ApproverDeviceUUID = *approverDevice
	}
	if initiatorPlatform != nil {
		r.Audit.InitiatorPlatform = domain.Platform(*initiatorPlatform)
	}
	if transportHopUUID != nil {
		r.Audit.TransportHopUUID = *transportHopUUID
	}

	if len(policyReasons) > 0 {
		if err := json.Unmarshal(policyReasons, &r.PolicyReasons); err != nil {
			return nil, fmt.Errorf("decode policy reasons: %w", err)
		}
	}
	if len(approverUUIDs) > 0 {
		if err := json.Unmarshal(approverUUIDs, &r.ApproverDeviceUUIDs); err != nil {
			return nil, fmt.Errorf("decode approver device UUIDs: %w", err)
		}
	}
	if len(options) > 0 {
		var opts domain.CertificateOptions
		if err := json.Unmarshal(options, &opts); err != nil {
			return nil, fmt.Errorf("decode certificate options: %w", err)
		}
		r.CertificateOptions = &opts
	}
	if len(decision) > 0 {
		var summary domain.DecisionSummary
		if err := json.Unmarshal(decision, &summary); err != nil {
			return nil, fmt.Errorf("decode decision: %w", err)
		}
		r.Decision = &summary
	}
	if len(failure) > 0 {
		var f domain.Failure
		if err := json.Unmarshal(failure, &f); err != nil {
			return nil, fmt.Errorf("decode failure: %w", err)
		}
		r.Failure = &f
	}
	if len(certJSON) > 0 {
		r.Certificate = certJSON
	}
	if purgedAt != nil {
		r.PurgedAt = purgedAt
	}
	r.Audit.ObservedSourceIP = observedSourceIP
	r.Audit.EffectivePublicIP = effectivePublicIP
	r.Audit.IPResolution = domain.IPResolution(ipResolution)
	r.Audit.DeclaredIPClass = domain.IPClass(declaredIPClass)
	r.Audit.ObservedIPClass = domain.IPClass(observedIPClass)
	return &r, nil
}

func nullableText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func encodeJSON(v any, fallback []byte) ([]byte, error) {
	if v == nil {
		return fallback, nil
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Slice, reflect.Map, reflect.Interface:
		if rv.IsNil() {
			return fallback, nil
		}
	}
	return json.Marshal(v)
}

func rawJSON(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}
