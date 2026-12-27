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
	"sync"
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
	pool   *pgxpool.Pool
	linker *auditChainLinker
	*baseRepo

	linkColumnMu     sync.Mutex
	linkHasAppendSeq bool
	schemaMu         sync.Mutex
	schemaHas0026    bool
}

func auditAppendSeqColumnExists(ctx context.Context, b *baseRepo) (bool, error) {
	var exists bool
	if err := b.q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = 'audit_events'
			  AND column_name = 'append_seq'
		)`).Scan(&exists); err != nil {
		return false, fmt.Errorf("inspect audit_events columns: %w", err)
	}
	return exists, nil
}

// auditSchemaHas0026Cached reports whether migration 0026 storage objects are
// present. Only a positive result is cached, so a Store opened before Migrate
// (and integration fixtures that migrate through another pool) re-checks until
// the migration is applied.
func (s *Store) auditSchemaHas0026Cached(ctx context.Context, q querier) (bool, error) {
	s.schemaMu.Lock()
	if s.schemaHas0026 {
		s.schemaMu.Unlock()
		return true, nil
	}
	s.schemaMu.Unlock()
	var exists bool
	if err := q.QueryRow(ctx, `SELECT to_regclass('audit_export_ranges') IS NOT NULL`).Scan(&exists); err != nil {
		return false, fmt.Errorf("inspect audit storage schema: %w", err)
	}
	if exists {
		s.schemaMu.Lock()
		s.schemaHas0026 = true
		s.schemaMu.Unlock()
	}
	return exists, nil
}

func (s *Store) auditAppendSeqColumn(ctx context.Context) (bool, error) {
	// Cache only the positive result. A store can be opened before Migrate runs
	// (cmd/ca-service and integration fixtures do), so an early probe may find
	// the pre-0019 schema; later linker passes must re-check instead of caching
	// false forever.
	s.linkColumnMu.Lock()
	if s.linkHasAppendSeq {
		s.linkColumnMu.Unlock()
		return true, nil
	}
	s.linkColumnMu.Unlock()
	var b *baseRepo
	pool, ok := unwrapPool(s.baseRepo.q)
	if ok {
		b = &baseRepo{q: unavailableQuerier{q: pool}}
	} else {
		b = s.baseRepo
	}
	has, err := auditAppendSeqColumnExists(ctx, b)
	if err != nil {
		return false, err
	}
	if has {
		s.linkColumnMu.Lock()
		s.linkHasAppendSeq = true
		s.linkColumnMu.Unlock()
	}
	return has, nil
}

type querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error)
}

type baseRepo struct {
	q      querier
	inTx   bool
	linker *auditChainLinker
	// auditWritten/auditEventIDs record durable audit outbox rows inserted in
	// this transaction; after commit the background linker wakes with the
	// exact event IDs (bounded PK lookup) and never waits for link completion.
	auditWritten  bool
	auditEventIDs []string
}

// noteAuditWritten records a durable audit outbox insert. Inside a transaction
// the linker is notified only after commit; for an autocommit statement on the
// pool-backed Store it is already durable, so it is notified immediately.
func (b *baseRepo) noteAuditWritten(eventIDs ...string) {
	if b.inTx {
		b.auditWritten = true
		b.auditEventIDs = append(b.auditEventIDs, eventIDs...)
		return
	}
	if b.linker != nil {
		if len(eventIDs) > 0 {
			b.linker.NotifyIDs(eventIDs)
		} else {
			b.linker.Notify()
		}
	}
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

func (u unavailableQuerier) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	n, err := u.q.CopyFrom(ctx, tableName, columnNames, rowSrc)
	return n, wrapStorageError(err)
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

// Open connects to Postgres and verifies connectivity, starting the
// background audit-chain linker used by the CA service.
func Open(ctx context.Context, dsn string) (*Store, error) {
	return OpenWithMaxConns(ctx, dsn, 64)
}

// OpenWithoutBackgroundLinker connects to Postgres with the default pool for
// client/load-harness processes that only seed, verify or clean up data. It
// does not start a background audit-chain writer and does not queue linker
// hints: notifications from this handle are inert. Chain waiters (for example
// WORM export) only poll the database, relying on the CA service's linker and
// periodic sweep in another process to link pending rows.
func OpenWithoutBackgroundLinker(ctx context.Context, dsn string) (*Store, error) {
	return openStore(ctx, dsn, 64, false)
}

// OpenWithMaxConns connects to Postgres with an explicit pool ceiling. The
// default pgxpool ceiling is max(4, NumCPU), which under the CA's 4-CPU budget
// serializes unrelated API requests behind long audit batch transactions.
func OpenWithMaxConns(ctx context.Context, dsn string, maxConns int) (*Store, error) {
	return openStore(ctx, dsn, maxConns, true)
}

func openStore(ctx context.Context, dsn string, maxConns int, startLinker bool) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	if maxConns > 0 {
		cfg.MaxConns = int32(maxConns)
	}
	// Plan every execution against current table state and bound parameters.
	// With plan_cache_mode=auto PostgreSQL promotes a cached named prepared
	// statement to a generic plan built while tables were empty/small (for
	// example after the harness round-start TRUNCATE/VACUUM ANALYZE); as the
	// tables grow without re-ANALYZE that stale generic Seq Scan stays cached on
	// long-lived pooled sessions. Keep pgx's named statement cache (no extra
	// Parse/Describe round trip per query). Planning overhead on hot paths must
	// be validated by the mandatory VM diagnostic before acceptance.
	cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = "force_custom_plan"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	store := &Store{pool: pool, baseRepo: &baseRepo{q: unavailableQuerier{q: pool}}}
	store.linker = newAuditChainLinker(store, defaultAuditLinkWindow)
	if !startLinker {
		// Waiters on this handle only poll; hints/notifications are inert so an
		// unstarted linker cannot accumulate an unprocessed hint queue.
		store.linker.hintsEnabled = false
	}
	store.baseRepo.linker = store.linker
	if startLinker {
		store.linker.start()
	}
	return store, nil
}

// Close stops the background audit chain linker and releases all pooled
// connections. Rows that were committed but not yet linked are recovered by
// the startup linker pass or BackfillAuditChain on the next start.
func (s *Store) Close() {
	if s.linker != nil {
		s.linker.close()
	}
	if s.pool != nil {
		s.pool.Close()
	}
}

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
	repo := &baseRepo{q: unavailableQuerier{q: tx}, inTx: true, linker: s.linker}
	if err := fn(repo); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		// An ambiguous commit error can mean the server committed before the
		// connection/context failed. Wake the linker regardless; it is a no-op
		// if the transaction actually rolled back, and the periodic sweep also
		// recovers any committed-but-unnotified outbox row.
		if repo.auditWritten {
			if len(repo.auditEventIDs) > 0 {
				s.linker.NotifyIDs(repo.auditEventIDs)
			} else {
				s.linker.Notify()
			}
		}
		return wrapStorageError(err)
	}
	// The business change and its audit outbox row are already durably
	// committed (synchronous_commit remains on). Wake the background linker
	// after commit without waiting for chain assignment, and never let a
	// request context cancellation or linker failure turn this committed
	// transaction into a false error.
	if repo.auditWritten {
		if len(repo.auditEventIDs) > 0 {
			s.linker.NotifyIDs(repo.auditEventIDs)
		} else {
			s.linker.Notify()
		}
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

	routes := r.ApproverDeviceUUIDs
	if routes == nil {
		routes = []string{}
	}
	_, err = b.q.Exec(ctx, `
		WITH inserted AS (
			INSERT INTO certificate_requests (`+requestColumns+`)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,
			        $21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,
			        $41,$42,$43,$44,$45,$46,$47,$48,$49,$50,$51,$52,$53,$54)
			RETURNING request_id
		)
		INSERT INTO certificate_request_secondary_routes (approver_device_uuid, request_id)
		SELECT DISTINCT route, inserted.request_id
		FROM inserted
		CROSS JOIN LATERAL unnest($55::text[]) AS route
		WHERE route <> ''
		  AND ($18::text IS NULL OR route <> $18::text)
		ON CONFLICT DO NOTHING`,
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
		r.Audit.ObservedSourceIP, r.Audit.EffectivePublicIP, string(r.Audit.IPResolution), string(r.Audit.DeclaredIPClass), string(r.Audit.ObservedIPClass), routes)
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

	var updatedCount int
	err = b.q.QueryRow(ctx, `
		WITH updated AS (
			UPDATE certificate_requests
			SET status = $2, revision = $3, updated_at = $4,
			    decision = $5, failure = $6, certificate = $7
			WHERE request_id = $1 AND revision = $8
			RETURNING request_id
		), removed AS (
			DELETE FROM certificate_request_secondary_routes
			WHERE request_id = $1
			  AND $2 <> 'PENDING'
			  AND EXISTS (SELECT 1 FROM updated)
		)
		SELECT count(*) FROM updated`,
		r.ID, string(r.Status), r.Revision, r.UpdatedAt, decision, failure, certificate, expectedRevision).Scan(&updatedCount)
	if err != nil {
		return fmt.Errorf("update certificate request: %w", err)
	}
	if updatedCount == 0 {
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

// UpdateRequestAndCreateApproval commits the optimistic request transition and
// the immutable approval row in one statement. The approval INSERT selects from
// the UPDATE CTE so it only runs when the request revision matched; a unique
// violation still maps to ErrDuplicateApproval and rolls the whole statement
// back, preserving the old UpdateRequest+CreateApproval transaction semantics.
func (b *baseRepo) UpdateRequestAndCreateApproval(ctx context.Context, r *domain.Request, expectedRevision int64, a *domain.Approval) error {
	decision, err := encodeJSON(r.Decision, nil)
	if err != nil {
		return err
	}
	failure, err := encodeJSON(r.Failure, nil)
	if err != nil {
		return err
	}
	certificate := rawJSON(r.Certificate)

	var updatedCount int
	err = b.q.QueryRow(ctx, `
		WITH updated AS (
			UPDATE certificate_requests
			SET status = $2, revision = $3, updated_at = $4,
			    decision = $5, failure = $6, certificate = $7
			WHERE request_id = $1 AND revision = $8
			RETURNING request_id
		), removed AS (
			DELETE FROM certificate_request_secondary_routes
			WHERE request_id = $1
			  AND $2 <> 'PENDING'
			  AND EXISTS (SELECT 1 FROM updated)
		), approval AS (
			INSERT INTO approvals (approval_id, request_id, approver_subject_uuid, approver_account,
			                       approver_device_uuid, decision, reason, auth_method, decided_at, request_revision)
			SELECT $9, $10, $11, $12, $13, $14, $15, $16, $17, $18
			FROM updated
		)
		SELECT count(*) FROM updated`,
		r.ID, string(r.Status), r.Revision, r.UpdatedAt, decision, failure, certificate, expectedRevision,
		a.ID, a.RequestID, a.ApproverSubjectUUID, a.ApproverAccount, nullableText(a.ApproverDeviceUUID),
		string(a.Decision), a.Reason, a.AuthMethod, a.DecidedAt, a.RequestRevision).Scan(&updatedCount)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrDuplicateApproval
		}
		return fmt.Errorf("update request and create approval: %w", err)
	}
	if updatedCount == 0 {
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

// UpdateRequestWithAudit commits the request transition and inserts its audit
// outbox row in one statement, only when the revision matched. The caller still
// gets the same fail-closed behavior: no outbox row is inserted on revision
// conflict, and a duplicate event_id maps to ErrAuditEventConflict.
func (b *baseRepo) UpdateRequestWithAudit(ctx context.Context, r *domain.Request, expectedRevision int64, event audit.Event) error {
	if err := b.requireAuditSchema0026(ctx, "UpdateRequestWithAudit"); err != nil {
		return err
	}
	event, err := prepareStoredAuditEvent(event)
	if err != nil {
		return err
	}
	payloadCompact, payloadEncoding, err := encodeCompactPayload(event.Payload)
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

	var updatedCount int
	err = b.q.QueryRow(ctx, `
		WITH updated AS (
			UPDATE certificate_requests
			SET status = $2, revision = $3, updated_at = $4,
			    decision = $5, failure = $6, certificate = $7
			WHERE request_id = $1 AND revision = $8
			RETURNING request_id
		), removed AS (
			DELETE FROM certificate_request_secondary_routes
			WHERE request_id = $1
			  AND $2 <> 'PENDING'
			  AND EXISTS (SELECT 1 FROM updated)
		), audit AS (
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, batch_id, source,
				 projection_version, payload_compact, payload_encoding, export_tracked)
			SELECT $9, $10, $11, $12, $13, $14, NULL, 0, '', '', 'PENDING', $15, $16, $17, $18, $19, true
			FROM updated
		)
		SELECT count(*) FROM updated`,
		r.ID, string(r.Status), r.Revision, r.UpdatedAt, decision, failure, certificate, expectedRevision,
		event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType), event.EventTime,
		event.RecordedAt, nullableText(event.BatchID), auditSource(event.Source), event.ProjectionVersion,
		payloadCompact, payloadEncoding).
		Scan(&updatedCount)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "audit_events_pkey" {
			return domain.ErrAuditEventConflict
		}
		return fmt.Errorf("update request with audit: %w", legacyWriteError(err))
	}
	if updatedCount == 0 {
		var exists bool
		if err := b.q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificate_requests WHERE request_id = $1)`, r.ID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return domain.ErrNotFound
		}
		return domain.ErrRevisionConflict
	}
	b.noteAuditWritten(event.EventID)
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

func (b *baseRepo) buildPendingCandidatesQuery(subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) (string, []any, error) {
	if deviceUUID != "" && !domain.IsUUID(deviceUUID) {
		return "", nil, domain.ErrInvalidRequest
	}
	var (
		args     []any
		branches []string
	)
	nextArg := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}
	branch := func(condition string) {
		cursor := ""
		if after != nil {
			tParam := nextArg(after.CreatedAt)
			idParam := nextArg(after.RequestID)
			cursor = fmt.Sprintf(" AND (created_at, request_id) > (%s::timestamptz, %s::uuid)", tParam, idParam)
		}
		limitParam := nextArg(limit)
		branches = append(branches, fmt.Sprintf(`(
			SELECT request_id FROM certificate_requests
			WHERE status = 'PENDING' AND %s%s
			ORDER BY created_at, request_id
			LIMIT %s)`, condition, cursor, limitParam))
	}
	if subjectUUID != "" {
		subjectParam := nextArg(subjectUUID)
		branch(fmt.Sprintf("subject_uuid = %s::uuid", subjectParam))
		ownerParam := nextArg(subjectUUID)
		branch(fmt.Sprintf("subject_type = 'SERVICE' AND subject_owner_uuid IS NOT NULL AND subject_owner_uuid = %s::uuid", ownerParam))
	}
	if deviceUUID != "" {
		deviceParam := nextArg(deviceUUID)
		branch(fmt.Sprintf("approver_device_uuid = %s::uuid", deviceParam))
		deviceTextParam := nextArg(deviceUUID)
		limitParam := nextArg(limit)
		cursor := ""
		if after != nil {
			tParam := nextArg(after.CreatedAt)
			idParam := nextArg(after.RequestID)
			cursor = fmt.Sprintf(" AND (r.created_at, r.request_id) > (%s::timestamptz, %s::uuid)", tParam, idParam)
		}
		branches = append(branches, fmt.Sprintf(`(
			SELECT r.request_id FROM certificate_request_secondary_routes route
			JOIN certificate_requests r ON r.request_id = route.request_id
			WHERE route.approver_device_uuid = %s::text AND r.status = 'PENDING'%s
			ORDER BY r.created_at, r.request_id
			LIMIT %s)`, deviceTextParam, cursor, limitParam))
	}
	if len(branches) == 0 {
		return "", nil, nil
	}
	return strings.Join(branches, " UNION "), args, nil
}

func (b *baseRepo) ListPendingRequests(ctx context.Context, subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, error) {
	if deviceUUID != "" && !domain.IsUUID(deviceUUID) {
		return nil, domain.ErrInvalidRequest
	}
	branchesSQL, args, err := b.buildPendingCandidatesQuery(subjectUUID, deviceUUID, after, limit)
	if err != nil {
		return nil, err
	}
	if branchesSQL == "" {
		return []*domain.Request{}, nil
	}
	args = append(args, limit)
	limitParam := fmt.Sprintf("$%d", len(args))
	query := `
		WITH candidates AS (` + branchesSQL + `)
		SELECT ` + prefixedRequestColumns("r") + `
		FROM certificate_requests r
		JOIN candidates c ON c.request_id = r.request_id
		ORDER BY r.created_at, r.request_id
		LIMIT ` + limitParam
	rows, err := b.q.Query(ctx, query, args...)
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

// ListPendingRequestsWithApprovals returns one candidate page and the approval
// rows for those candidates in one query. It mirrors ListPendingRequests plus
// ListApprovalsForRequests without the extra round trip.
func (b *baseRepo) ListPendingRequestsWithApprovals(ctx context.Context, subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, map[string][]domain.Approval, error) {
	if deviceUUID != "" && !domain.IsUUID(deviceUUID) {
		return nil, nil, domain.ErrInvalidRequest
	}
	branchesSQL, args, err := b.buildPendingCandidatesQuery(subjectUUID, deviceUUID, after, limit)
	if err != nil {
		return nil, nil, err
	}
	if branchesSQL == "" {
		return []*domain.Request{}, map[string][]domain.Approval{}, nil
	}
	args = append(args, limit)
	limitParam := fmt.Sprintf("$%d", len(args))
	query := `
		WITH candidates AS (` + branchesSQL + `),
		selected AS (
			SELECT r.request_id
			FROM certificate_requests r
			JOIN candidates c ON c.request_id = r.request_id
			ORDER BY r.created_at, r.request_id
			LIMIT ` + limitParam + `
		)
		SELECT ` + prefixedRequestColumns("r") + `,
		       a.approval_id::text, a.request_id::text, a.approver_subject_uuid::text,
		       a.approver_account, a.approver_device_uuid::text, a.decision, a.reason,
		       a.auth_method, a.decided_at, a.request_revision
		FROM selected s
		JOIN certificate_requests r ON r.request_id = s.request_id
		LEFT JOIN approvals a ON a.request_id = s.request_id
		ORDER BY r.created_at, r.request_id, a.decided_at, a.approval_id`
	rows, err := b.q.Query(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := make([]*domain.Request, 0, limit)
	approvals := make(map[string][]domain.Approval, limit)
	lastID := ""
	for rows.Next() {
		var (
			approvalID, approvalReqID, approverSubject, approverAccount, approverDevice *string
			approvalDecision, approvalReason, approvalAuth                              *string
			approvalDecided                                                             *time.Time
			approvalRevision                                                            *int64
		)
		req, err := scanRequest(rowWithExtra{row: rows, extra: []any{
			&approvalID, &approvalReqID, &approverSubject, &approverAccount, &approverDevice,
			&approvalDecision, &approvalReason, &approvalAuth, &approvalDecided, &approvalRevision,
		}})
		if err != nil {
			return nil, nil, err
		}
		if req.ID != lastID {
			out = append(out, req)
			lastID = req.ID
		}
		if approvalID != nil {
			a := domain.Approval{ID: *approvalID, RequestID: req.ID}
			if approverSubject != nil {
				a.ApproverSubjectUUID = *approverSubject
			}
			if approverAccount != nil {
				a.ApproverAccount = *approverAccount
			}
			if approverDevice != nil {
				a.ApproverDeviceUUID = *approverDevice
			}
			if approvalDecision != nil {
				a.Decision = domain.Decision(*approvalDecision)
			}
			if approvalReason != nil {
				a.Reason = *approvalReason
			}
			if approvalAuth != nil {
				a.AuthMethod = *approvalAuth
			}
			if approvalDecided != nil {
				a.DecidedAt = *approvalDecided
			}
			if approvalRevision != nil {
				a.RequestRevision = *approvalRevision
			}
			approvals[req.ID] = append(approvals[req.ID], a)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return out, approvals, nil
}

func prefixedRequestColumns(alias string) string {
	parts := strings.Split(requestColumns, ",")
	for i := range parts {
		parts[i] = alias + "." + strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, ",")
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

// GetDeviceAndRequestForAuth loads the authenticated device plus the requested
// request row in one statement. Missing device/request joins return ErrNotFound
// so the caller can fall back to the separate paths for exact error mapping.
func (b *baseRepo) GetDeviceAndRequestForAuth(ctx context.Context, deviceUUID, requestID string) (*domain.Device, *domain.Request, error) {
	var (
		devUUID    string
		revokedAt  *time.Time
		mtlsFP     string
		lastSeenAt *time.Time
	)
	row := rowWithExtra{
		row: b.q.QueryRow(ctx, `
			SELECT `+prefixedRequestColumns("r")+`, d.device_uuid::text, d.revoked_at,
			       d.mtls_fingerprint_sha256, d.last_seen_at
			FROM certificate_requests r
			JOIN devices d ON d.device_uuid = $2::uuid
			WHERE r.request_id = $1::uuid`, requestID, deviceUUID),
		extra: []any{&devUUID, &revokedAt, &mtlsFP, &lastSeenAt},
	}
	req, err := scanRequest(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	device := &domain.Device{
		UUID:                  devUUID,
		RevokedAt:             revokedAt,
		MTLSFingerprintSHA256: mtlsFP,
		LastSeenAt:            lastSeenAt,
	}
	return device, req, nil
}

// LockDeviceAuthorityForRequest takes the same per-device authority advisory
// lock as LockDeviceAuthority, deriving the device UUID from the stored request
// in one statement so MarkIssued need not fetch/decode the request twice.
func (b *baseRepo) LockDeviceAuthorityForRequest(ctx context.Context, requestID string) error {
	_, err := b.q.Exec(ctx, `
		SELECT pg_advisory_xact_lock(hashtextextended(
			encode(sha256(
				convert_to('break_glass_device', 'UTF8') ||
				decode('00', 'hex') ||
				convert_to(lower(initiator_uuid::text), 'UTF8')
			), 'hex'), 0))
		FROM certificate_requests
		WHERE request_id = $1`, requestID)
	if err != nil {
		return fmt.Errorf("lock device authority for request: %w", err)
	}
	return nil
}

// LockAndGetRequestAndDeviceForIssuance takes the per-device authority advisory
// lock and returns the request plus its initiator device snapshot in one
// snapshot-safe PL/pgSQL call, replacing two round trips in MarkIssued.
func (b *baseRepo) LockAndGetRequestAndDeviceForIssuance(ctx context.Context, requestID string) (*domain.Request, *domain.Device, error) {
	var (
		deviceUUID *string
		revokedAt  *time.Time
	)
	row := rowWithExtra{
		row: b.q.QueryRow(ctx, `
			SELECT request_id, status, revision, created_at, updated_at, expires_at,
			       requested_ttl_seconds, effective_ttl_seconds, certificate_purpose,
			       break_glass_entitlement_id, principals, public_key,
			       public_key_fingerprint_sha256, subject_uuid, subject_account,
			       subject_type, subject_owner_uuid, approver_device_uuid,
			       initiator_uuid, initiator_hostname, initiator_ip, initiator_platform,
			       initiator_account, target_uuid, target_hostname, target_ip,
			       connection_mode, app_context, app_context_source,
			       transport_hop_uuid, transport_hop_hostname, transport_hop_ip,
			       transport_hop_session_id, required_approvals, single_device_mode,
			       approver_fallback_seconds, approver_fallback_enabled,
			       approver_device_uuids, allow_cross_subject_approver,
			       approver_routing_reason, policy_id, policy_reasons, policy_decision,
			       policy_denied, certificate_options, decision, failure, certificate,
			       purged_at, observed_source_ip, effective_public_ip, ip_resolution,
			       declared_ip_class, observed_ip_class, device_uuid, device_revoked_at
			FROM sshca_lock_device_and_get_request($1::uuid)`, requestID),
		extra: []any{&deviceUUID, &revokedAt},
	}
	req, err := scanRequest(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if deviceUUID == nil {
		return req, nil, nil
	}
	return req, &domain.Device{UUID: *deviceUUID, RevokedAt: revokedAt}, nil
}

// GetRequestAndDeviceForIssuance loads the request and the current
// revocation status of its initiator device in one statement. The device is
// only populated when a matching enrolled device exists.
func (b *baseRepo) GetRequestAndDeviceForIssuance(ctx context.Context, requestID string) (*domain.Request, *domain.Device, error) {
	var (
		deviceUUID *string
		revokedAt  *time.Time
	)
	row := rowWithExtra{
		row: b.q.QueryRow(ctx, `
			SELECT `+prefixedRequestColumns("r")+`, d.device_uuid::text, d.revoked_at
			FROM certificate_requests r
			LEFT JOIN devices d ON d.device_uuid = r.initiator_uuid
			WHERE r.request_id = $1`, requestID),
		extra: []any{&deviceUUID, &revokedAt},
	}
	req, err := scanRequest(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if deviceUUID == nil {
		return req, nil, nil
	}
	return req, &domain.Device{UUID: *deviceUUID, RevokedAt: revokedAt}, nil
}

// LockAndGetIdempotency takes the namespaced advisory lock and reads the
// idempotency row in one round trip. The PL/pgSQL helper acquires the lock
// before issuing RETURN QUERY so the read gets a fresh READ COMMITTED snapshot
// and sees a concurrent writer's committed row even after waiting on the lock.
func scanIdempotencyRecord(row rowScanner) (*domain.IdempotencyRecord, error) {
	var (
		rec            domain.IdempotencyRecord
		legacyResponse []byte
		compact        []byte
		encoding       int16
	)
	if err := row.Scan(&rec.Scope, &rec.Key, &rec.RequestHash, &rec.StatusCode,
		&legacyResponse, &rec.CreatedAt, &rec.ExpiresAt, &compact, &encoding); err != nil {
		return nil, err
	}
	response, err := decodeCompactResponse(encoding, compact, legacyResponse)
	if err != nil {
		return nil, err
	}
	rec.Response = response
	return &rec, nil
}

func (b *baseRepo) LockAndGetIdempotency(ctx context.Context, scope, key string) (*domain.IdempotencyRecord, error) {
	hasSchema, err := b.auditSchemaHas0026(ctx)
	if err != nil {
		return nil, err
	}
	if !hasSchema {
		return b.lockAndGetIdempotencyLegacy(ctx, scope, key)
	}
	sum := sha256.Sum256([]byte(scope + "\x00" + key))
	rec, err := scanIdempotencyRecord(b.q.QueryRow(ctx, `
		SELECT scope, idempotency_key, request_hash, status_code,
		       response, created_at, expires_at, response_compact, response_encoding
		FROM sshca_lock_and_get_idempotency($1, $2, $3)`,
		hex.EncodeToString(sum[:]), scope, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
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
	hasSchema, err := b.auditSchemaHas0026(ctx)
	if err != nil {
		return nil, err
	}
	if !hasSchema {
		return b.getLegacyIdempotency(ctx, scope, key)
	}
	rec, err := scanIdempotencyRecord(b.q.QueryRow(ctx, `
		SELECT scope, idempotency_key, request_hash, status_code, response, created_at, expires_at,
		       response_compact, response_encoding
		FROM idempotency_keys WHERE scope = $1 AND idempotency_key = $2`, scope, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

func encodeIdempotencyRecord(rec *domain.IdempotencyRecord) ([]byte, int16, error) {
	return encodeCompactResponse(rec.Response)
}

func (b *baseRepo) PutIdempotency(ctx context.Context, rec *domain.IdempotencyRecord) error {
	if err := b.requireAuditSchema0026(ctx, "PutIdempotency"); err != nil {
		return err
	}
	compact, encoding, err := encodeIdempotencyRecord(rec)
	if err != nil {
		return err
	}
	tag, err := b.q.Exec(ctx, `
		INSERT INTO idempotency_keys (scope, idempotency_key, request_hash, status_code, response, created_at, expires_at, response_compact, response_encoding)
		VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,$8)
		ON CONFLICT (scope, idempotency_key) DO NOTHING`,
		rec.Scope, rec.Key, rec.RequestHash, rec.StatusCode, rec.CreatedAt, rec.ExpiresAt, compact, encoding)
	if err != nil {
		return fmt.Errorf("insert idempotency key: %w", legacyWriteError(err))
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

type storedAuditArrays struct {
	eventIDs           []string
	schemaVersions     []string
	requestIDs         []string
	eventTypes         []string
	eventTimes         []time.Time
	recordedAts        []time.Time
	payloadCompacts    [][]byte
	payloadEncodings   []int16
	batchIDs           []string
	sources            []string
	projectionVersions []int32
}

func buildStoredAuditArrays(events []audit.Event) (storedAuditArrays, error) {
	var arrays storedAuditArrays
	if len(events) == 0 {
		return arrays, nil
	}
	arrays.eventIDs = make([]string, len(events))
	arrays.schemaVersions = make([]string, len(events))
	arrays.requestIDs = make([]string, len(events))
	arrays.eventTypes = make([]string, len(events))
	arrays.eventTimes = make([]time.Time, len(events))
	arrays.recordedAts = make([]time.Time, len(events))
	arrays.payloadCompacts = make([][]byte, len(events))
	arrays.payloadEncodings = make([]int16, len(events))
	arrays.batchIDs = make([]string, len(events))
	arrays.sources = make([]string, len(events))
	arrays.projectionVersions = make([]int32, len(events))
	for i, event := range events {
		prepared, err := prepareStoredAuditEvent(event)
		if err != nil {
			return storedAuditArrays{}, err
		}
		compact, encoding, err := encodeCompactPayload(prepared.Payload)
		if err != nil {
			return storedAuditArrays{}, err
		}
		arrays.eventIDs[i] = prepared.EventID
		arrays.schemaVersions[i] = prepared.SchemaVersion
		arrays.requestIDs[i] = prepared.RequestID
		arrays.eventTypes[i] = string(prepared.EventType)
		arrays.eventTimes[i] = prepared.EventTime
		arrays.recordedAts[i] = prepared.RecordedAt
		arrays.payloadCompacts[i] = compact
		arrays.payloadEncodings[i] = encoding
		arrays.batchIDs[i] = prepared.BatchID
		arrays.sources[i] = auditSource(prepared.Source)
		arrays.projectionVersions[i] = int32(prepared.ProjectionVersion)
	}
	return arrays, nil
}

func (a storedAuditArrays) args() []any {
	return []any{
		a.eventIDs, a.schemaVersions, a.requestIDs, a.eventTypes, a.eventTimes,
		a.recordedAts, a.batchIDs, a.sources, a.projectionVersions,
		a.payloadCompacts, a.payloadEncodings,
	}
}

const auditInsertSelect = `SELECT v.event_id::uuid, v.schema_version, v.request_id::uuid, v.event_type,
	               v.event_time, v.recorded_at, NULL::jsonb, 0, '', '', 'PENDING',
	               NULLIF(v.batch_id, '')::uuid, v.source, v.projection_version,
	               v.payload_compact, v.payload_encoding, true
	        FROM %s
	        CROSS JOIN unnest(
	                %s::text[], %s::text[], %s::text[], %s::text[], %s::timestamptz[],
	                %s::timestamptz[], %s::text[], %s::text[], %s::int[],
	                %s::bytea[], %s::smallint[]
	        ) AS v(event_id, schema_version, request_id, event_type, event_time, recorded_at,
	               batch_id, source, projection_version, payload_compact, payload_encoding)`

func auditInsertSelectSQL(fromClause string, firstParam int) string {
	args := make([]any, 0, 11)
	for i := 0; i < 11; i++ {
		args = append(args, fmt.Sprintf("$%d", firstParam+i))
	}
	return fmt.Sprintf(auditInsertSelect, append([]any{fromClause}, args...)...)
}

func (b *baseRepo) PutIdempotencyAndAppendAudit(ctx context.Context, rec *domain.IdempotencyRecord, events []audit.Event) (bool, error) {
	if err := b.requireAuditSchema0026(ctx, "PutIdempotencyAndAppendAudit"); err != nil {
		return false, err
	}
	responseCompact, responseEncoding, err := encodeIdempotencyRecord(rec)
	if err != nil {
		return false, err
	}
	if len(events) == 0 {
		tag, err := b.q.Exec(ctx, `
			INSERT INTO idempotency_keys (scope, idempotency_key, request_hash, status_code, response, created_at, expires_at, response_compact, response_encoding)
			VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,$8)
			ON CONFLICT (scope, idempotency_key) DO NOTHING`,
			rec.Scope, rec.Key, rec.RequestHash, rec.StatusCode, rec.CreatedAt, rec.ExpiresAt, responseCompact, responseEncoding)
		if err != nil {
			return false, fmt.Errorf("insert idempotency key: %w", legacyWriteError(err))
		}
		return tag.RowsAffected() > 0, nil
	}
	arrays, err := buildStoredAuditArrays(events)
	if err != nil {
		return false, err
	}
	var insertedCount int
	args := []any{
		rec.Scope, rec.Key, rec.RequestHash, rec.StatusCode, rec.CreatedAt, rec.ExpiresAt,
		responseCompact, responseEncoding,
	}
	args = append(args, arrays.args()...)
	err = b.q.QueryRow(ctx, `
		WITH inserted AS (
			INSERT INTO idempotency_keys (scope, idempotency_key, request_hash, status_code, response, created_at, expires_at, response_compact, response_encoding)
			VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,$8)
			ON CONFLICT (scope, idempotency_key) DO NOTHING
			RETURNING 1
		), audit AS (
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, batch_id, source,
				 projection_version, payload_compact, payload_encoding, export_tracked)
			`+auditInsertSelectSQL("inserted", 9)+`
		)
		SELECT count(*) FROM inserted`, args...).Scan(&insertedCount)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "audit_events_pkey" {
			return false, domain.ErrAuditEventConflict
		}
		return false, fmt.Errorf("insert idempotency key with audit: %w", legacyWriteError(err))
	}
	if insertedCount == 0 {
		return false, nil
	}
	b.noteAuditWritten(arrays.eventIDs...)
	return true, nil
}

// CreateRequestWithIdempotencyAndAudit commits the request insert, its
// routable-approver rows, the idempotency record and the initial audit events
// in one statement. The request/audit CTEs select from inserted_ideme so a
// lost idempotency race writes nothing and returns false.
func (b *baseRepo) CreateRequestWithIdempotencyAndAudit(ctx context.Context, r *domain.Request, rec *domain.IdempotencyRecord, events []audit.Event) (bool, error) {
	if err := b.requireAuditSchema0026(ctx, "CreateRequestWithIdempotencyAndAudit"); err != nil {
		return false, err
	}
	reasons, err := encodeJSON(r.PolicyReasons, []byte("[]"))
	if err != nil {
		return false, err
	}
	approverUUIDs, err := encodeJSON(r.ApproverDeviceUUIDs, []byte("[]"))
	if err != nil {
		return false, err
	}
	options, err := encodeJSON(r.CertificateOptions, nil)
	if err != nil {
		return false, err
	}
	decision, err := encodeJSON(r.Decision, nil)
	if err != nil {
		return false, err
	}
	failure, err := encodeJSON(r.Failure, nil)
	if err != nil {
		return false, err
	}
	certificate := rawJSON(r.Certificate)
	routes := r.ApproverDeviceUUIDs
	if routes == nil {
		routes = []string{}
	}
	arrays, err := buildStoredAuditArrays(events)
	if err != nil {
		return false, err
	}
	responseCompact, responseEncoding, err := encodeIdempotencyRecord(rec)
	if err != nil {
		return false, err
	}
	args := []any{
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
		r.Audit.ObservedSourceIP, r.Audit.EffectivePublicIP, string(r.Audit.IPResolution), string(r.Audit.DeclaredIPClass), string(r.Audit.ObservedIPClass),
		routes,
		rec.Scope, rec.Key, rec.RequestHash, rec.StatusCode, rec.CreatedAt, rec.ExpiresAt,
		responseCompact, responseEncoding,
	}
	args = append(args, arrays.args()...)
	var idemCount int
	err = b.q.QueryRow(ctx, `
		WITH inserted_idem AS (
			INSERT INTO idempotency_keys (scope, idempotency_key, request_hash, status_code, response, created_at, expires_at, response_compact, response_encoding)
			VALUES ($56,$57,$58,$59,NULL,$60,$61,$62,$63)
			ON CONFLICT (scope, idempotency_key) DO NOTHING
			RETURNING 1
		), inserted_req AS (
			INSERT INTO certificate_requests (`+requestColumns+`)
			SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,
			       $21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,
			       $41,$42,$43,$44,$45,$46,$47,$48,$49,$50,$51,$52,$53,$54
			FROM inserted_idem
			RETURNING request_id
		), routes AS (
			INSERT INTO certificate_request_secondary_routes (approver_device_uuid, request_id)
			SELECT DISTINCT route, inserted_req.request_id
			FROM inserted_req
			CROSS JOIN LATERAL unnest($55::text[]) AS route
			WHERE route <> ''
			  AND ($18::text IS NULL OR route <> $18::text)
			ON CONFLICT DO NOTHING
		), audit AS (
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, batch_id, source,
				 projection_version, payload_compact, payload_encoding, export_tracked)
			`+auditInsertSelectSQL("inserted_req CROSS JOIN inserted_idem", 64)+`
		)
		SELECT count(*) FROM inserted_idem`, args...).Scan(&idemCount)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "audit_events_pkey" {
			return false, domain.ErrAuditEventConflict
		}
		return false, fmt.Errorf("insert certificate request with idempotency: %w", legacyWriteError(err))
	}
	if idemCount == 0 {
		return false, nil
	}
	b.noteAuditWritten(arrays.eventIDs...)
	return true, nil
}

// UpdateRequestWithApprovalAndIdempotencyAndAudit performs the optimistic
// request transition, immutable decision row, idempotency record and decision
// audit event in one statement. All writes depend on inserted_idem so a lost
// idempotency race leaves the database untouched.
func (b *baseRepo) UpdateRequestWithApprovalAndIdempotencyAndAudit(ctx context.Context, r *domain.Request, expectedRevision int64, a *domain.Approval, rec *domain.IdempotencyRecord, events []audit.Event) (bool, error) {
	if err := b.requireAuditSchema0026(ctx, "UpdateRequestWithApprovalAndIdempotencyAndAudit"); err != nil {
		return false, err
	}
	decision, err := encodeJSON(r.Decision, nil)
	if err != nil {
		return false, err
	}
	failure, err := encodeJSON(r.Failure, nil)
	if err != nil {
		return false, err
	}
	certificate := rawJSON(r.Certificate)
	arrays, err := buildStoredAuditArrays(events)
	if err != nil {
		return false, err
	}
	responseCompact, responseEncoding, err := encodeIdempotencyRecord(rec)
	if err != nil {
		return false, err
	}
	args := []any{
		r.ID, string(r.Status), r.Revision, r.UpdatedAt, decision, failure, certificate, expectedRevision,
		string(a.Decision), a.ID, a.RequestID, a.ApproverSubjectUUID, a.ApproverAccount,
		nullableText(a.ApproverDeviceUUID), a.Reason, a.AuthMethod, a.DecidedAt, a.RequestRevision,
		rec.Scope, rec.Key, rec.RequestHash, rec.StatusCode, rec.CreatedAt, rec.ExpiresAt,
		responseCompact, responseEncoding,
	}
	args = append(args, arrays.args()...)
	var idemCount, updatedCount int
	err = b.q.QueryRow(ctx, `
		WITH inserted_idem AS (
			INSERT INTO idempotency_keys (scope, idempotency_key, request_hash, status_code, response, created_at, expires_at, response_compact, response_encoding)
			VALUES ($19,$20,$21,$22,NULL,$23,$24,$25,$26)
			ON CONFLICT (scope, idempotency_key) DO NOTHING
			RETURNING 1
		), updated AS (
			UPDATE certificate_requests
			SET status = $2, revision = $3, updated_at = $4,
			    decision = $5, failure = $6, certificate = $7
			WHERE request_id = $1 AND revision = $8
			  AND EXISTS (SELECT 1 FROM inserted_idem)
			RETURNING request_id
		), removed AS (
			DELETE FROM certificate_request_secondary_routes
			WHERE request_id = $1
			  AND $2 <> 'PENDING'
			  AND EXISTS (SELECT 1 FROM updated)
		), approval AS (
			INSERT INTO approvals (approval_id, request_id, approver_subject_uuid, approver_account,
			                       approver_device_uuid, decision, reason, auth_method, decided_at, request_revision)
			SELECT $10, $11, $12, $13, $14, $9, $15, $16, $17, $18
			FROM updated
		), audit AS (
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, batch_id, source,
				 projection_version, payload_compact, payload_encoding, export_tracked)
			`+auditInsertSelectSQL("(SELECT 1 FROM inserted_idem WHERE EXISTS (SELECT 1 FROM updated)) AS gate", 27)+`
		)
		SELECT (SELECT count(*) FROM inserted_idem), (SELECT count(*) FROM updated)`, args...).Scan(&idemCount, &updatedCount)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			switch pgErr.ConstraintName {
			case "approvals_pkey", "approvals_one_per_subject":
				return false, domain.ErrDuplicateApproval
			case "audit_events_pkey":
				return false, domain.ErrAuditEventConflict
			}
		}
		return false, fmt.Errorf("update request with approval and idempotency: %w", legacyWriteError(err))
	}
	if idemCount == 0 {
		return false, nil
	}
	if updatedCount == 0 {
		var exists bool
		if err := b.q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificate_requests WHERE request_id = $1)`, r.ID).Scan(&exists); err != nil {
			return false, err
		}
		if !exists {
			return false, domain.ErrNotFound
		}
		return false, domain.ErrRevisionConflict
	}
	b.noteAuditWritten(arrays.eventIDs...)
	return true, nil
}

// AppendAudit writes the durable audit outbox row in the current transaction.
// Chain sequence/hash assignment is completed asynchronously by the background
// linker after commit. Direct calls on Store are wrapped in a transaction;
// calls inside WithTx reuse it.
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

func prepareStoredAuditEvent(event audit.Event) (audit.Event, error) {
	if _, err := audit.NormalizeProjectionVersion(event.ProjectionVersion); err != nil {
		return audit.Event{}, err
	}
	// Every new row is written with the current projection, regardless of the
	// caller's zero-value in-memory field. Historical rows keep their stored
	// version when read/backfilled/exported.
	event.ProjectionVersion = audit.ProjectionVersionCurrent
	// Validate/project now so malformed events still fail closed and roll back
	// the caller's transaction before the outbox row is inserted.
	if err := audit.ValidateEventForStorage(event); err != nil {
		return audit.Event{}, err
	}
	return event, nil
}

func (b *baseRepo) appendAudit(ctx context.Context, event audit.Event) error {
	if err := b.requireAuditSchema0026(ctx, "appendAudit"); err != nil {
		return err
	}
	var err error
	event, err = prepareStoredAuditEvent(event)
	if err != nil {
		return err
	}
	payloadCompact, payloadEncoding, err := encodeCompactPayload(event.Payload)
	if err != nil {
		return err
	}

	// Insert the durable outbox row in the caller's transaction without the
	// audit_chain head lock or chain fields. The background single-writer
	// linker assigns chain_seq/prev_record_hash/record_hash after commit; export
	// and purge wait for unlinked rows instead of exposing an incomplete chain.
	if _, err := b.q.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, batch_id, source,
			 projection_version, payload_compact, payload_encoding, export_tracked)
		VALUES ($1,$2,$3,$4,$5,$6,NULL,0,'','','PENDING',$7,$8,$9,$10,$11,true)`,
		event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
		event.EventTime, event.RecordedAt,
		nullableText(event.BatchID), auditSource(event.Source), event.ProjectionVersion,
		payloadCompact, payloadEncoding); err != nil {
		// Two devices can pass the S7 pre-flight event_id check concurrently.
		// The loser hits the primary key, which is an event_id conflict (422),
		// not an internal error. The caller's transaction rolls back, so no
		// batch receipt or partial event survives.
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "audit_events_pkey" {
			return domain.ErrAuditEventConflict
		}
		return fmt.Errorf("append audit outbox: %w", legacyWriteError(err))
	}
	b.noteAuditWritten(event.EventID)
	return nil
}

// lockAuditChainHead acquires the single-row FOR UPDATE lock and returns the
// current tail. Migration 0011 seeds the row; the fallback only exists for
// legacy or test databases that removed it.
func (b *baseRepo) lockAuditChainHead(ctx context.Context) (int64, string, error) {
	var (
		lastSeq  int64
		lastHash string
	)
	err := b.q.QueryRow(ctx, `
		SELECT last_seq, last_hash FROM audit_chain WHERE id = 1 FOR UPDATE`).
		Scan(&lastSeq, &lastHash)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, initErr := b.q.Exec(ctx, `
			INSERT INTO audit_chain (id, last_seq, last_hash)
			VALUES (1, 0, $1)
			ON CONFLICT (id) DO NOTHING`, audit.GenesisHash); initErr != nil {
			return 0, "", fmt.Errorf("initialize audit chain: %w", initErr)
		}
		err = b.q.QueryRow(ctx, `
			SELECT last_seq, last_hash FROM audit_chain WHERE id = 1 FOR UPDATE`).
			Scan(&lastSeq, &lastHash)
	}
	if err != nil {
		return 0, "", fmt.Errorf("lock audit chain head: %w", err)
	}
	return lastSeq, lastHash, nil
}

// rowWithExtra appends extra destination columns to scanRequest's Scan call so
// one statement can return a request plus a lightweight device snapshot.
type rowWithExtra struct {
	row   pgx.Row
	extra []any
}

func (r rowWithExtra) Scan(dest ...any) error {
	dest = append(dest, r.extra...)
	return r.row.Scan(dest...)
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
