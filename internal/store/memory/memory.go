// Package memory provides an in-memory implementation of domain.Repository.
//
// It exists for fast unit tests of the state machine and for local demos. It
// mirrors the transactional and optimistic-concurrency behaviour of the
// Postgres store but is not a production persistence backend.
package memory

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

type state struct {
	requests  map[string]*domain.Request
	approvals map[string][]domain.Approval
	idem      map[string]domain.IdempotencyRecord
	events    []audit.Event

	chainLastSeq  int64
	chainLastHash string

	subjects               map[string]*domain.Subject
	devices                map[string]*domain.Device
	enrollmentTokens       map[string]*domain.EnrollmentToken
	deviceEvents           []domain.DeviceEvent
	pendingRevocations     map[string]*domain.PendingRevocation
	breakGlassCache        map[string]*domain.BreakGlassCacheEntry
	breakGlassEntitlements map[string]*domain.BreakGlassEntitlement

	caKeys            map[string]*domain.CAKey
	bundles           []*domain.Bundle
	krlVersions       []*domain.KRLVersion
	trustEvents       []domain.TrustEvent
	auditBatches      map[string]*domain.AuditBatch
	auditTombstones   map[string]*domain.AuditEventTombstone
	nextBundleVersion int64
	nextKRLVersion    int64
}

// Store is a concurrency-safe in-memory repository.
type Store struct {
	mu    *sync.Mutex
	state *state
	inTx  bool
}

var _ domain.Repository = (*Store)(nil)

// New returns an empty in-memory store.
func New() *Store {
	return &Store{
		mu: &sync.Mutex{},
		state: &state{
			requests:               make(map[string]*domain.Request),
			approvals:              make(map[string][]domain.Approval),
			idem:                   make(map[string]domain.IdempotencyRecord),
			chainLastHash:          audit.GenesisHash,
			subjects:               make(map[string]*domain.Subject),
			devices:                make(map[string]*domain.Device),
			enrollmentTokens:       make(map[string]*domain.EnrollmentToken),
			pendingRevocations:     make(map[string]*domain.PendingRevocation),
			breakGlassCache:        make(map[string]*domain.BreakGlassCacheEntry),
			breakGlassEntitlements: make(map[string]*domain.BreakGlassEntitlement),
			caKeys:                 make(map[string]*domain.CAKey),
			auditBatches:           make(map[string]*domain.AuditBatch),
			auditTombstones:        make(map[string]*domain.AuditEventTombstone),
		},
	}
}

func (s *Store) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	if s.inTx {
		return fn(s)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Snapshot and restore on error so unit tests exercise the same rollback
	// semantics as the Postgres store.
	snapshot := cloneState(s.state)
	tx := &Store{mu: s.mu, state: snapshot, inTx: true}
	if err := fn(tx); err != nil {
		return err
	}
	s.state = snapshot
	return nil
}

func cloneState(in *state) *state {
	out := &state{
		requests:               make(map[string]*domain.Request, len(in.requests)),
		approvals:              make(map[string][]domain.Approval, len(in.approvals)),
		idem:                   make(map[string]domain.IdempotencyRecord, len(in.idem)),
		events:                 append([]audit.Event(nil), in.events...),
		chainLastSeq:           in.chainLastSeq,
		chainLastHash:          in.chainLastHash,
		subjects:               make(map[string]*domain.Subject, len(in.subjects)),
		devices:                make(map[string]*domain.Device, len(in.devices)),
		enrollmentTokens:       make(map[string]*domain.EnrollmentToken, len(in.enrollmentTokens)),
		deviceEvents:           append([]domain.DeviceEvent(nil), in.deviceEvents...),
		pendingRevocations:     make(map[string]*domain.PendingRevocation, len(in.pendingRevocations)),
		breakGlassCache:        make(map[string]*domain.BreakGlassCacheEntry, len(in.breakGlassCache)),
		breakGlassEntitlements: make(map[string]*domain.BreakGlassEntitlement, len(in.breakGlassEntitlements)),
		caKeys:                 make(map[string]*domain.CAKey, len(in.caKeys)),
		bundles:                cloneBundles(in.bundles),
		krlVersions:            cloneKRLVersions(in.krlVersions),
		trustEvents:            cloneTrustEvents(in.trustEvents),
		auditBatches:           make(map[string]*domain.AuditBatch, len(in.auditBatches)),
		auditTombstones:        make(map[string]*domain.AuditEventTombstone, len(in.auditTombstones)),
		nextBundleVersion:      in.nextBundleVersion,
		nextKRLVersion:         in.nextKRLVersion,
	}
	for k, v := range in.auditBatches {
		out.auditBatches[k] = cloneAuditBatch(v)
	}
	for k, v := range in.auditTombstones {
		tombstone := *v
		out.auditTombstones[k] = &tombstone
	}
	for k, v := range in.requests {
		out.requests[k] = cloneRequest(v)
	}
	for k, v := range in.approvals {
		out.approvals[k] = append([]domain.Approval(nil), v...)
	}
	for k, v := range in.idem {
		out.idem[k] = v
	}
	for k, v := range in.subjects {
		out.subjects[k] = clone(v)
	}
	for k, v := range in.devices {
		out.devices[k] = clone(v)
	}
	for k, v := range in.enrollmentTokens {
		out.enrollmentTokens[k] = clone(v)
	}
	for k, v := range in.pendingRevocations {
		out.pendingRevocations[k] = clone(v)
	}
	for k, v := range in.breakGlassCache {
		out.breakGlassCache[k] = clone(v)
	}
	for k, v := range in.breakGlassEntitlements {
		out.breakGlassEntitlements[k] = clone(v)
	}
	for k, v := range in.caKeys {
		out.caKeys[k] = clone(v)
	}
	return out
}

func cloneBundles(in []*domain.Bundle) []*domain.Bundle {
	out := make([]*domain.Bundle, 0, len(in))
	for _, bundle := range in {
		out = append(out, cloneBundle(bundle))
	}
	return out
}

func cloneKRLVersions(in []*domain.KRLVersion) []*domain.KRLVersion {
	out := make([]*domain.KRLVersion, 0, len(in))
	for _, krl := range in {
		out = append(out, cloneKRL(krl))
	}
	return out
}

func cloneTrustEvents(in []domain.TrustEvent) []domain.TrustEvent {
	out := make([]domain.TrustEvent, 0, len(in))
	for i := range in {
		out = append(out, *clone(&in[i]))
	}
	return out
}

func (s *Store) lock() func() {
	if s.inTx {
		return func() {}
	}
	s.mu.Lock()
	return s.mu.Unlock
}

func (s *Store) Ping(context.Context) error { return nil }

func (s *Store) CreateRequest(_ context.Context, r *domain.Request) error {
	defer s.lock()()
	if _, exists := s.state.requests[r.ID]; exists {
		return domain.ErrInvalidRequest
	}
	s.state.requests[r.ID] = cloneRequest(r)
	return nil
}

func (s *Store) GetRequest(_ context.Context, id string) (*domain.Request, error) {
	defer s.lock()()
	r, ok := s.state.requests[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneRequest(r), nil
}

func (s *Store) UpdateRequest(_ context.Context, r *domain.Request, expectedRevision int64) error {
	defer s.lock()()
	stored, ok := s.state.requests[r.ID]
	if !ok {
		return domain.ErrNotFound
	}
	if stored.Revision != expectedRevision {
		return domain.ErrRevisionConflict
	}
	s.state.requests[r.ID] = cloneRequest(r)
	return nil
}

func (s *Store) ListExpiredRequests(_ context.Context, now time.Time, limit int) ([]*domain.Request, error) {
	defer s.lock()()
	var out []*domain.Request
	for _, r := range s.state.requests {
		if len(out) >= limit {
			break
		}
		if r.Status == domain.StatusPending && !now.Before(r.ExpiresAt) {
			out = append(out, cloneRequest(r))
		}
	}
	return out, nil
}

func (s *Store) ListExpiredRequestsForPurge(_ context.Context, expiredBefore time.Time, limit int) ([]*domain.Request, error) {
	defer s.lock()()
	var out []*domain.Request
	for _, r := range s.state.requests {
		if len(out) >= limit {
			break
		}
		if r.Status == domain.StatusExpired && r.PurgedAt == nil && !r.UpdatedAt.After(expiredBefore) {
			out = append(out, cloneRequest(r))
		}
	}
	return out, nil
}

func (s *Store) MarkRequestPurged(_ context.Context, id string, at time.Time) (bool, error) {
	defer s.lock()()
	r, ok := s.state.requests[id]
	if !ok {
		return false, domain.ErrNotFound
	}
	if r.Status != domain.StatusExpired || r.PurgedAt != nil {
		return false, nil
	}
	purgedAt := at
	r.PurgedAt = &purgedAt
	return true, nil
}

func (s *Store) ListPendingRequests(_ context.Context, subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, error) {
	if deviceUUID != "" && !domain.IsUUID(deviceUUID) {
		return nil, domain.ErrInvalidRequest
	}
	defer s.lock()()
	var out []*domain.Request
	for _, r := range s.state.requests {
		if r.Status != domain.StatusPending || !requestVisibleToApprover(r, subjectUUID, deviceUUID) {
			continue
		}
		if after != nil {
			if r.CreatedAt.Before(after.CreatedAt) ||
				(r.CreatedAt.Equal(after.CreatedAt) && r.ID <= after.RequestID) {
				continue
			}
		}
		out = append(out, cloneRequest(r))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// requestVisibleToApprover mirrors the Postgres inbox predicate: the approver
// sees requests for its Subject, requests it is explicitly routed for (which is
// what lets a second Subject participate in two-person approval), and SERVICE
// requests it owns through Subject_Owner_UUID. The Subject/owner arm is the
// shared domain.AuditContext.SubjectIsRequesterOrOwner predicate so create-time
// routing, fallback and both inbox implementations cannot drift.
func requestVisibleToApprover(r *domain.Request, subjectUUID, deviceUUID string) bool {
	if r.Audit.SubjectIsRequesterOrOwner(subjectUUID) {
		return true
	}
	if deviceUUID == "" {
		return false
	}
	if r.Audit.ApproverDeviceUUID == deviceUUID {
		return true
	}
	for _, uuid := range r.ApproverDeviceUUIDs {
		if uuid == deviceUUID {
			return true
		}
	}
	return false
}

func (s *Store) ListApprovals(_ context.Context, requestID string) ([]domain.Approval, error) {
	defer s.lock()()
	stored := s.state.approvals[requestID]
	out := make([]domain.Approval, len(stored))
	copy(out, stored)
	return out, nil
}

// ListApprovalsForRequests is the batched form used by the pending inbox. It
// returns one entry per requested ID, including empty slices.
func (s *Store) ListApprovalsForRequests(_ context.Context, requestIDs []string) (map[string][]domain.Approval, error) {
	defer s.lock()()
	out := make(map[string][]domain.Approval, len(requestIDs))
	for _, requestID := range requestIDs {
		stored := s.state.approvals[requestID]
		approvals := make([]domain.Approval, len(stored))
		copy(approvals, stored)
		out[requestID] = approvals
	}
	return out, nil
}

func (s *Store) CreateApproval(_ context.Context, a *domain.Approval) error {
	defer s.lock()()
	for _, existing := range s.state.approvals[a.RequestID] {
		if existing.ApproverSubjectUUID == a.ApproverSubjectUUID {
			return domain.ErrDuplicateApproval
		}
	}
	s.state.approvals[a.RequestID] = append(s.state.approvals[a.RequestID], *a)
	return nil
}

func (s *Store) LockAndGetIdempotency(ctx context.Context, scope, key string) (*domain.IdempotencyRecord, error) {
	return s.GetIdempotency(ctx, scope, key)
}

func (s *Store) LockIdempotency(context.Context, string, string) error { return nil }

func (s *Store) GetIdempotency(_ context.Context, scope, key string) (*domain.IdempotencyRecord, error) {
	defer s.lock()()
	rec, ok := s.state.idem[scope+"\x00"+key]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &rec, nil
}

func (s *Store) PutIdempotency(_ context.Context, rec *domain.IdempotencyRecord) error {
	defer s.lock()()
	k := rec.Scope + "\x00" + rec.Key
	if existing, ok := s.state.idem[k]; ok {
		if existing.RequestHash != rec.RequestHash {
			return domain.ErrIdempotencyConflict
		}
		return nil
	}
	s.state.idem[k] = *rec
	return nil
}

func (s *Store) AppendAudit(_ context.Context, e audit.Event) error {
	defer s.lock()()
	return s.appendAuditLocked([]audit.Event{e})
}

// FindExistingAuditEvents is the in-memory bulk dedup lookup mirroring the
// Postgres hot-row/tombstone query. Keys use audit.UUIDValueKey so uppercase and
// lowercase spellings of one UUID resolve identically.
func (s *Store) FindExistingAuditEvents(_ context.Context, eventIDs []string) (map[string]struct{}, map[string]struct{}, error) {
	defer s.lock()()
	hot := make(map[string]struct{})
	tombstoned := make(map[string]struct{})
	if len(eventIDs) == 0 {
		return hot, tombstoned, nil
	}
	wanted := make(map[string]struct{}, len(eventIDs))
	for _, eventID := range eventIDs {
		wanted[audit.UUIDValueKey(eventID)] = struct{}{}
	}
	for i := range s.state.events {
		key := audit.UUIDValueKey(s.state.events[i].EventID)
		if _, ok := wanted[key]; ok {
			hot[key] = struct{}{}
		}
	}
	for key := range s.state.auditTombstones {
		if _, ok := wanted[key]; ok {
			tombstoned[key] = struct{}{}
		}
	}
	return hot, tombstoned, nil
}

// AppendAuditBatch appends a contiguous sequence of events to the in-memory
// chain in one transaction. All events are projected and hashed before any
// state mutation so an error leaves the chain untouched; when called directly
// (outside WithTx) the batch is wrapped in a transaction for rollback parity
// with Postgres.
func (s *Store) AppendAuditBatch(ctx context.Context, events []audit.Event) error {
	if !s.inTx {
		return s.WithTx(ctx, func(repo domain.Repository) error {
			bulk, ok := repo.(interface {
				AppendAuditBatch(context.Context, []audit.Event) error
			})
			if !ok {
				return errors.New("memory: transaction repository does not support bulk audit append")
			}
			return bulk.AppendAuditBatch(ctx, events)
		})
	}
	defer s.lock()()
	return s.appendAuditLocked(events)
}

func (s *Store) appendAuditLocked(events []audit.Event) error {
	processed := make([]audit.Event, 0, len(events))
	prev := s.state.chainLastHash
	if prev == "" {
		prev = audit.GenesisHash
	}
	lastSeq := s.state.chainLastSeq
	for _, e := range events {
		version, err := audit.NormalizeProjectionVersion(e.ProjectionVersion)
		if err != nil {
			return err
		}
		// Match Postgres: validate the caller's explicit version, then force
		// every new row to the current projection. Historical rows keep their
		// stored version only when read/backfilled/exported.
		e.ProjectionVersion = audit.ProjectionVersionCurrent
		prepared := e.PreparedProjection
		if prepared == nil || version != audit.ProjectionVersionCurrent {
			prepared, err = audit.PrepareEvent(e)
			if err != nil {
				return err
			}
		}
		e.PreparedProjection = nil
		hash, err := prepared.RecordHash(prev)
		if err != nil {
			return err
		}
		lastSeq++
		e.ChainSeq = lastSeq
		e.PrevRecordHash = prev
		e.RecordHash = hash
		if e.Source == "" {
			e.Source = "CA"
		}
		if e.OutboxState == "" {
			e.OutboxState = "PENDING"
		}
		prev = hash
		processed = append(processed, e)
	}
	s.state.events = append(s.state.events, processed...)
	s.state.chainLastSeq = lastSeq
	s.state.chainLastHash = prev
	return nil
}

// ChainHead returns the current in-memory audit chain anchor.
func (s *Store) ChainHead() audit.ChainHead {
	defer s.lock()()
	hash := s.state.chainLastHash
	if hash == "" {
		hash = audit.GenesisHash
	}
	return audit.ChainHead{LastSeq: s.state.chainLastSeq, LastHash: hash}
}

// Events returns a copy of the audit outbox for assertions.
func (s *Store) Events() []audit.Event {
	defer s.lock()()
	out := make([]audit.Event, len(s.state.events))
	copy(out, s.state.events)
	return out
}

// Requests returns a copy of the stored requests for assertions. It is the
// read-side proof that a rejected call did not write a request row, mirroring
// Events for the audit outbox.
func (s *Store) Requests() []*domain.Request {
	defer s.lock()()
	out := make([]*domain.Request, 0, len(s.state.requests))
	for _, r := range s.state.requests {
		out = append(out, cloneRequest(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func cloneRequest(r *domain.Request) *domain.Request {
	encoded, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	var out domain.Request
	if err := json.Unmarshal(encoded, &out); err != nil {
		panic(err)
	}
	return &out
}
