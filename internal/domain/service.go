package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/ttl"
)

// Config holds the domain-level knobs required by S1. Transport, database and
// process settings live in internal/config.
type Config struct {
	DefaultTTL       time.Duration
	MaxTTL           time.Duration
	BreakGlassMaxTTL time.Duration
	ApprovalWindow   time.Duration
	ClockSkew        time.Duration
	IdempotencyTTL   time.Duration
}

// DefaultConfig returns the v1 defaults from the architecture contract:
// standard TTL 5 minutes (policy cap up to 60 minutes), approval window 2 minutes,
// 30 second clock skew, BreakGlass cap 7 days.
func DefaultConfig() Config {
	return Config{
		DefaultTTL:       ttl.StandardDefault,
		MaxTTL:           ttl.StandardMax,
		BreakGlassMaxTTL: ttl.BreakGlassMax,
		ApprovalWindow:   2 * time.Minute,
		ClockSkew:        30 * time.Second,
		IdempotencyTTL:   24 * time.Hour,
	}
}

func (c Config) normalize() Config {
	d := DefaultConfig()
	c.DefaultTTL = positiveDuration(c.DefaultTTL, d.DefaultTTL)
	c.MaxTTL = positiveDuration(c.MaxTTL, d.MaxTTL)
	c.BreakGlassMaxTTL = positiveDuration(c.BreakGlassMaxTTL, d.BreakGlassMaxTTL)
	c.ApprovalWindow = positiveDuration(c.ApprovalWindow, d.ApprovalWindow)
	c.ClockSkew = nonNegativeDuration(c.ClockSkew, d.ClockSkew)
	c.IdempotencyTTL = positiveDuration(c.IdempotencyTTL, d.IdempotencyTTL)
	return c
}

// Service implements the certificate request / approval state machine. It does
// not sign certificates and does not expose HTTP; those are S4/S5.
type Service struct {
	repo  Repository
	cfg   Config
	clock func() time.Time
	newID func() (string, error)
}

// NewService wires a Service. Callers may override the clock/ID generator in
// tests through WithClock and WithIDGenerator.
func NewService(repo Repository, cfg Config) *Service {
	return &Service{
		repo:  repo,
		cfg:   cfg.normalize(),
		clock: time.Now,
		newID: NewUUIDv4,
	}
}

// WithClock overrides the clock (tests).
func (s *Service) WithClock(clock func() time.Time) *Service {
	s.clock = clock
	return s
}

// WithIDGenerator overrides UUID generation (tests).
func (s *Service) WithIDGenerator(fn func() (string, error)) *Service {
	s.newID = fn
	return s
}

// Config returns the normalized service configuration.
func (s *Service) Config() Config { return s.cfg }

// GetRequest loads one request aggregate. A purged EXPIRED request is gone for
// polling purposes: callers receive ErrRequestExpired (410), not ErrNotFound.
func (s *Service) GetRequest(ctx context.Context, requestID string) (*Request, error) {
	req, err := s.repo.GetRequest(ctx, requestID)
	if err != nil {
		return nil, err
	}
	if req.PurgedAt != nil {
		return nil, ErrRequestExpired
	}
	return req, nil
}

// ListPendingRequests returns PENDING requests for one Subject. It is kept for
// callers that only know the Subject; the approval inbox uses
// ListPendingRequestsForApprover so routed secondary approvers are included.
func (s *Service) ListPendingRequests(ctx context.Context, subjectUUID string, after *RequestCursor, limit int) ([]*Request, error) {
	return s.ListPendingRequestsForApprover(ctx, subjectUUID, "", after, limit)
}

// ListPendingRequestsForApprover returns PENDING requests visible to one
// approver device: requests for its Subject, requests it is the primary route
// for, and two-person requests where it is a routed secondary approver. The
// HTTP layer applies readiness and eligibility filters on top.
func (s *Service) ListPendingRequestsForApprover(ctx context.Context, subjectUUID, deviceUUID string, after *RequestCursor, limit int) ([]*Request, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	return s.repo.ListPendingRequests(ctx, subjectUUID, deviceUUID, after, limit)
}

// ListPendingRequestsForApproverWithApprovals returns the candidate page and
// its approvals in one repository call when the store supports it, falling back
// to the two-call path for older stores.
func (s *Service) ListPendingRequestsForApproverWithApprovals(ctx context.Context, subjectUUID, deviceUUID string, after *RequestCursor, limit int) ([]*Request, map[string][]Approval, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if bulk, ok := s.repo.(interface {
		ListPendingRequestsWithApprovals(context.Context, string, string, *RequestCursor, int) ([]*Request, map[string][]Approval, error)
	}); ok {
		return bulk.ListPendingRequestsWithApprovals(ctx, subjectUUID, deviceUUID, after, limit)
	}
	requests, err := s.ListPendingRequestsForApprover(ctx, subjectUUID, deviceUUID, after, limit)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]string, len(requests))
	for i, req := range requests {
		ids[i] = req.ID
	}
	approvals, err := s.ListApprovalsForRequests(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	return requests, approvals, nil
}

// ListApprovals loads the immutable decision rows for one request.
func (s *Service) ListApprovals(ctx context.Context, requestID string) ([]Approval, error) {
	return s.repo.ListApprovals(ctx, requestID)
}

// approvalBatchRepository is an optional repository capability used by the
// pending inbox. Keeping it out of Repository means stores and test doubles
// that only implement ListApprovals still satisfy the interface.
type approvalBatchRepository interface {
	ListApprovalsForRequests(ctx context.Context, requestIDs []string) (map[string][]Approval, error)
}

// ListApprovalsForRequests loads decision rows for a whole candidate page in
// one call when the repository supports batching, so the inbox does not issue
// one query per candidate. Other repositories keep the per-request path.
func (s *Service) ListApprovalsForRequests(ctx context.Context, requestIDs []string) (map[string][]Approval, error) {
	if batch, ok := s.repo.(approvalBatchRepository); ok {
		return batch.ListApprovalsForRequests(ctx, requestIDs)
	}
	out := make(map[string][]Approval, len(requestIDs))
	for _, requestID := range requestIDs {
		approvals, err := s.repo.ListApprovals(ctx, requestID)
		if err != nil {
			return nil, err
		}
		out[requestID] = approvals
	}
	return out, nil
}

// CreateRequest validates and persists a new request. The caller supplies a
// canonical request hash and Idempotency-Key; replays return the first stored
// response and set replayed=true.
type createRequestAtomicRepository interface {
	CreateRequestWithIdempotencyAndAudit(context.Context, *Request, *IdempotencyRecord, []audit.Event) (bool, error)
}

func (s *Service) CreateRequest(ctx context.Context, req *Request, idempotencyKey, requestHash string) (result *Request, replayed bool, err error) {
	if atomic, ok := s.repo.(createRequestAtomicRepository); ok {
		return s.createRequestAtomic(ctx, atomic, req, idempotencyKey, requestHash)
	}
	var (
		emitNow time.Time
	)
	statusCode, body, replayed, err := runIdempotentWithExpiryAndAudit(ctx, s.repo, s.clock,
		func(at time.Time) time.Time { return at.Add(s.cfg.IdempotencyTTL) },
		"createCertificateRequest", idempotencyKey, requestHash,
		func(repo Repository) (int, []byte, error) {
			now := s.clock().UTC()
			if err := s.prepareNewRequest(req, now); err != nil {
				return 0, nil, err
			}
			if err := repo.CreateRequest(ctx, req); err != nil {
				return 0, nil, err
			}
			encoded, err := json.Marshal(req)
			if err != nil {
				return 0, nil, err
			}
			emitNow = now
			return 202, encoded, nil
		},
		func() ([]audit.Event, error) {
			return s.createRequestAuditEvents(ctx, req, emitNow)
		})
	if err != nil {
		return nil, false, err
	}
	if statusCode != 202 {
		return nil, false, fmt.Errorf("unexpected create status %d", statusCode)
	}
	if !replayed {
		return req, false, nil
	}
	var stored Request
	if err := json.Unmarshal(body, &stored); err != nil {
		return nil, false, err
	}
	return &stored, true, nil
}

func (s *Service) createRequestAuditEvents(ctx context.Context, req *Request, emitNow time.Time) ([]audit.Event, error) {
	events := make([]audit.Event, 0, 2)
	received, err := s.buildEmitEvent(ctx, req, audit.EventTypeRequestReceived, emitNow, Actor{}, nil)
	if err != nil {
		return nil, err
	}
	events = append(events, received)
	if req.PolicyDenied {
		failed, err := s.buildEmitEvent(ctx, req, audit.EventTypeIssuanceFailed, emitNow, Actor{}, map[string]any{
			"failure_code": "POLICY_DENIED",
			"reason":       "policy denied issuance",
		})
		if err != nil {
			return nil, err
		}
		events = append(events, failed)
	}
	if req.Status == StatusApproved && !req.EntitlementApproved {
		autoSignActor := Actor{
			SubjectUUID: req.Audit.SubjectUUID,
			Account:     req.Audit.SubjectAccount,
			DeviceUUID:  req.Audit.InitiatorUUID,
			AuthMethod:  AuthMethodLocalGrant,
		}
		granted, err := s.buildEmitEvent(ctx, req, audit.EventTypeApprovalGranted, emitNow, autoSignActor, map[string]any{
			"reason":         "AUTO_SIGN_AUTHORIZED",
			"Request_Origin": "SYSTEM",
		})
		if err != nil {
			return nil, err
		}
		events = append(events, granted)
	}
	return events, nil
}

func (s *Service) createRequestAtomic(ctx context.Context, atomic createRequestAtomicRepository, req *Request, idempotencyKey, requestHash string) (*Request, bool, error) {
	if idempotencyKey == "" || requestHash == "" {
		return nil, false, ErrInvalidRequest
	}
	const scope = "createCertificateRequest"
	var (
		statusCode int
		body       []byte
		replayed   bool
		resultReq  *Request
	)
	err := s.repo.WithTx(ctx, func(repo Repository) error {
		now := s.clock().UTC()
		if err := s.prepareNewRequest(req, now); err != nil {
			if replayErr := readIdempotentReplay(ctx, repo, scope, idempotencyKey, requestHash, &statusCode, &body, &replayed); replayErr != nil {
				if errors.Is(replayErr, ErrNotFound) {
					return err
				}
				return replayErr
			}
			return nil
		}
		encoded, err := json.Marshal(req)
		if err != nil {
			return err
		}
		events, err := s.createRequestAuditEvents(ctx, req, now)
		if err != nil {
			return err
		}
		rec := &IdempotencyRecord{
			Scope: scope, Key: idempotencyKey, RequestHash: requestHash,
			StatusCode: 202, Response: encoded, CreatedAt: now,
			ExpiresAt: now.Add(s.cfg.IdempotencyTTL),
		}
		combined, ok := repo.(createRequestAtomicRepository)
		if !ok {
			return fmt.Errorf("atomic create repository unavailable inside transaction")
		}
		inserted, err := combined.CreateRequestWithIdempotencyAndAudit(ctx, req, rec, events)
		if err != nil {
			return err
		}
		if !inserted {
			if err := readIdempotentReplay(ctx, repo, scope, idempotencyKey, requestHash, &statusCode, &body, &replayed); err != nil {
				return err
			}
			return nil
		}
		statusCode, body, replayed = 202, encoded, false
		resultReq = req
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if statusCode != 202 {
		return nil, false, fmt.Errorf("unexpected create status %d", statusCode)
	}
	if !replayed {
		return resultReq, false, nil
	}
	var stored Request
	if err := json.Unmarshal(body, &stored); err != nil {
		return nil, false, err
	}
	return &stored, true, nil
}

// Decide records an approval/denial and advances the state machine. It is
// idempotent per (request, Idempotency-Key).
func (s *Service) Decide(ctx context.Context, requestID string, expectedRevision int64, actor Actor, decision Decision, reason, idempotencyKey, requestHash string) (result *Request, replayed bool, err error) {
	return s.decide(ctx, requestID, expectedRevision, actor, decision, reason, idempotencyKey, requestHash, nil, nil)
}

// DecideWithPreloaded is Decide with the request and approval rows the HTTP
// routing check just loaded. The transaction still updates with the caller's
// expected revision, so a concurrent decision that changed the row makes the
// UPDATE fail and roll back the entire decision (including the approval row,
// idempotency record and audit event). It saves two repeat SELECTs per decision.
func (s *Service) DecideWithPreloaded(ctx context.Context, requestID string, expectedRevision int64, actor Actor, decision Decision, reason, idempotencyKey, requestHash string, preloadedReq *Request, preloadedApprovals []Approval) (result *Request, replayed bool, err error) {
	return s.decide(ctx, requestID, expectedRevision, actor, decision, reason, idempotencyKey, requestHash, preloadedReq, preloadedApprovals)
}

type decideAtomicRepository interface {
	UpdateRequestWithApprovalAndIdempotencyAndAudit(context.Context, *Request, int64, *Approval, *IdempotencyRecord, []audit.Event) (bool, error)
}

func (s *Service) decide(ctx context.Context, requestID string, expectedRevision int64, actor Actor, decision Decision, reason, idempotencyKey, requestHash string, preloadedReq *Request, preloadedApprovals []Approval) (result *Request, replayed bool, err error) {
	if decision != DecisionApprove && decision != DecisionDeny {
		return nil, false, ErrInvalidRequest
	}
	if !ValidDecisionReason(reason) {
		return nil, false, ErrInvalidRequest
	}
	if atomic, ok := s.repo.(decideAtomicRepository); ok {
		return s.decideAtomic(ctx, atomic, requestID, expectedRevision, actor, decision, reason, idempotencyKey, requestHash, preloadedReq, preloadedApprovals)
	}
	now := s.clock().UTC()
	scope := "decideApproval:" + requestID
	var (
		decidedReq *Request
		eventType  = audit.EventTypeApprovalGranted
	)
	if decision == DecisionDeny {
		eventType = audit.EventTypeApprovalDenied
	}
	statusCode, body, replayed, err := runIdempotentWithExpiryAndAudit(ctx, s.repo, s.clock,
		func(at time.Time) time.Time { return at.Add(s.cfg.IdempotencyTTL) },
		scope, idempotencyKey, requestHash,
		func(repo Repository) (int, []byte, error) {
			var (
				req      *Request
				existing []Approval
				err      error
			)
			if preloadedReq != nil {
				req = preloadedReq
				existing = preloadedApprovals
			} else {
				req, err = repo.GetRequest(ctx, requestID)
				if err != nil {
					return 0, nil, err
				}
				existing, err = repo.ListApprovals(ctx, requestID)
				if err != nil {
					return 0, nil, err
				}
			}
			approvals := make([]Approval, 0, len(existing))
			for _, a := range existing {
				if a.Decision == DecisionApprove {
					approvals = append(approvals, a)
				}
			}

			switch decision {
			case DecisionApprove:
				if err := req.Approve(now, expectedRevision, actor, approvals); err != nil {
					return 0, nil, err
				}
			case DecisionDeny:
				if err := req.Deny(now, expectedRevision, actor, reason); err != nil {
					return 0, nil, err
				}
			}

			approvalID, err := s.newID()
			if err != nil {
				return 0, nil, err
			}
			approval := Approval{
				ID:                  approvalID,
				RequestID:           requestID,
				ApproverSubjectUUID: actor.SubjectUUID,
				ApproverAccount:     actor.Account,
				ApproverDeviceUUID:  actor.DeviceUUID,
				Decision:            decision,
				Reason:              reason,
				AuthMethod:          actor.AuthMethod,
				DecidedAt:           now,
				RequestRevision:     expectedRevision,
			}
			if combined, ok := repo.(interface {
				UpdateRequestAndCreateApproval(context.Context, *Request, int64, *Approval) error
			}); ok {
				if err := combined.UpdateRequestAndCreateApproval(ctx, req, expectedRevision, &approval); err != nil {
					return 0, nil, err
				}
			} else {
				if err := repo.UpdateRequest(ctx, req, expectedRevision); err != nil {
					return 0, nil, err
				}
				if err := repo.CreateApproval(ctx, &approval); err != nil {
					return 0, nil, err
				}
			}
			encoded, err := json.Marshal(req)
			if err != nil {
				return 0, nil, err
			}
			decidedReq = req
			return 200, encoded, nil
		},
		func() ([]audit.Event, error) {
			event, err := s.buildEmitEvent(ctx, decidedReq, eventType, now, actor, map[string]any{
				"decision": decision,
				"reason":   reason,
			})
			if err != nil {
				return nil, err
			}
			return []audit.Event{event}, nil
		})
	if err != nil {
		return nil, false, err
	}
	if statusCode != 200 {
		return nil, false, fmt.Errorf("unexpected decision status %d", statusCode)
	}
	if !replayed {
		return decidedReq, false, nil
	}
	var stored Request
	if err := json.Unmarshal(body, &stored); err != nil {
		return nil, false, err
	}
	return &stored, true, nil
}

func (s *Service) decideAtomic(ctx context.Context, atomic decideAtomicRepository, requestID string, expectedRevision int64, actor Actor, decision Decision, reason, idempotencyKey, requestHash string, preloadedReq *Request, preloadedApprovals []Approval) (*Request, bool, error) {
	now := s.clock().UTC()
	scope := "decideApproval:" + requestID
	eventType := audit.EventTypeApprovalGranted
	if decision == DecisionDeny {
		eventType = audit.EventTypeApprovalDenied
	}
	if idempotencyKey == "" || requestHash == "" {
		return nil, false, ErrInvalidRequest
	}
	var (
		statusCode int
		body       []byte
		replayed   bool
		decidedReq *Request
	)
	err := s.repo.WithTx(ctx, func(repo Repository) error {
		var (
			req      *Request
			existing []Approval
			err      error
		)
		if preloadedReq != nil {
			req = preloadedReq
			existing = preloadedApprovals
		} else {
			req, err = repo.GetRequest(ctx, requestID)
			if err != nil {
				if replayErr := readIdempotentReplay(ctx, repo, scope, idempotencyKey, requestHash, &statusCode, &body, &replayed); replayErr != nil {
					if errors.Is(replayErr, ErrNotFound) {
						return err
					}
					return replayErr
				}
				return nil
			}
			existing, err = repo.ListApprovals(ctx, requestID)
			if err != nil {
				if replayErr := readIdempotentReplay(ctx, repo, scope, idempotencyKey, requestHash, &statusCode, &body, &replayed); replayErr != nil {
					if errors.Is(replayErr, ErrNotFound) {
						return err
					}
					return replayErr
				}
				return nil
			}
		}
		approvals := make([]Approval, 0, len(existing))
		for _, a := range existing {
			if a.Decision == DecisionApprove {
				approvals = append(approvals, a)
			}
		}
		var stateErr error
		switch decision {
		case DecisionApprove:
			stateErr = req.Approve(now, expectedRevision, actor, approvals)
		case DecisionDeny:
			stateErr = req.Deny(now, expectedRevision, actor, reason)
		}
		if stateErr != nil {
			if replayErr := readIdempotentReplay(ctx, repo, scope, idempotencyKey, requestHash, &statusCode, &body, &replayed); replayErr != nil {
				if errors.Is(replayErr, ErrNotFound) {
					return stateErr
				}
				return replayErr
			}
			return nil
		}
		approvalID, err := s.newID()
		if err != nil {
			return err
		}
		approval := Approval{
			ID:                  approvalID,
			RequestID:           requestID,
			ApproverSubjectUUID: actor.SubjectUUID,
			ApproverAccount:     actor.Account,
			ApproverDeviceUUID:  actor.DeviceUUID,
			Decision:            decision,
			Reason:              reason,
			AuthMethod:          actor.AuthMethod,
			DecidedAt:           now,
			RequestRevision:     expectedRevision,
		}
		encoded, err := json.Marshal(req)
		if err != nil {
			return err
		}
		event, err := s.buildEmitEvent(ctx, req, eventType, now, actor, map[string]any{
			"decision": decision,
			"reason":   reason,
		})
		if err != nil {
			return err
		}
		rec := &IdempotencyRecord{
			Scope: scope, Key: idempotencyKey, RequestHash: requestHash,
			StatusCode: 200, Response: encoded, CreatedAt: now,
			ExpiresAt: now.Add(s.cfg.IdempotencyTTL),
		}
		combined, ok := repo.(decideAtomicRepository)
		if !ok {
			return fmt.Errorf("atomic decision repository unavailable inside transaction")
		}
		inserted, err := combined.UpdateRequestWithApprovalAndIdempotencyAndAudit(ctx, req, expectedRevision, &approval, rec, []audit.Event{event})
		if err != nil {
			return err
		}
		if !inserted {
			if err := readIdempotentReplay(ctx, repo, scope, idempotencyKey, requestHash, &statusCode, &body, &replayed); err != nil {
				return err
			}
			return nil
		}
		statusCode, body, replayed = 200, encoded, false
		decidedReq = req
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if statusCode != 200 {
		return nil, false, fmt.Errorf("unexpected decision status %d", statusCode)
	}
	if !replayed {
		return decidedReq, false, nil
	}
	var stored Request
	if err := json.Unmarshal(body, &stored); err != nil {
		return nil, false, err
	}
	return &stored, true, nil
}

// RecordRoutingDenial writes one APPROVAL_ROUTING_DENIED audit outbox event for
// an authenticated approver whose device/Subject failed routing or eligibility
// at decide time. It only reads the request to project its audit context: the
// request status/revision are unchanged and no approval row is written. reason
// is the stable contract machine code (never prose); the human-readable detail
// stays in the HTTP service log.
func (s *Service) RecordRoutingDenial(ctx context.Context, requestID string, actor Actor, reason string) error {
	if !ValidMachineCode(reason) {
		return ErrInvalidRequest
	}
	now := s.clock().UTC()
	return s.repo.WithTx(ctx, func(repo Repository) error {
		req, err := repo.GetRequest(ctx, requestID)
		if err != nil {
			return err
		}
		return s.emit(ctx, repo, req, audit.EventTypeApprovalRoutingDenied, now, actor, map[string]any{
			"AttemptedAt":           now,
			"Routing_Denial_Reason": reason,
		})
	})
}

// Cancel moves a PENDING request to CANCELLED.
func (s *Service) Cancel(ctx context.Context, requestID string, expectedRevision int64) error {
	now := s.clock().UTC()
	return s.repo.WithTx(ctx, func(repo Repository) error {
		req, err := repo.GetRequest(ctx, requestID)
		if err != nil {
			return err
		}
		if err := req.Cancel(now, expectedRevision); err != nil {
			return err
		}
		if err := repo.UpdateRequest(ctx, req, expectedRevision); err != nil {
			return err
		}
		return s.emit(ctx, repo, req, audit.EventTypeRequestCancelled, now, Actor{}, nil)
	})
}

// LookupCreateRequestIdempotency returns the stored request result for an
// existing certificate-create Idempotency-Key before the HTTP handler performs
// body/entitlement validation. Same key+body returns the stored request; same
// key with a different requestHash returns ErrIdempotencyConflict; an unseen
// key returns (nil, false, nil).
func (s *Service) LookupCreateRequestIdempotency(ctx context.Context, idempotencyKey, requestHash string) (*Request, bool, error) {
	if idempotencyKey == "" || requestHash == "" {
		return nil, false, ErrInvalidRequest
	}
	// A read-only replay probe does not need a transaction or advisory lock:
	// a same-key first execution still serializes under LockIdempotency in
	// CreateRequest and returns the stored record (or conflict) there. This
	// keeps the hot path at one indexed SELECT instead of BEGIN + advisory
	// lock + SELECT + COMMIT on every certificate request.
	existing, err := s.repo.GetIdempotency(ctx, "createCertificateRequest", idempotencyKey)
	if errors.Is(err, ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if existing.RequestHash != requestHash {
		return nil, false, ErrIdempotencyConflict
	}
	body := append([]byte(nil), existing.Response...)
	var stored Request
	if err := json.Unmarshal(body, &stored); err != nil {
		return nil, false, err
	}
	return &stored, true, nil
}

type markIssuedAuthFailure string

const (
	markIssuedAuthDevice     markIssuedAuthFailure = "device"
	markIssuedAuthBreakGlass markIssuedAuthFailure = "break_glass"
)

// commitMarkIssuedAuthFailure commits the terminal FAILED state and
// ISSUANCE_FAILED audit event for an authorization that no longer holds at
// MarkIssued commit time. It writes no certificate, cache row or
// CERTIFICATE_ISSUED event.
func (s *Service) commitMarkIssuedAuthFailure(ctx context.Context, repo Repository, req *Request, now time.Time, expectedRevision int64, message string) error {
	failure := Failure{
		Code:      "INTERNAL_ERROR",
		Message:   message,
		Retryable: false,
	}
	if err := req.MarkFailed(now, expectedRevision, failure); err != nil {
		return err
	}
	if err := repo.UpdateRequest(ctx, req, expectedRevision); err != nil {
		return err
	}
	return s.emit(ctx, repo, req, audit.EventTypeIssuanceFailed, now, Actor{}, map[string]any{
		"failure_code": failure.Code,
	})
}

// MarkIssued records a successful signing result. Every purpose acquires the
// per-device authority lock, reloads the request and revalidates the initiator
// device before committing. For BREAK_GLASS_CACHE it also locks the
// entitlement, reloads the entitlement and revalidates authorization and
// certificate timing before inserting the break_glass_cache row in the same
// transaction as the request transition and CERTIFICATE_ISSUED audit event. A
// validation failure (including a missing/revoked initiating device or changed
// BreakGlass authorization) commits the terminal FAILED state
// (INTERNAL_ERROR, retryable=false, ISSUANCE_FAILED) with no certificate,
// cache row or CERTIFICATE_ISSUED event; infrastructure failures such as a
// cache insert conflict still roll back so an APPROVED request can be retried.
func (s *Service) MarkIssued(ctx context.Context, requestID string, expectedRevision int64, certificateJSON []byte) error {
	_, err := s.markIssued(ctx, requestID, expectedRevision, certificateJSON)
	return err
}

// MarkIssuedRequest is MarkIssued returning the post-transaction request state.
// HTTP's issue path uses it to avoid a redundant GetRequest round trip after a
// successful or auth-failed issuance. Older RequestService implementations only
// expose MarkIssued and keep the explicit reload.
func (s *Service) MarkIssuedRequest(ctx context.Context, requestID string, expectedRevision int64, certificateJSON []byte) (*Request, error) {
	return s.markIssued(ctx, requestID, expectedRevision, certificateJSON)
}

func (s *Service) markIssued(ctx context.Context, requestID string, expectedRevision int64, certificateJSON []byte) (*Request, error) {
	now := s.clock().UTC()
	authFailure := markIssuedAuthFailure("")
	var resultReq *Request
	err := s.repo.WithTx(ctx, func(repo Repository) error {
		type issuanceCombinedRepository interface {
			LockAndGetRequestAndDeviceForIssuance(context.Context, string) (*Request, *Device, error)
		}
		type issuanceFastRepository interface {
			LockDeviceAuthorityForRequest(context.Context, string) error
			GetRequestAndDeviceForIssuance(context.Context, string) (*Request, *Device, error)
		}
		combined, combinedOK := repo.(issuanceCombinedRepository)
		fast, fastOK := repo.(issuanceFastRepository)
		var req *Request
		var preloadedDevice *Device
		var err error
		if combinedOK {
			req, preloadedDevice, err = combined.LockAndGetRequestAndDeviceForIssuance(ctx, requestID)
			if err != nil {
				return err
			}
			fastOK = true
		} else if fastOK {
			if err := fast.LockDeviceAuthorityForRequest(ctx, requestID); err != nil {
				return err
			}
			req, preloadedDevice, err = fast.GetRequestAndDeviceForIssuance(ctx, requestID)
			if err != nil {
				return err
			}
		} else {
			req, err = repo.GetRequest(ctx, requestID)
			if err != nil {
				return err
			}
		}
		if req.CertificatePurpose != PurposeBreakGlassCache {
			// Serialize standard issuance with device revocation using the same
			// per-device authority lock as the revocation-to-KRL queueing path.
			// If revocation commits first this transaction sees the revoked
			// device and fails closed; if issuance commits first the revocation
			// transaction runs afterwards and queues the new serial for the KRL.
			if !fastOK {
				deviceUUID := strings.ToLower(req.Audit.InitiatorUUID)
				if deviceUUID != "" {
					if err := repo.LockDeviceAuthority(ctx, deviceUUID); err != nil {
						return err
					}
				}
				// Reload after taking the lock so a concurrent revoke or revision
				// change is visible to the authorization and state checks.
				req, err = repo.GetRequest(ctx, requestID)
				if err != nil {
					return err
				}
			}
			if req.Status != StatusApproved {
				return ErrRequestNotPending
			}
			if req.Revision != expectedRevision {
				return ErrRevisionConflict
			}
			var (
				device    *Device
				deviceErr error
			)
			if fastOK {
				device = preloadedDevice
			} else {
				device, deviceErr = repo.GetDevice(ctx, req.Audit.InitiatorUUID)
			}
			if deviceErr != nil && !errors.Is(deviceErr, ErrDeviceNotFound) && !errors.Is(deviceErr, ErrNotFound) {
				return deviceErr
			}
			if deviceErr != nil || device == nil || device.Revoked() ||
				!strings.EqualFold(device.UUID, req.Audit.InitiatorUUID) {
				if err := s.commitMarkIssuedAuthFailure(ctx, repo, req, now, expectedRevision,
					ErrIssuanceDeviceRevoked.Error()); err != nil {
					return err
				}
				authFailure = markIssuedAuthDevice
				resultReq = req
				return nil
			}
			if err := req.MarkIssued(now, expectedRevision, certificateJSON); err != nil {
				return err
			}
			cacheEntry, err := breakGlassCacheEntryForIssued(req, certificateJSON, now)
			if err != nil {
				return err
			}
			if cacheEntry != nil {
				return fmt.Errorf("standard certificate unexpectedly produced a break glass cache entry")
			}
			issuedEvent, err := s.buildEmitEvent(ctx, req, audit.EventTypeCertificateIssued, now, Actor{}, nil)
			if err != nil {
				return err
			}
			if combined, ok := repo.(interface {
				UpdateRequestWithAudit(context.Context, *Request, int64, audit.Event) error
			}); ok {
				if err := combined.UpdateRequestWithAudit(ctx, req, expectedRevision, issuedEvent); err != nil {
					return err
				}
			} else {
				if err := repo.UpdateRequest(ctx, req, expectedRevision); err != nil {
					return err
				}
				if err := repo.AppendAudit(ctx, issuedEvent); err != nil {
					return err
				}
			}
			resultReq = req
			return nil
		}

		// Unified lock order: device_uuid before entitlement_id. Reload every
		// authority after taking both locks so a concurrent revoke cannot slip
		// between validation and commit.
		if !fastOK {
			deviceUUID := strings.ToLower(req.Audit.InitiatorUUID)
			if deviceUUID != "" {
				if err := repo.LockDeviceAuthority(ctx, deviceUUID); err != nil {
					return err
				}
			}
		}
		entitlementID := NormalizeBreakGlassEntitlementID(req.BreakGlassEntitlementID)
		if entitlementID != "" {
			if err := repo.LockBreakGlassEntitlement(ctx, entitlementID); err != nil {
				return err
			}
		}
		req, err = repo.GetRequest(ctx, requestID)
		if err != nil {
			return err
		}
		if req.Status != StatusApproved {
			return ErrRequestNotPending
		}
		if req.Revision != expectedRevision {
			return ErrRevisionConflict
		}
		cacheEntry, validationErr := validateBreakGlassMarkIssued(ctx, repo, req, certificateJSON, now)
		if validationErr != nil {
			if err := s.commitMarkIssuedAuthFailure(ctx, repo, req, now, expectedRevision,
				ErrBreakGlassAuthorizationChanged.Error()); err != nil {
				return err
			}
			authFailure = markIssuedAuthBreakGlass
			resultReq = req
			return nil
		}
		if err := req.MarkIssued(now, expectedRevision, certificateJSON); err != nil {
			return err
		}
		if err := repo.UpdateRequest(ctx, req, expectedRevision); err != nil {
			return err
		}
		cacheID, err := s.newID()
		if err != nil {
			return err
		}
		cacheEntry.ID = cacheID
		if err := repo.CreateBreakGlassCacheEntry(ctx, cacheEntry); err != nil {
			return fmt.Errorf("insert break glass cache entry: %w", err)
		}
		if err := s.emit(ctx, repo, req, audit.EventTypeCertificateIssued, now, Actor{}, nil); err != nil {
			return err
		}
		resultReq = req
		return nil
	})
	if err != nil {
		return nil, err
	}
	switch authFailure {
	case markIssuedAuthBreakGlass:
		return resultReq, ErrBreakGlassAuthorizationChanged
	case markIssuedAuthDevice:
		return resultReq, ErrIssuanceDeviceRevoked
	default:
		return resultReq, nil
	}
}

// validateBreakGlassMarkIssued rechecks the full BreakGlass cache issuance
// authorization inside the MarkIssued transaction after both authority locks
// are held. Any error is a fail-closed validation failure (not an
// infrastructure error) and converts the request to terminal FAILED.
func validateBreakGlassMarkIssued(ctx context.Context, repo Repository, req *Request, certificateJSON []byte, now time.Time) (*BreakGlassCacheEntry, error) {
	if req == nil || req.CertificatePurpose != PurposeBreakGlassCache {
		return nil, ErrInvalidRequest
	}
	entitlementID := NormalizeBreakGlassEntitlementID(req.BreakGlassEntitlementID)
	if !ValidBreakGlassEntitlementID(entitlementID) {
		return nil, ErrBreakGlassEntitlementInvalid
	}
	ent, err := repo.GetBreakGlassEntitlement(ctx, entitlementID)
	if err != nil {
		return nil, err
	}
	if ent == nil || NormalizeBreakGlassEntitlementID(ent.EntitlementID) != entitlementID {
		return nil, ErrBreakGlassEntitlementInvalid
	}
	if err := ValidateBreakGlassCacheAuthorization(ent, req.Audit.SubjectUUID, req.Audit.TargetUUID, now); err != nil {
		return nil, err
	}
	if req.EffectiveTTLSeconds <= 0 || req.EffectiveTTLSeconds > ent.TTLSeconds {
		return nil, ErrBreakGlassEntitlementInvalid
	}
	if !IsUUID(req.Audit.InitiatorUUID) {
		return nil, ErrInvalidRequest
	}
	device, err := repo.GetDevice(ctx, req.Audit.InitiatorUUID)
	if err != nil {
		return nil, err
	}
	if device == nil || device.Revoked() || !strings.EqualFold(device.UUID, req.Audit.InitiatorUUID) {
		return nil, ErrDeviceRevoked
	}
	cacheEntry, err := breakGlassCacheEntryForIssued(req, certificateJSON, now)
	if err != nil {
		return nil, err
	}
	if cacheEntry == nil {
		return nil, ErrBreakGlassEntitlementInvalid
	}
	if cacheEntry.ExpiresAt.After(ent.NotAfter) {
		return nil, ErrBreakGlassAuthorizationChanged
	}
	return cacheEntry, nil
}

// breakGlassCacheEntryForIssued validates the stored IssuedCertificate shape
// for the request purpose and builds the matching cache row. STANDARD must not
// carry break_glass_entitlement_id; BREAK_GLASS_CACHE must carry a valid id
// equal to the request entitlement and enough metadata for revocation.
func breakGlassCacheEntryForIssued(req *Request, certificateJSON []byte, now time.Time) (*BreakGlassCacheEntry, error) {
	meta := struct {
		CAKeyID                 string    `json:"ca_key_id"`
		Serial                  string    `json:"serial"`
		ValidBefore             time.Time `json:"valid_before"`
		CertificatePurpose      string    `json:"certificate_purpose"`
		BreakGlassEntitlementID string    `json:"break_glass_entitlement_id"`
	}{}
	if len(certificateJSON) > 0 {
		if err := json.Unmarshal(certificateJSON, &meta); err != nil {
			return nil, fmt.Errorf("decode issued certificate: %w", err)
		}
	}
	if req.CertificatePurpose != PurposeBreakGlassCache {
		if meta.BreakGlassEntitlementID != "" {
			return nil, fmt.Errorf("standard certificate must not carry break_glass_entitlement_id")
		}
		return nil, nil
	}
	if meta.CertificatePurpose != "" && meta.CertificatePurpose != string(PurposeBreakGlassCache) {
		return nil, fmt.Errorf("break glass certificate has purpose %q", meta.CertificatePurpose)
	}
	if !ValidBreakGlassEntitlementID(meta.BreakGlassEntitlementID) {
		return nil, fmt.Errorf("break glass certificate is missing a valid break_glass_entitlement_id")
	}
	if !ValidBreakGlassEntitlementID(req.BreakGlassEntitlementID) ||
		NormalizeBreakGlassEntitlementID(meta.BreakGlassEntitlementID) != NormalizeBreakGlassEntitlementID(req.BreakGlassEntitlementID) {
		return nil, fmt.Errorf("break glass entitlement id does not match request")
	}
	if meta.CAKeyID == "" || meta.Serial == "" || meta.ValidBefore.IsZero() {
		return nil, fmt.Errorf("break glass certificate is missing cache revocation metadata")
	}
	if req.Audit.InitiatorUUID == "" || !IsUUID(req.Audit.InitiatorUUID) {
		return nil, fmt.Errorf("break glass certificate request has no authenticated initiator device")
	}
	return &BreakGlassCacheEntry{
		EntitlementID: NormalizeBreakGlassEntitlementID(req.BreakGlassEntitlementID),
		DeviceUUID:    req.Audit.InitiatorUUID,
		RequestID:     req.ID,
		Serial:        meta.Serial,
		CAKeyID:       meta.CAKeyID,
		ExpiresAt:     meta.ValidBefore.UTC(),
		CreatedAt:     now,
	}, nil
}

// MarkFailed records a terminal signing failure.
func (s *Service) MarkFailed(ctx context.Context, requestID string, expectedRevision int64, failure Failure) error {
	now := s.clock().UTC()
	return s.repo.WithTx(ctx, func(repo Repository) error {
		req, err := repo.GetRequest(ctx, requestID)
		if err != nil {
			return err
		}
		if err := req.MarkFailed(now, expectedRevision, failure); err != nil {
			return err
		}
		if err := repo.UpdateRequest(ctx, req, expectedRevision); err != nil {
			return err
		}
		return s.emit(ctx, repo, req, audit.EventTypeIssuanceFailed, now, Actor{}, map[string]any{
			"failure_code": failure.Code,
		})
	})
}

// ExpireDue expires at most limit PENDING requests whose approval deadline has
// passed. Revision conflicts mean a concurrent decision won and are skipped.
func (s *Service) ExpireDue(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, nil
	}
	now := s.clock().UTC()
	candidates, err := s.repo.ListExpiredRequests(ctx, now, limit)
	if err != nil {
		return 0, err
	}
	expired := 0
	for _, candidate := range candidates {
		err := s.repo.WithTx(ctx, func(repo Repository) error {
			req, err := repo.GetRequest(ctx, candidate.ID)
			if err != nil {
				return err
			}
			if req.Status != StatusPending || now.Before(req.ExpiresAt) {
				return nil
			}
			expected := req.Revision
			if err := req.Expire(now, expected); err != nil {
				if errors.Is(err, ErrRevisionConflict) || errors.Is(err, ErrRequestExpired) {
					return nil
				}
				return err
			}
			if err := repo.UpdateRequest(ctx, req, expected); err != nil {
				return err
			}
			return s.emit(ctx, repo, req, audit.EventTypeRequestExpired, now, Actor{}, nil)
		})
		if err != nil && !errors.Is(err, ErrRevisionConflict) {
			return expired, err
		}
		if err == nil {
			expired++
		}
	}
	return expired, nil
}

// PurgeExpired installs 410 tombstones for EXPIRED requests whose retention
// window elapsed. Rows are not deleted: a client that polls after cleanup must
// be able to distinguish "expired and purged" (410 REQUEST_EXPIRED) from an
// unknown request (404). A non-positive retention purges as soon as a request
// is EXPIRED.
func (s *Service) PurgeExpired(ctx context.Context, retention time.Duration, limit int) (int, error) {
	if limit <= 0 {
		return 0, nil
	}
	if retention < 0 {
		retention = 0
	}
	now := s.clock().UTC()
	cutoff := now.Add(-retention)
	candidates, err := s.repo.ListExpiredRequestsForPurge(ctx, cutoff, limit)
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, candidate := range candidates {
		ok, err := s.repo.MarkRequestPurged(ctx, candidate.ID, now)
		if err != nil {
			return purged, err
		}
		if ok {
			purged++
		}
	}
	return purged, nil
}

// prepareNewRequest applies server-side defaults, policy clamping and domain
// invariants. It mutates req and must only be called once per new request.
func (s *Service) prepareNewRequest(req *Request, now time.Time) error {
	if req == nil {
		return ErrInvalidRequest
	}
	if req.ID == "" {
		id, err := s.newID()
		if err != nil {
			return err
		}
		req.ID = id
	} else if !IsUUID(req.ID) {
		return ErrInvalidRequest
	}

	if req.RequiredApprovals < 0 || req.RequiredApprovals > 2 {
		return ErrInvalidApprovalCount
	}
	// A policy denial is persisted for audit even when the counts that caused
	// the denial would otherwise be invalid for an issuable request.
	if !req.PolicyDenied && !req.EntitlementApproved && req.SingleDeviceMode && req.RequiredApprovals != 1 {
		return ErrSingleDeviceMode
	}
	if err := ValidatePrincipals(req.Principals); err != nil {
		return err
	}
	if err := ValidateAudit(req.Audit); err != nil {
		return err
	}

	req.CertificatePurpose = NormalizePurpose(req.CertificatePurpose)
	effective := req.RequestedTTLSeconds
	if effective == 0 && req.CertificatePurpose == PurposeStandard {
		effective = int(s.cfg.DefaultTTL / time.Second)
	}
	switch req.CertificatePurpose {
	case PurposeStandard:
		if effective < int(ttl.StandardMin/time.Second) {
			return ErrTTLOutOfPolicy
		}
		max := s.cfg.MaxTTL
		if max > ttl.StandardMax {
			max = ttl.StandardMax
		}
		if effective > int(max/time.Second) {
			effective = int(max / time.Second)
		}
	case PurposeBreakGlassCache:
		if !validBreakGlassEntitlement(req.BreakGlassEntitlementID) {
			return ErrInvalidRequest
		}
		if len(req.Principals) > 1 {
			return ErrInvalidPrincipal
		}
		if effective < int(ttl.BreakGlassMin/time.Second) {
			return ErrTTLOutOfPolicy
		}
		max := s.cfg.BreakGlassMaxTTL
		if max > ttl.BreakGlassMax {
			max = ttl.BreakGlassMax
		}
		if effective > int(max/time.Second) {
			effective = int(max / time.Second)
		}
	default:
		return ErrInvalidRequest
	}
	// A policy TTL cap is tighter than the process-level maximum and is applied
	// after it, never widening the contract limit.
	if req.PolicyTTLCapSeconds > 0 && effective > req.PolicyTTLCapSeconds {
		effective = req.PolicyTTLCapSeconds
	}
	req.EffectiveTTLSeconds = effective

	req.CreatedAt = now
	req.UpdatedAt = now
	req.ExpiresAt = now.Add(s.cfg.ApprovalWindow)
	req.Status = StatusPending
	req.Revision = 0
	if req.PolicyDenied {
		req.Status = StatusDenied
		req.Revision = 1
	} else if req.EntitlementApproved {
		// BREAK_GLASS_CACHE entitlement authorization replaces per-issuance
		// human approval/LocalGrant and moves directly to APPROVED rev 1.
		if req.CertificatePurpose != PurposeBreakGlassCache || req.RequiredApprovals != 0 {
			return ErrInvalidRequest
		}
		req.Status = StatusApproved
		req.Revision = 1
	} else if req.RequiredApprovals == 0 {
		// Zero approvals are an auto-sign candidate only. Until S5 verifies a
		// LocalGrant assertion and sets AutoSignAuthorized, fail closed instead
		// of issuing without any human approval.
		if !req.AutoSignAuthorized {
			return ErrAutoSignNotAuthorized
		}
		// Authorized auto-sign: the request moves directly to APPROVED, but
		// signing still happens later through MarkIssued.
		req.Status = StatusApproved
		req.Revision = 1
	}
	if !req.PolicyDenied && !req.EntitlementApproved && req.SingleDeviceMode {
		req.PolicyReasons = AppendUnique(req.PolicyReasons, PolicyReasonSingleDeviceException)
	}
	return nil
}

func (s *Service) buildEmitEvent(ctx context.Context, req *Request, eventType audit.EventType, at time.Time, actor Actor, extra map[string]any) (audit.Event, error) {
	eventID, err := s.newID()
	if err != nil {
		return audit.Event{}, err
	}
	payload := map[string]any{
		"RequestID":           req.ID,
		"EventType":           eventType,
		"Status":              req.Status,
		"Revision":            req.Revision,
		"Subject_UUID":        req.Audit.SubjectUUID,
		"Subject_Account":     req.Audit.SubjectAccount,
		"Subject_Type":        req.Audit.SubjectType,
		"Initiator_UUID":      req.Audit.InitiatorUUID,
		"Initiator_Hostname":  req.Audit.InitiatorHostname,
		"Initiator_IP":        req.Audit.InitiatorIP,
		"Initiator_Platform":  req.Audit.InitiatorPlatform,
		"Initiator_Account":   req.Audit.InitiatorAccount,
		"Target_UUID":         req.Audit.TargetUUID,
		"Target_Hostname":     req.Audit.TargetHostname,
		"Target_IP":           req.Audit.TargetIP,
		"ConnectionMode":      req.Audit.ConnectionMode,
		"App_Context":         req.Audit.AppContext,
		"App_Context_Source":  req.Audit.AppContextSource,
		"Principals":          req.Principals,
		"TTL_Seconds":         req.EffectiveTTLSeconds,
		"Certificate_Purpose": req.CertificatePurpose,
		"Request_Origin":      originFor(eventType),
		"EventTime":           at,
		// Declared values are preserved verbatim; observed/effective values are
		// server facts produced by the API IP resolver.
		"Declared_Initiator_IP": req.Audit.InitiatorIP,
	}
	if eventType == audit.EventTypeCertificateIssued {
		issuedFields, err := certificateIssuedAuditFields(req)
		if err != nil {
			return audit.Event{}, err
		}
		for key, value := range issuedFields {
			payload[key] = value
		}
	}
	// ApprovedAt records the accepted decision/event time. It is deliberately
	// absent from APPROVAL_ROUTING_DENIED: a routing rejection is not an
	// approval decision and the contract forbids the field there.
	if eventType == audit.EventTypeApprovalGranted || eventType == audit.EventTypeApprovalDenied {
		payload["ApprovedAt"] = at
		// Decision_Reason is the contract projection of the internal decision
		// reason (human approve/deny or the CA's AUTO_SIGN_AUTHORIZED). An
		// empty reason is omitted, and APPROVAL_ROUTING_DENIED never reaches
		// this branch because routing rejection is not an accepted decision.
		if reason, _ := extra["reason"].(string); reason != "" {
			payload["Decision_Reason"] = reason
		}
	}
	if req.Audit.SubjectOwnerUUID != "" {
		payload["Subject_Owner_UUID"] = req.Audit.SubjectOwnerUUID
	}
	if req.Audit.TransportHopUUID != "" {
		payload["TransportHop_UUID"] = req.Audit.TransportHopUUID
	}
	if req.Audit.TransportHopHostname != "" {
		payload["TransportHop_Hostname"] = req.Audit.TransportHopHostname
	}
	if req.Audit.TransportHopIP != "" {
		payload["TransportHop_IP"] = req.Audit.TransportHopIP
		payload["Declared_TransportHop_IP"] = req.Audit.TransportHopIP
	}
	if req.Audit.TransportHopSessionID != "" {
		payload["TransportHop_Session_ID"] = req.Audit.TransportHopSessionID
	}
	if req.Audit.ObservedSourceIP != "" {
		payload["Observed_Source_IP"] = req.Audit.ObservedSourceIP
	}
	if req.Audit.EffectivePublicIP != "" {
		payload["Effective_Public_IP"] = req.Audit.EffectivePublicIP
	}
	if req.Audit.IPResolution != "" {
		payload["IP_Resolution"] = req.Audit.IPResolution
	}
	if req.Audit.DeclaredIPClass != "" {
		payload["Declared_IP_Class"] = req.Audit.DeclaredIPClass
	}
	if req.Audit.ObservedIPClass != "" {
		payload["Observed_IP_Class"] = req.Audit.ObservedIPClass
	}
	if actor.SubjectUUID != "" {
		payload["Approver_UUID"] = actor.SubjectUUID
	}
	if actor.Account != "" {
		payload["Approver_Account"] = actor.Account
	}
	if actor.DeviceUUID != "" {
		payload["Approver_Device_UUID"] = actor.DeviceUUID
	}
	if actor.AuthMethod != "" {
		payload["Approval_Method"] = actor.AuthMethod
	}
	if _, ok := payload["Approver_Device_UUID"]; !ok && req.Audit.ApproverDeviceUUID != "" {
		payload["Approver_Device_UUID"] = req.Audit.ApproverDeviceUUID
	}
	// Human approval trust evidence. Record the boolean for every human
	// approval actor, including the policy-gated path where no assertion was
	// presented: omitting it would look the same as a verified assertion to an
	// audit consumer. LOCAL_GRANT auto-sign and rejected-grant events are
	// machine outcomes and must omit these human-only fields per contract
	// v1.4.0.
	if actor.SubjectUUID != "" && actor.AuthMethod != AuthMethodLocalGrant && req.LocalGrantFailure == "" {
		payload["Approval_Assertion_Verified"] = actor.AssertionVerified
		if !actor.AuthenticatedAt.IsZero() {
			payload["Approval_Authenticated_At"] = actor.AuthenticatedAt.UTC()
		}
	}
	if req.PolicyID != "" {
		payload["Policy_ID"] = req.PolicyID
	}
	if req.PolicyDecision != "" {
		payload["Policy_Decision"] = req.PolicyDecision
	}
	if len(req.PolicyReasons) > 0 {
		payload["Policy_Reasons"] = req.PolicyReasons
	}
	// LocalGrant audit evidence is projected only onto the two events the
	// contract v1.4.0 conditions describe: Auto_Sign=true + VERIFIED on the
	// APPROVAL_GRANTED auto-sign, and REJECTED:<REASON> on ISSUANCE_FAILED.
	// Earlier events (REQUEST_RECEIVED) and later CERTIFICATE_ISSUED events
	// omit grant metadata so no event can violate the conditional rules.
	switch {
	case eventType == audit.EventTypeApprovalGranted && req.AutoSignAuthorized &&
		req.LocalGrantVerified && req.LocalGrantID != "" && actor.AuthMethod == AuthMethodLocalGrant:
		payload["Grant_ID"] = req.LocalGrantID
		payload["Grant_Type"] = "LOCAL_GRANT"
		payload["Local_Grant_Status"] = "VERIFIED"
		payload["Auto_Sign"] = true
		payload["Remembered_Authorization"] = true
	case eventType == audit.EventTypeIssuanceFailed && req.LocalGrantFailure != "" && req.LocalGrantID != "":
		payload["Grant_ID"] = req.LocalGrantID
		payload["Grant_Type"] = "LOCAL_GRANT"
		payload["Local_Grant_Status"] = "REJECTED:" + req.LocalGrantFailure
	}
	for k, v := range extra {
		payload[k] = v
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return audit.Event{}, err
	}
	return audit.Event{
		EventID:       eventID,
		SchemaVersion: audit.SchemaVersion,
		RequestID:     req.ID,
		EventType:     eventType,
		EventTime:     at,
		RecordedAt:    s.clock().UTC(),
		Payload:       encoded,
	}, nil
}

func (s *Service) emit(ctx context.Context, repo Repository, req *Request, eventType audit.EventType, at time.Time, actor Actor, extra map[string]any) error {
	event, err := s.buildEmitEvent(ctx, req, eventType, at, actor, extra)
	if err != nil {
		return err
	}
	return repo.AppendAudit(ctx, event)
}

// certificateIssuedAuditFields flattens the stored contract IssuedCertificate
// (req.Certificate) into the fields the frozen audit-event schema requires for
// CERTIFICATE_ISSUED. Certificate_Purpose only overrides the request purpose
// when the stored document actually carries one, so an older or partial
// certificate document cannot blank the enum.
//
// PENDING rows persisted before T46 may have no stored fingerprint. The
// fingerprint is then derived from the stored public key so issuance still
// projects a schema-valid event. If the key is missing or unparseable the
// issuance fails closed: emitting a CERTIFICATE_ISSUED event without the
// contract-required fingerprint would poison the S7 forwarder.
func certificateIssuedAuditFields(req *Request) (map[string]any, error) {
	fields := make(map[string]any, 8)

	var cert struct {
		Serial             string    `json:"serial"`
		KeyID              string    `json:"key_id"`
		CAKeyID            string    `json:"ca_key_id"`
		ValidAfter         time.Time `json:"valid_after"`
		ValidBefore        time.Time `json:"valid_before"`
		CertificatePurpose string    `json:"certificate_purpose"`
	}
	if len(req.Certificate) > 0 && json.Unmarshal(req.Certificate, &cert) == nil {
		if cert.Serial != "" {
			fields["Certificate_Serial"] = cert.Serial
		}
		if cert.KeyID != "" {
			fields["Certificate_Key_ID"] = cert.KeyID
		}
		if cert.CAKeyID != "" {
			fields["CA_Key_ID"] = cert.CAKeyID
		}
		if !cert.ValidAfter.IsZero() {
			fields["Certificate_Valid_After"] = cert.ValidAfter.UTC().Format(time.RFC3339Nano)
		}
		if !cert.ValidBefore.IsZero() {
			fields["Certificate_Valid_Before"] = cert.ValidBefore.UTC().Format(time.RFC3339Nano)
		}
		if cert.CertificatePurpose != "" {
			fields["Certificate_Purpose"] = cert.CertificatePurpose
		}
	}
	if algorithm := requestPublicKeyAlgorithm(req.PublicKey); algorithm != "" {
		fields["PublicKey_Algorithm"] = algorithm
	}
	// This is the requested user key fingerprint, never the certificate
	// fingerprint: consumers correlate the approval to the key the client will
	// present, not to the signed certificate blob.
	fingerprint := req.PublicKeyFingerprintSHA256
	if fingerprint == "" {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(req.PublicKey)))
		if err != nil {
			return nil, fmt.Errorf("certificate issued audit: request %s has no public key fingerprint and its stored public key cannot be parsed: %w", req.ID, err)
		}
		fingerprint = ssh.FingerprintSHA256(key)
	}
	fields["PublicKey_Fingerprint_SHA256"] = fingerprint
	return fields, nil
}

func requestPublicKeyAlgorithm(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func originFor(eventType audit.EventType) string {
	switch eventType {
	case audit.EventTypeApprovalGranted, audit.EventTypeApprovalDenied, audit.EventTypeApprovalRoutingDenied:
		return "WINDOWS_APPROVAL"
	case audit.EventTypeRequestReceived:
		return "CLI"
	default:
		return "SYSTEM"
	}
}
