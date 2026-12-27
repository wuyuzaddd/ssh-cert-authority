package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

func handleListPendingApprovals(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, _, ok := requireApprover(w, r, opts)
	if !ok {
		return
	}
	query, ok := parsePendingListRequest(w, r)
	if !ok {
		return
	}
	now := opts.now()
	items, next, err := scanPendingCandidates(r.Context(), opts, device, query, now)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	writePendingApprovalList(w, items, next, now, opts.pollAfter())
}

// pendingListRequest is the parsed cursor and filter set for one inbox page.
type pendingListRequest struct {
	limit        int
	after        *domain.RequestCursor
	targetFilter string
	appFilter    string
	modeFilter   string
	riskFilter   string
}

// parsePendingListRequest validates the cursor, limit and request filters.
func parsePendingListRequest(w http.ResponseWriter, r *http.Request) (pendingListRequest, bool) {
	limit, ok := parseLimit(w, r)
	if !ok {
		return pendingListRequest{}, false
	}
	after, err := decodeCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "cursor is invalid")
		return pendingListRequest{}, false
	}
	query := pendingListRequest{
		limit:        limit,
		after:        after,
		targetFilter: strings.TrimSpace(r.URL.Query().Get("target_uuid")),
		appFilter:    strings.TrimSpace(r.URL.Query().Get("app_context")),
		modeFilter:   strings.TrimSpace(r.URL.Query().Get("connection_mode")),
		riskFilter:   strings.TrimSpace(r.URL.Query().Get("risk_level")),
	}
	if query.targetFilter != "" && !domain.IsUUID(query.targetFilter) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "target_uuid must be a canonical UUID")
		return pendingListRequest{}, false
	}
	if query.modeFilter != "" && query.modeFilter != string(domain.ConnectionModeDirect) && query.modeFilter != string(domain.ConnectionModeViaTransportHop) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "connection_mode is invalid")
		return pendingListRequest{}, false
	}
	return query, true
}

// writePendingApprovalList is the single response writer for both inbox return
// paths: a page filled to limit and full candidate exhaustion.
func writePendingApprovalList(w http.ResponseWriter, items []contract.PendingApproval, next *string, now time.Time, pollAfter int) {
	writeJSON(w, http.StatusOK, contract.PendingApprovalList{
		Items:            items,
		NextCursor:       next,
		ServerTime:       now,
		PollAfterSeconds: pollAfter,
	})
}

// listPendingCandidates returns one raw candidate page. Eligibility is not a
// store predicate: it depends on approval rows, the fallback clock and the
// primary-route snapshot, and the same decision also gates a decision POST.
// Duplicating approvalRoutingDenial in both memory and Postgres SQL would let
// the two stores drift, so the handler scans raw candidates and advances the
// cursor by raw position instead of by filtered items.
func listPendingCandidates(ctx context.Context, requests RequestService, device *domain.Device, after *domain.RequestCursor, pageSize int) ([]*domain.Request, error) {
	if routed, ok := requests.(RoutedPendingApprovalLister); ok {
		return routed.ListPendingRequestsForApprover(ctx, device.SubjectUUID, device.UUID, after, pageSize)
	}
	return requests.ListPendingRequests(ctx, device.SubjectUUID, after, pageSize)
}

// loadPendingApprovals loads approval rows for one raw candidate page. It uses
// the optional batch capability when available so a page costs one lookup
// instead of one per candidate, and otherwise falls back to ListApprovals.
func loadPendingApprovals(ctx context.Context, requests RequestService, candidates []*domain.Request) (map[string][]domain.Approval, error) {
	if batch, ok := requests.(PendingApprovalBatchLoader); ok {
		requestIDs := make([]string, len(candidates))
		for i, req := range candidates {
			requestIDs[i] = req.ID
		}
		return batch.ListApprovalsForRequests(ctx, requestIDs)
	}
	out := make(map[string][]domain.Approval, len(candidates))
	for _, req := range candidates {
		approvals, err := requests.ListApprovals(ctx, req.ID)
		if err != nil {
			return nil, err
		}
		out[req.ID] = approvals
	}
	return out, nil
}

// pendingEligible applies the eligibility pipeline for one raw candidate:
// request filters first, then the shared routing decision, then the
// already-approved-by-this-Subject check.
func pendingEligible(req *domain.Request, device *domain.Device, approvals []domain.Approval, query pendingListRequest, risk contract.RiskAssessment, now time.Time, fallback time.Duration) bool {
	if !pendingCandidateMatchesFilters(req, query, risk.Level) {
		return false
	}
	if !canApproveRequest(req, device, approvals, now, fallback, req.ApproverFallbackEnabled) {
		return false
	}
	return !alreadyApprovedBy(approvals, device.SubjectUUID)
}

// scanPendingCandidates walks raw candidate pages until it has limit eligible
// items or exhausts the candidate set. The cursor advances by raw candidate
// position so a page of ineligible or already-approved rows cannot end the
// inbox early.
func scanPendingCandidates(ctx context.Context, opts CertificateOptions, device *domain.Device, query pendingListRequest, now time.Time) ([]contract.PendingApproval, *string, error) {
	fallback := opts.fallback()
	pageSize := query.limit + 1
	cursor := query.after
	items := make([]contract.PendingApproval, 0, query.limit)

	for {
		var (
			candidates         []*domain.Request
			approvalsByRequest map[string][]domain.Approval
			err                error
		)
		if pageLoader, ok := opts.Requests.(PendingApprovalPageLoader); ok {
			candidates, approvalsByRequest, err = pageLoader.ListPendingRequestsForApproverWithApprovals(ctx, device.SubjectUUID, device.UUID, cursor, pageSize)
		} else {
			candidates, err = listPendingCandidates(ctx, opts.Requests, device, cursor, pageSize)
			if err == nil {
				approvalsByRequest, err = loadPendingApprovals(ctx, opts.Requests, candidates)
			}
		}
		if err != nil {
			return nil, nil, err
		}
		if len(candidates) == 0 {
			break
		}

		for i, req := range candidates {
			// The risk assessment feeds both the risk filter and the projected
			// item, so it is computed once per candidate.
			risk := pendingRiskAssessment(req)
			if !pendingEligible(req, device, approvalsByRequest[req.ID], query, risk, now, fallback) {
				continue
			}
			items = append(items, pendingFromDomainWithRisk(req, fallback, risk))
			if len(items) < query.limit {
				continue
			}
			next, err := pendingNextCursor(ctx, opts.Requests, device, candidates, i)
			if err != nil {
				return nil, nil, err
			}
			return items, next, nil
		}

		if len(candidates) < pageSize {
			break
		}
		last := candidates[len(candidates)-1]
		cursor = &domain.RequestCursor{CreatedAt: last.CreatedAt, RequestID: last.ID}
	}
	return items, nil, nil
}

// pendingNextCursor computes the cursor after the last consumed candidate. When
// the page filled inside a batch, the cursor points at that raw position. At a
// batch boundary it probes once for a following candidate so a full raw page
// does not report exhaustion prematurely.
func pendingNextCursor(ctx context.Context, requests RequestService, device *domain.Device, candidates []*domain.Request, index int) (*string, error) {
	consumed := candidates[index]
	position := domain.RequestCursor{CreatedAt: consumed.CreatedAt, RequestID: consumed.ID}
	if index+1 < len(candidates) {
		encoded := encodeCursor(position)
		return &encoded, nil
	}
	more, err := listPendingCandidates(ctx, requests, device, &position, 1)
	if err != nil {
		return nil, err
	}
	if len(more) == 0 {
		return nil, nil
	}
	encoded := encodeCursor(position)
	return &encoded, nil
}

// pendingCandidateMatchesFilters applies the request filters that define the
// raw candidate set before eligibility and alreadyApprovedBy filtering.
func pendingCandidateMatchesFilters(req *domain.Request, query pendingListRequest, riskLevel contract.RiskLevel) bool {
	if query.targetFilter != "" && req.Audit.TargetUUID != query.targetFilter {
		return false
	}
	if query.appFilter != "" && req.Audit.AppContext != query.appFilter {
		return false
	}
	if query.modeFilter != "" && string(req.Audit.ConnectionMode) != query.modeFilter {
		return false
	}
	if query.riskFilter != "" && string(riskLevel) != query.riskFilter {
		return false
	}
	return true
}

func handleGetPendingApproval(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, _, ok := requireApprover(w, r, opts)
	if !ok {
		return
	}
	req, ok := loadApprovableRequest(w, r, opts, device)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, pendingFromDomain(req, opts.fallback()))
}

func requestIDFromPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	requestID := r.PathValue("request_id")
	if !domain.IsUUID(requestID) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "request_id must be a canonical UUID")
		return "", false
	}
	return requestID, true
}

func loadRequest(w http.ResponseWriter, r *http.Request, opts CertificateOptions, requestID string) (*domain.Request, bool) {
	req, err := opts.Requests.GetRequest(r.Context(), requestID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return nil, false
	}
	return req, true
}

func loadRequestFromPath(w http.ResponseWriter, r *http.Request, opts CertificateOptions) (*domain.Request, bool) {
	requestID, ok := requestIDFromPath(w, r)
	if !ok {
		return nil, false
	}
	return loadRequest(w, r, opts, requestID)
}

// loadApprovableRequest loads a pending request for a log-only routing check.
// GET single-request detail uses this path: it explains the denial in the
// service log but does not write an audit event.
func loadApprovableRequest(w http.ResponseWriter, r *http.Request, opts CertificateOptions, device *domain.Device) (*domain.Request, bool) {
	return loadApprovableRequestWithDenial(w, r, opts, device, nil)
}

// loadApprovableRequestWithDenial applies the shared routing check. A non-nil
// denialActor marks a decide-time attempt: the rejection also writes one
// APPROVAL_ROUTING_DENIED audit event through the optional recorder. A nil
// actor keeps the single-detail/list behavior (log-only or silent).
func loadApprovableRequestWithDenial(w http.ResponseWriter, r *http.Request, opts CertificateOptions, device *domain.Device, denialActor *domain.Actor) (*domain.Request, bool) {
	req, _, ok := loadApprovableRequestWithApprovals(w, r, opts, device, denialActor)
	return req, ok
}

func loadApprovableRequestWithApprovals(w http.ResponseWriter, r *http.Request, opts CertificateOptions, device *domain.Device, denialActor *domain.Actor) (*domain.Request, []domain.Approval, bool) {
	req, ok := loadRequestFromPath(w, r, opts)
	if !ok {
		return nil, nil, false
	}
	if req.Status != domain.StatusPending {
		writeProblem(w, r, http.StatusConflict, "APPROVAL_ALREADY_DECIDED", "request is no longer pending")
		return nil, nil, false
	}
	approvals, err := opts.Requests.ListApprovals(r.Context(), req.ID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return nil, nil, false
	}
	if denial := approvalRoutingDenial(req, device, approvals, opts.now(), opts.fallback(), req.ApproverFallbackEnabled); !denial.Allowed() {
		// The structured log keeps the human-readable detail for every
		// single-request path. The stable code matches the reason create
		// persists and never carries prose.
		if opts.Logger != nil {
			opts.Logger.Warn("approval routing denied",
				"request_id", req.ID,
				"approver_subject_uuid", device.SubjectUUID,
				"approver_device_uuid", device.UUID,
				"reason_code", policy.ReasonApproverRoutingDenied,
				"reason", denial.DenialReason)
		}
		if denialActor != nil {
			recordRoutingDenial(r.Context(), opts, req.ID, *denialActor)
		}
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", denial.DenialReason)
		return nil, nil, false
	}
	return req, approvals, true
}

// recordRoutingDenial writes the decide-time audit event through the optional
// recorder. Failure is explicit: the 403 still stands and the request stays
// PENDING, while the logger records the outbox error so the gap is observable.
func recordRoutingDenial(ctx context.Context, opts CertificateOptions, requestID string, actor domain.Actor) {
	recorder, ok := opts.Requests.(RoutingDenialRecorder)
	if !ok {
		return
	}
	if err := recorder.RecordRoutingDenial(ctx, requestID, actor, policy.ReasonApproverRoutingDenied); err != nil && opts.Logger != nil {
		opts.Logger.Error("record routing denial audit event",
			"request_id", requestID,
			"approver_subject_uuid", actor.SubjectUUID,
			"approver_device_uuid", actor.DeviceUUID,
			"reason_code", policy.ReasonApproverRoutingDenied,
			"error", err)
	}
}

func parseLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return 50, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > 100 {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "limit must be between 1 and 100")
		return 0, false
	}
	return value, true
}
