package api

import (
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

	limit, ok := parseLimit(w, r)
	if !ok {
		return
	}
	after, err := decodeCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "cursor is invalid")
		return
	}
	targetFilter := strings.TrimSpace(r.URL.Query().Get("target_uuid"))
	appFilter := strings.TrimSpace(r.URL.Query().Get("app_context"))
	modeFilter := strings.TrimSpace(r.URL.Query().Get("connection_mode"))
	riskFilter := strings.TrimSpace(r.URL.Query().Get("risk_level"))
	if targetFilter != "" && !domain.IsUUID(targetFilter) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "target_uuid must be a canonical UUID")
		return
	}
	if modeFilter != "" && modeFilter != string(domain.ConnectionModeDirect) && modeFilter != string(domain.ConnectionModeViaTransportHop) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "connection_mode is invalid")
		return
	}

	// Eligibility cannot be pushed into the store query: it depends on the
	// approval rows, the policy fallback clock and the request's primary-route
	// snapshot, while the same decision also gates a decision POST. Duplicating
	// approvalRoutingDenial in both memory and Postgres SQL would let the two
	// stores drift. Instead scan raw candidates page by page and advance the
	// cursor by scanned candidate position (not by filtered items), so a page
	// of ineligible or already-approved rows cannot end the inbox early.
	listPending := func(after *domain.RequestCursor, pageSize int) ([]*domain.Request, error) {
		if routed, ok := opts.Requests.(RoutedPendingApprovalLister); ok {
			return routed.ListPendingRequestsForApprover(r.Context(), device.SubjectUUID, device.UUID, after, pageSize)
		}
		return opts.Requests.ListPendingRequests(r.Context(), device.SubjectUUID, after, pageSize)
	}

	now := opts.now()
	pageSize := limit + 1
	cursor := after
	items := make([]contract.PendingApproval, 0, limit)
	var next *string

	for {
		candidates, err := listPending(cursor, pageSize)
		if err != nil {
			writeDomainProblem(w, r, err, problemCertificate)
			return
		}
		if len(candidates) == 0 {
			break
		}

		for i, req := range candidates {
			position := domain.RequestCursor{CreatedAt: req.CreatedAt, RequestID: req.ID}
			if !pendingCandidateMatchesFilters(req, targetFilter, appFilter, modeFilter, riskFilter, opts.fallback()) {
				continue
			}
			approvals, err := opts.Requests.ListApprovals(r.Context(), req.ID)
			if err != nil {
				writeDomainProblem(w, r, err, problemCertificate)
				return
			}
			if !canApproveRequest(req, device, approvals, now, opts.fallback(), req.ApproverFallbackEnabled) {
				continue
			}
			if alreadyApprovedBy(approvals, device.SubjectUUID) {
				continue
			}
			items = append(items, pendingFromDomain(req, opts.fallback()))
			if len(items) < limit {
				continue
			}

			// The page is full. If this batch already contains a following raw
			// candidate, the cursor points at the last item we consumed. At the
			// batch boundary, probe once so a full raw page does not report
			// exhaustion prematurely.
			if i+1 < len(candidates) {
				encoded := encodeCursor(position)
				next = &encoded
			} else if more, probeErr := listPending(&position, 1); probeErr != nil {
				writeDomainProblem(w, r, probeErr, problemCertificate)
				return
			} else if len(more) > 0 {
				encoded := encodeCursor(position)
				next = &encoded
			}
			writeJSON(w, http.StatusOK, contract.PendingApprovalList{
				Items:            items,
				NextCursor:       next,
				ServerTime:       now,
				PollAfterSeconds: opts.pollAfter(),
			})
			return
		}

		if len(candidates) < pageSize {
			break
		}
		last := candidates[len(candidates)-1]
		cursor = &domain.RequestCursor{CreatedAt: last.CreatedAt, RequestID: last.ID}
	}

	writeJSON(w, http.StatusOK, contract.PendingApprovalList{
		Items:            items,
		NextCursor:       next,
		ServerTime:       now,
		PollAfterSeconds: opts.pollAfter(),
	})
}

// pendingCandidateMatchesFilters applies the request filters that define the
// raw candidate set before eligibility and alreadyApprovedBy filtering.
func pendingCandidateMatchesFilters(req *domain.Request, targetFilter, appFilter, modeFilter, riskFilter string, fallback time.Duration) bool {
	if targetFilter != "" && req.Audit.TargetUUID != targetFilter {
		return false
	}
	if appFilter != "" && req.Audit.AppContext != appFilter {
		return false
	}
	if modeFilter != "" && string(req.Audit.ConnectionMode) != modeFilter {
		return false
	}
	if riskFilter != "" && string(pendingFromDomain(req, fallback).Risk.Level) != riskFilter {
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

func loadApprovableRequest(w http.ResponseWriter, r *http.Request, opts CertificateOptions, device *domain.Device) (*domain.Request, bool) {
	req, ok := loadRequestFromPath(w, r, opts)
	if !ok {
		return nil, false
	}
	if req.Status != domain.StatusPending {
		writeProblem(w, r, http.StatusConflict, "APPROVAL_ALREADY_DECIDED", "request is no longer pending")
		return nil, false
	}
	approvals, err := opts.Requests.ListApprovals(r.Context(), req.ID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return nil, false
	}
	if reason, ok := approvalRoutingDenial(req, device, approvals, opts.now(), opts.fallback(), req.ApproverFallbackEnabled); !ok {
		// There is no contract audit event for a routing rejection (the frozen
		// enum only carries decisions). Record the authenticated approver
		// Subject/device, a stable reason code and the human-readable detail in
		// the service log so the denial is reconstructable without inventing a
		// non-contract event type. The code matches the reason create persists.
		if opts.Logger != nil {
			opts.Logger.Warn("approval routing denied",
				"request_id", req.ID,
				"approver_subject_uuid", device.SubjectUUID,
				"approver_device_uuid", device.UUID,
				"reason_code", policy.ReasonApproverRoutingDenied,
				"reason", reason)
		}
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", reason)
		return nil, false
	}
	return req, true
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
