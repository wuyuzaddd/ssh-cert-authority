package api

import (
	"net/http"
	"strconv"
	"strings"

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

	var candidates []*domain.Request
	if routed, ok := opts.Requests.(RoutedPendingApprovalLister); ok {
		candidates, err = routed.ListPendingRequestsForApprover(r.Context(), device.SubjectUUID, device.UUID, after, limit+1)
	} else {
		candidates, err = opts.Requests.ListPendingRequests(r.Context(), device.SubjectUUID, after, limit+1)
	}
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	now := opts.now()
	items := make([]contract.PendingApproval, 0, len(candidates))
	for _, req := range candidates {
		approvals, err := opts.Requests.ListApprovals(r.Context(), req.ID)
		if err != nil {
			writeDomainProblem(w, r, err, problemCertificate)
			return
		}
		if !canApproveRequest(req, device, approvals, now, opts.fallback(), req.ApproverFallbackEnabled) {
			continue
		}
		if targetFilter != "" && req.Audit.TargetUUID != targetFilter {
			continue
		}
		if appFilter != "" && req.Audit.AppContext != appFilter {
			continue
		}
		if modeFilter != "" && string(req.Audit.ConnectionMode) != modeFilter {
			continue
		}
		if alreadyApprovedBy(approvals, device.SubjectUUID) {
			continue
		}
		item := pendingFromDomain(req, opts.fallback())
		if riskFilter != "" && string(item.Risk.Level) != riskFilter {
			continue
		}
		items = append(items, item)
	}

	var next *string
	if len(items) > limit {
		last := items[limit-1]
		items = items[:limit]
		cursor := encodeCursor(domain.RequestCursor{CreatedAt: last.CreatedAt, RequestID: string(last.RequestID)})
		next = &cursor
	}
	writeJSON(w, http.StatusOK, contract.PendingApprovalList{
		Items:            items,
		NextCursor:       next,
		ServerTime:       now,
		PollAfterSeconds: opts.pollAfter(),
	})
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
