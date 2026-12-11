package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func handleGetCertificate(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, ok := requireDevice(w, r, opts)
	if !ok {
		return
	}
	requestID := r.PathValue("request_id")
	if !domain.IsUUID(requestID) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "request_id must be a canonical UUID")
		return
	}
	waitSeconds, ok := parseWaitSeconds(w, r)
	if !ok {
		return
	}

	req, err := opts.Requests.GetRequest(r.Context(), requestID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	if !requestVisibleToDevice(req, device.UUID) {
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "request does not belong to the authenticated device")
		return
	}

	deadline := time.Now().Add(time.Duration(waitSeconds) * time.Second)
	for {
		if req.Status != domain.StatusPending && req.Status != domain.StatusApproved {
			break
		}
		if waitSeconds == 0 || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
		next, err := opts.Requests.GetRequest(r.Context(), requestID)
		if err != nil {
			writeDomainProblem(w, r, err, problemCertificate)
			return
		}
		req = next
	}

	if ifNoneMatch(r, etag(req.Revision)) {
		w.Header().Set("ETag", etag(req.Revision))
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag(req.Revision))
	writeJSON(w, http.StatusOK, statusFromDomain(req, opts.pollAfter()))
}

func parseWaitSeconds(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("wait_seconds")
	if raw == "" {
		return 0, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 || value > 25 {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "wait_seconds must be between 0 and 25")
		return 0, false
	}
	return value, true
}

func requestVisibleToDevice(req *domain.Request, deviceUUID string) bool {
	// TransportHop_UUID is a declaration, not an authenticated identity, so it
	// does not grant status visibility.
	return req.Audit.InitiatorUUID == deviceUUID || req.Audit.ApproverDeviceUUID == deviceUUID
}
