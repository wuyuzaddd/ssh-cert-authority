package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// statusPollInterval is how long the status long-poll waits between reloads.
const statusPollInterval = 250 * time.Millisecond

func handleGetCertificate(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	var (
		device             *domain.Device
		req                *domain.Request
		deferredRequestErr error
	)
	requestID := r.PathValue("request_id")
	fastCombined := false
	if loader, ok := opts.Devices.(DeviceRequestAuthenticator); ok && domain.IsUUID(requestID) {
		token, fingerprint, ok := requireBearerMTLS(w, r, opts, "a device token is required")
		if !ok {
			return
		}
		var err error
		device, req, err = loader.AuthenticateDeviceWithRequest(r.Context(), token, fingerprint, requestID)
		if err != nil {
			if device == nil {
				// Authentication/device failures keep priority over request and
				// wait_seconds validation, exactly like requireDevice.
				writeDomainProblem(w, r, err, problemDevice)
				return
			}
			// The device authenticated but the combined request lookup failed
			// (missing/expired request, etc). Preserve the original ordering:
			// wait_seconds validation and path validation precede request lookup
			// errors, so defer this until after parseWaitSeconds.
			deferredRequestErr = err
		}
		fastCombined = true
	}
	if !fastCombined {
		var ok bool
		device, ok = requireDevice(w, r, opts)
		if !ok {
			return
		}
		requestID, ok = requestIDFromPath(w, r)
		if !ok {
			return
		}
	}
	waitSeconds, ok := parseWaitSeconds(w, r)
	if !ok {
		return
	}
	if deferredRequestErr != nil {
		writeDomainProblem(w, r, deferredRequestErr, problemCertificate)
		return
	}
	if !fastCombined {
		var loaded bool
		req, loaded = loadRequest(w, r, opts, requestID)
		if !loaded {
			return
		}
	}
	if !requestVisibleToDevice(req, device.UUID) {
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "request does not belong to the authenticated device")
		return
	}

	deadline := opts.now().Add(time.Duration(waitSeconds) * time.Second)
	for {
		if req.Status != domain.StatusPending && req.Status != domain.StatusApproved {
			break
		}
		if waitSeconds == 0 || !opts.now().Before(deadline) {
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-opts.after(statusPollInterval):
		}
		next, err := opts.Requests.GetRequest(r.Context(), req.ID)
		if err != nil {
			writeDomainProblem(w, r, err, problemCertificate)
			return
		}
		req = next
	}

	status, err := statusFromDomain(req, opts.pollAfter())
	if err != nil {
		if opts.Logger != nil {
			opts.Logger.Error("map certificate status", "request_id", req.ID, "error", err)
		}
		writeProblem(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
		return
	}
	if ifNoneMatch(r, etag(req.Revision)) {
		w.Header().Set("ETag", etag(req.Revision))
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag(req.Revision))
	writeJSON(w, http.StatusOK, status)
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
