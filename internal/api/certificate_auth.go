package api

import (
	"net/http"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func requireDevice(w http.ResponseWriter, r *http.Request, opts CertificateOptions) (*domain.Device, bool) {
	if opts.Devices == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device authentication is not configured")
		return nil, false
	}
	token, ok := bearerToken(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "a device token is required")
		return nil, false
	}
	fingerprint, hasCert := peerFingerprint(r)
	if opts.RequirePeerCert && !hasCert {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "mTLS client certificate is required")
		return nil, false
	}
	device, err := opts.Devices.AuthenticateDevice(r.Context(), token, fingerprint)
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return nil, false
	}
	return device, true
}

func requireApprover(w http.ResponseWriter, r *http.Request, opts CertificateOptions) (*domain.Device, ApproverPrincipal, bool) {
	if opts.Devices == nil || opts.ApproverAuth == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "approver authentication is not configured")
		return nil, ApproverPrincipal{}, false
	}
	token, ok := bearerToken(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "an approver token is required")
		return nil, ApproverPrincipal{}, false
	}
	fingerprint, hasCert := peerFingerprint(r)
	if opts.RequirePeerCert && !hasCert {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "mTLS client certificate is required")
		return nil, ApproverPrincipal{}, false
	}
	principal, err := opts.ApproverAuth(token, fingerprint)
	if err != nil {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "approver token is invalid")
		return nil, ApproverPrincipal{}, false
	}
	if principal.Account == "" || principal.DeviceUUID == "" || principal.AuthMethod == "" {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "approver token did not identify an account, device and authentication method")
		return nil, ApproverPrincipal{}, false
	}
	device, err := opts.Devices.AuthorizeApprover(r.Context(), principal.DeviceUUID)
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return nil, ApproverPrincipal{}, false
	}
	return device, principal, true
}
