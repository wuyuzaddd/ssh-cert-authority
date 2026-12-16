package api

import (
	"net/http"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// requireBearerMTLS is the shared transport preamble for device and approver
// authentication: a bearer token is mandatory and, when mTLS is configured, a
// verified peer certificate must be present. Callers supply the token-specific
// message so a device caller and an approver caller still see distinct errors.
func requireBearerMTLS(w http.ResponseWriter, r *http.Request, opts CertificateOptions, missingTokenMessage string) (token, fingerprint string, ok bool) {
	token, ok = bearerToken(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", missingTokenMessage)
		return "", "", false
	}
	fingerprint, hasCert := peerFingerprint(r)
	if opts.RequirePeerCert && !hasCert {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "mTLS client certificate is required")
		return "", "", false
	}
	return token, fingerprint, true
}

func requireDevice(w http.ResponseWriter, r *http.Request, opts CertificateOptions) (*domain.Device, bool) {
	if opts.Devices == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device authentication is not configured")
		return nil, false
	}
	token, fingerprint, ok := requireBearerMTLS(w, r, opts, "a device token is required")
	if !ok {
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
	token, fingerprint, ok := requireBearerMTLS(w, r, opts, "an approver token is required")
	if !ok {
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
	// The token fingerprint binds to the presented certificate, and the
	// registered device's mTLS fingerprint must also match the same peer. This
	// prevents a token for one GUI device from authenticating with another
	// device's certificate even if both are live. Empty or corrupt stored
	// fingerprints fail closed whenever a peer fingerprint is in play or mTLS
	// is required. The non-mTLS check is skipped only for legacy HTTP-only test
	// doubles that neither require nor present a peer certificate.
	if opts.RequirePeerCert || fingerprint != "" || device.MTLSFingerprintSHA256 != "" {
		if err := domain.ValidateDeviceMTLSFingerprint(device, fingerprint); err != nil {
			writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "approver token mTLS binding does not match the registered device")
			return nil, ApproverPrincipal{}, false
		}
	}
	return device, principal, true
}
