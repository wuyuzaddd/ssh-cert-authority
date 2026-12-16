package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// TrustService is the S6 subset used by the bundle/KRL HTTP handlers. Keeping
// it as an interface lets the routes be tested without a database.
type TrustService interface {
	GetBundle(ctx context.Context) (*domain.Bundle, error)
	GetKRL(ctx context.Context) (*domain.KRLVersion, error)
}

// TrustOptions wires the S6 trust endpoints. Devices authenticates the
// deviceToken and (when RequirePeerCert is set) the mTLS peer certificate.
type TrustOptions struct {
	Service         TrustService
	Devices         DeviceService
	RequirePeerCert bool
}

// registerTrustRoutes owns the S6 trust/KRL routes. When no trust service is
// configured both routes keep the contract-shaped 501 stub.
func registerTrustRoutes(mux *http.ServeMux, opts TrustOptions) {
	if opts.Service == nil {
		registerStub(mux, http.MethodGet, "/v1/ca/public-keys")
		registerStub(mux, http.MethodGet, "/v1/revocations/krl")
		return
	}
	mux.HandleFunc("GET /v1/ca/public-keys", func(w http.ResponseWriter, r *http.Request) {
		handleGetCAPublicKeys(w, r, opts)
	})
	mux.HandleFunc("GET /v1/revocations/krl", func(w http.ResponseWriter, r *http.Request) {
		handleGetRevocationList(w, r, opts)
	})
}

func handleGetCAPublicKeys(w http.ResponseWriter, r *http.Request, opts TrustOptions) {
	if _, ok := requireTrustDevice(w, r, opts); !ok {
		return
	}
	bundle, err := opts.Service.GetBundle(r.Context())
	if err != nil {
		writeTrustProblem(w, r, err)
		return
	}
	w.Header().Set("ETag", bundle.ETag)
	if ifNoneMatch(r, bundle.ETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bundle.Payload)
}

func handleGetRevocationList(w http.ResponseWriter, r *http.Request, opts TrustOptions) {
	if _, ok := requireTrustDevice(w, r, opts); !ok {
		return
	}
	krl, err := opts.Service.GetKRL(r.Context())
	if err != nil {
		writeTrustProblem(w, r, err)
		return
	}
	w.Header().Set("ETag", krl.ETag)
	w.Header().Set("X-KRL-Version", strconv.FormatInt(krl.Version, 10))
	w.Header().Set("X-KRL-Generated-At", krl.GeneratedAt.UTC().Format(time.RFC3339))
	if ifNoneMatch(r, krl.ETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(krl.KRL)
}

func requireTrustDevice(w http.ResponseWriter, r *http.Request, opts TrustOptions) (*domain.Device, bool) {
	if opts.Devices == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device authentication is not configured")
		return nil, false
	}
	token, fingerprint, ok := requireBearerMTLS(w, r, CertificateOptions{
		RequirePeerCert: opts.RequirePeerCert,
	}, "a device token is required")
	if !ok {
		return nil, false
	}
	device, err := opts.Devices.AuthenticateDevice(r.Context(), token, fingerprint)
	if err != nil {
		if writeCancellationProblem(w, r, err) {
			return nil, false
		}
		switch {
		case errors.Is(err, domain.ErrStorageUnavailable):
			writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "storage service unavailable")
		case errors.Is(err, domain.ErrDeviceMismatch), errors.Is(err, domain.ErrForbidden),
			errors.Is(err, domain.ErrDeviceNotApprovalCapable):
			writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "device is not allowed to read CA trust data")
		default:
			writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "device token is invalid or revoked")
		}
		return nil, false
	}
	return device, true
}

func writeTrustProblem(w http.ResponseWriter, r *http.Request, err error) {
	if writeCancellationProblem(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, domain.ErrStorageUnavailable):
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "storage service unavailable")
	case errors.Is(err, domain.ErrNoActiveCAKey):
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "trust bundle requires at least one ACTIVE CA key")
	case errors.Is(err, domain.ErrTooManyCAKeys):
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "trust bundle exceeds the contract's 16-key limit")
	case errors.Is(err, domain.ErrKRLInvalidRevocation):
		writeProblem(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "KRL generation failed")
	default:
		writeProblem(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
	}
}
