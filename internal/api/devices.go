package api

import (
	"context"
	"net/http"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// DeviceService is the S2 subset of the domain device service used by HTTP.
// Keeping it as an interface lets handlers be tested without a database.
type DeviceService interface {
	Enroll(ctx context.Context, in domain.EnrollInput, enrollmentToken, idempotencyKey, requestHash string) (*domain.EnrollResult, bool, error)
	Revoke(ctx context.Context, deviceUUID string, in domain.RevokeInput, idempotencyKey, requestHash string) (*domain.RevokeResult, bool, error)
	AuthenticateDevice(ctx context.Context, token, mtlsFingerprint string) (*domain.Device, error)
	GetSubject(ctx context.Context, subjectUUID string) (*domain.Subject, error)
	GetDevice(ctx context.Context, deviceUUID string) (*domain.Device, error)
	AuthorizeApprover(ctx context.Context, deviceUUID string) (*domain.Device, error)
	RecordApprovalActivity(ctx context.Context, deviceUUID string) error
}

// DeviceLifecycleService is the v1.4.0 device status / lifecycle event read
// surface. It is optional on DeviceService so older S2/S5 test doubles keep
// compiling; production *domain.DeviceService implements it.
type DeviceLifecycleService interface {
	GetDeviceStatus(ctx context.Context, deviceUUID string) (*domain.DeviceStatus, error)
	ListDeviceEvents(ctx context.Context, deviceUUID string, after *domain.DeviceEventCursor, limit int) ([]domain.DeviceEvent, error)
}

// AdminAuth verifies an adminToken and returns the administrator account for
// audit. It must return a non-nil error when the token is invalid.
type AdminAuth func(token string) (account string, err error)

// DeviceOptions wires the S2 handlers into the router.
type DeviceOptions struct {
	Service DeviceService
	Admin   AdminAuth
	// RequirePeerCert rejects device management calls that did not arrive over
	// mTLS. It is enabled when the service is configured with TLS.
	RequirePeerCert bool
	// Clock is the injectable time source for device responses such as
	// server_time. Nil means the real clock.
	Clock Clock
}

func (o DeviceOptions) now() time.Time {
	if o.Clock != nil {
		return o.Clock.Now().UTC()
	}
	return systemClock{}.Now().UTC()
}

// registerDeviceRoutes mounts the S2 device and v1.4.0 lifecycle endpoints.
// The route owner decides between the real handler and the contract stub, so
// the central server does not need to filter device paths.
func registerDeviceRoutes(mux *http.ServeMux, opts DeviceOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	if opts.Service == nil {
		registerStub(mux, http.MethodPost, "/v1/devices/enroll")
		registerStub(mux, http.MethodPost, "/v1/devices/{device_uuid}/revoke")
		registerStub(mux, http.MethodGet, "/v1/devices/{device_uuid}")
		registerStub(mux, http.MethodGet, "/v1/devices/{device_uuid}/events")
		return
	}
	mux.HandleFunc("POST /v1/devices/enroll", func(w http.ResponseWriter, r *http.Request) {
		handleEnroll(w, r, opts, logger)
	})
	mux.HandleFunc("POST /v1/devices/{device_uuid}/revoke", func(w http.ResponseWriter, r *http.Request) {
		handleRevoke(w, r, opts, logger)
	})
	mux.HandleFunc("GET /v1/devices/{device_uuid}", func(w http.ResponseWriter, r *http.Request) {
		handleGetDeviceStatus(w, r, opts, logger)
	})
	mux.HandleFunc("GET /v1/devices/{device_uuid}/events", func(w http.ResponseWriter, r *http.Request) {
		handleListDeviceEvents(w, r, opts, logger)
	})
}

func handleEnroll(w http.ResponseWriter, r *http.Request, opts DeviceOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	token, ok := bearerToken(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "a one-time enrollment token is required")
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	var req contract.DeviceEnrollmentRequest
	body, ok := decodeBody(w, r, &req)
	if !ok {
		return
	}

	result, replayed, err := opts.Service.Enroll(r.Context(), domain.EnrollInput{
		DeviceUUID:     string(req.DeviceUUID),
		Hostname:       req.Hostname,
		Platform:       domain.Platform(req.Platform),
		ClientType:     domain.ClientType(req.ClientType),
		SubjectUUID:    string(req.SubjectUUID),
		SubjectAccount: req.SubjectAccount,
		CSRPEM:         []byte(req.CSRPEM),
		OSVersion:      req.OSVersion,
	}, token, idempotencyKey, hashRequest(body, []byte(token)))
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return
	}
	if logger != nil {
		logger.Debug("device enrolment accepted", "device_uuid", result.DeviceUUID, "replayed", replayed)
	}

	writeJSON(w, http.StatusCreated, contract.DeviceEnrollmentResponse{
		DeviceUUID:         contract.UUID(result.DeviceUUID),
		ClientType:         contract.ClientType(result.ClientType),
		ApprovalCapable:    result.ApprovalCapable,
		MTLSCertificatePEM: result.MTLSCertificatePEM,
		MTLSCAChainPEM:     result.MTLSCAChainPEM,
		DeviceToken:        result.DeviceToken,
		TokenExpiresAt:     result.TokenExpiresAt,
		RegisteredAt:       result.RegisteredAt,
	})
}

func handleRevoke(w http.ResponseWriter, r *http.Request, opts DeviceOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	if opts.Admin == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "admin authentication is not configured")
		return
	}
	if opts.RequirePeerCert && (r.TLS == nil || len(r.TLS.PeerCertificates) == 0) {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "device revocation requires mTLS")
		return
	}
	token, ok := bearerToken(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "an admin token is required")
		return
	}
	account, err := opts.Admin(token)
	if err != nil {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "invalid admin token")
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	var req contract.DeviceRevocationRequest
	body, ok := decodeBody(w, r, &req)
	if !ok {
		return
	}
	deviceUUID := r.PathValue("device_uuid")

	result, replayed, err := opts.Service.Revoke(r.Context(), deviceUUID, domain.RevokeInput{
		Reason:                   req.Reason,
		RevokeCertificates:       req.RevokeCertificates,
		RevokeApprovalCapability: req.RevokeApprovalCapability,
		ClearBreakGlassCache:     req.ClearBreakGlassCache,
		Actor:                    account,
	}, idempotencyKey, hashRequest(body, []byte(deviceUUID)))
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return
	}
	if logger != nil {
		logger.Debug("device revocation accepted", "device_uuid", result.DeviceUUID, "replayed", replayed)
	}

	writeJSON(w, http.StatusAccepted, contract.DeviceRevocationResponse{
		DeviceUUID:          contract.UUID(result.DeviceUUID),
		RevokedAt:           result.RevokedAt,
		ApprovalCapable:     false,
		CertificatesRevoked: result.CertificatesRevoked,
		KRLVersionPending:   result.KRLVersionPending,
	})
}
