package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// BreakGlassService is the S12 entitlement management subset used by HTTP.
type BreakGlassService interface {
	Create(ctx context.Context, in domain.BreakGlassEntitlementInput, actor, idempotencyKey, requestHash string) (*domain.BreakGlassEntitlement, bool, error)
	GetEntitlement(ctx context.Context, entitlementID string) (*domain.BreakGlassEntitlement, error)
	Revoke(ctx context.Context, entitlementID, reason, actor, idempotencyKey, requestHash string) (*domain.BreakGlassEntitlementRevocationResponse, bool, error)
}

// BreakGlassOptions wires the S12 BreakGlass entitlement management routes.
// It is optional so older constructors keep working with contract stubs.
type BreakGlassOptions struct {
	Service         BreakGlassService
	Devices         DeviceService
	Admin           AdminAuth
	RequirePeerCert bool
	Clock           Clock
}

func (o BreakGlassOptions) refreshStatus(e *domain.BreakGlassEntitlement) {
	if o.Clock != nil && e != nil {
		domain.RefreshBreakGlassEntitlementStatus(e, o.Clock.Now().UTC())
	}
}

func registerBreakGlassRoutes(mux *http.ServeMux, opts BreakGlassOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	if opts.Service == nil {
		registerStub(mux, http.MethodPost, "/v1/break-glass/entitlements")
		registerStub(mux, http.MethodGet, "/v1/break-glass/entitlements/{entitlement_id}")
		registerStub(mux, http.MethodPost, "/v1/break-glass/entitlements/{entitlement_id}/revoke")
		return
	}
	mux.HandleFunc("POST /v1/break-glass/entitlements", func(w http.ResponseWriter, r *http.Request) {
		handleCreateBreakGlassEntitlement(w, r, opts, logger)
	})
	mux.HandleFunc("GET /v1/break-glass/entitlements/{entitlement_id}", func(w http.ResponseWriter, r *http.Request) {
		handleGetBreakGlassEntitlement(w, r, opts, logger)
	})
	mux.HandleFunc("POST /v1/break-glass/entitlements/{entitlement_id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		handleRevokeBreakGlassEntitlement(w, r, opts, logger)
	})
}

func handleCreateBreakGlassEntitlement(w http.ResponseWriter, r *http.Request, opts BreakGlassOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	account, ok := authorizeBreakGlassAdmin(w, r, opts)
	if !ok {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var req contract.BreakGlassEntitlementCreateRequest
	body, ok := decodeBody(w, r, &req)
	if !ok {
		return
	}
	targets := make([]string, len(req.TargetUUIDs))
	for i, target := range req.TargetUUIDs {
		targets[i] = string(target)
	}
	ent, replayed, err := opts.Service.Create(r.Context(), domain.BreakGlassEntitlementInput{
		SubjectUUID: string(req.SubjectUUID),
		TargetUUIDs: targets,
		TTLSeconds:  req.TTLSeconds,
		NotBefore:   req.NotBefore,
		NotAfter:    req.NotAfter,
		ApprovedBy:  req.ApprovedBy,
		Reason:      req.Reason,
	}, account, idempotencyKey, hashRequest(body))
	if err != nil {
		writeBreakGlassProblem(w, r, err)
		return
	}
	if logger != nil {
		logger.Debug("break glass entitlement created", "entitlement_id", ent.EntitlementID, "replayed", replayed)
	}
	opts.refreshStatus(ent)
	w.Header().Set("Location", "/v1/break-glass/entitlements/"+ent.EntitlementID)
	writeJSON(w, http.StatusCreated, breakGlassEntitlementToContract(ent))
}

func handleGetBreakGlassEntitlement(w http.ResponseWriter, r *http.Request, opts BreakGlassOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	deviceSubject, isAdmin, ok := authorizeBreakGlassRead(w, r, opts)
	if !ok {
		return
	}
	ent, err := opts.Service.GetEntitlement(r.Context(), r.PathValue("entitlement_id"))
	if err != nil {
		writeBreakGlassProblem(w, r, err)
		return
	}
	if !isAdmin && !strings.EqualFold(deviceSubject, ent.SubjectUUID) {
		// Do not leak whether an entitlement exists to a non-matching device.
		writeProblem(w, r, http.StatusNotFound, "BREAK_GLASS_ENTITLEMENT_NOT_FOUND", "break glass entitlement not found")
		return
	}
	if logger != nil {
		logger.Debug("break glass entitlement read", "entitlement_id", ent.EntitlementID, "admin", isAdmin)
	}
	opts.refreshStatus(ent)
	writeJSON(w, http.StatusOK, breakGlassEntitlementToContract(ent))
}

func handleRevokeBreakGlassEntitlement(w http.ResponseWriter, r *http.Request, opts BreakGlassOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	account, ok := authorizeBreakGlassAdmin(w, r, opts)
	if !ok {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var req contract.BreakGlassEntitlementRevokeRequest
	body, ok := decodeBody(w, r, &req)
	if !ok {
		return
	}
	entitlementID := r.PathValue("entitlement_id")
	result, replayed, err := opts.Service.Revoke(r.Context(), entitlementID, req.Reason, account, idempotencyKey, hashRequest(body))
	if err != nil {
		writeBreakGlassProblem(w, r, err)
		return
	}
	if logger != nil {
		logger.Debug("break glass entitlement revoked", "entitlement_id", result.Entitlement.EntitlementID,
			"revoked_cache_certificates", result.RevokedCacheCertificates, "replayed", replayed)
	}
	opts.refreshStatus(&result.Entitlement)
	writeJSON(w, http.StatusOK, contract.BreakGlassEntitlementRevocationResponse{
		Entitlement:              breakGlassEntitlementToContract(&result.Entitlement),
		RevokedCacheCertificates: result.RevokedCacheCertificates,
	})
}

func authorizeBreakGlassAdmin(w http.ResponseWriter, r *http.Request, opts BreakGlassOptions) (string, bool) {
	if opts.Admin == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "admin authentication is not configured")
		return "", false
	}
	if opts.RequirePeerCert && (r.TLS == nil || len(r.TLS.PeerCertificates) == 0) {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "break glass entitlement management requires mTLS")
		return "", false
	}
	token, ok := bearerToken(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "an admin token is required")
		return "", false
	}
	account, err := opts.Admin(token)
	if err != nil {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "invalid admin token")
		return "", false
	}
	return account, true
}

// authorizeBreakGlassRead accepts an admin token for any entitlement or a
// device token bound to the device's registered Subject (checked by caller).
func authorizeBreakGlassRead(w http.ResponseWriter, r *http.Request, opts BreakGlassOptions) (deviceSubject string, isAdmin bool, ok bool) {
	fingerprint, hasCert := peerFingerprint(r)
	if opts.RequirePeerCert && !hasCert {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "break glass entitlement read requires mTLS")
		return "", false, false
	}
	token, hasToken := bearerToken(r)
	if !hasToken {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "a device or admin token is required")
		return "", false, false
	}
	if opts.Admin != nil {
		if _, err := opts.Admin(token); err == nil {
			return "", true, true
		}
	}
	if opts.Devices == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device authentication is not configured")
		return "", false, false
	}
	device, err := opts.Devices.AuthenticateDevice(r.Context(), token, fingerprint)
	if err != nil {
		if writeCancellationProblem(w, r, err) {
			return "", false, false
		}
		switch {
		case errors.Is(err, domain.ErrDeviceTokenInvalid), errors.Is(err, domain.ErrDeviceNotFound):
			writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "device token is invalid or revoked")
		case errors.Is(err, domain.ErrDeviceRevoked), errors.Is(err, domain.ErrDeviceMismatch), errors.Is(err, domain.ErrForbidden):
			writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "device is not allowed to perform this action")
		default:
			writeDomainProblem(w, r, err, problemDevice)
		}
		return "", false, false
	}
	return device.SubjectUUID, false, true
}

func writeBreakGlassProblem(w http.ResponseWriter, r *http.Request, err error) {
	if writeCancellationProblem(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, domain.ErrStorageUnavailable):
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "storage service unavailable")
	case errors.Is(err, domain.ErrBreakGlassEntitlementNotFound):
		writeProblem(w, r, http.StatusNotFound, "BREAK_GLASS_ENTITLEMENT_NOT_FOUND", "break glass entitlement not found")
	case errors.Is(err, domain.ErrBreakGlassEntitlementAlreadyRevoked):
		writeProblem(w, r, http.StatusConflict, "BREAK_GLASS_ENTITLEMENT_ALREADY_REVOKED", "break glass entitlement is already revoked")
	case errors.Is(err, domain.ErrIdempotencyConflict):
		writeProblem(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "Idempotency-Key was reused with a different request")
	case errors.Is(err, domain.ErrBreakGlassValidation), errors.Is(err, domain.ErrInvalidRequest):
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
	default:
		writeProblem(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
	}
}

func breakGlassEntitlementToContract(in *domain.BreakGlassEntitlement) contract.BreakGlassEntitlement {
	targets := make([]contract.UUID, len(in.TargetUUIDs))
	for i, target := range in.TargetUUIDs {
		targets[i] = contract.UUID(target)
	}
	return contract.BreakGlassEntitlement{
		EntitlementID:    contract.EntitlementID(in.EntitlementID),
		SubjectUUID:      contract.UUID(in.SubjectUUID),
		TargetUUIDs:      targets,
		TTLSeconds:       in.TTLSeconds,
		NotBefore:        in.NotBefore,
		NotAfter:         in.NotAfter,
		ApprovedBy:       in.ApprovedBy,
		Reason:           in.Reason,
		Status:           contract.BreakGlassEntitlementStatus(in.Status),
		CreatedAt:        in.CreatedAt,
		RevokedAt:        in.RevokedAt,
		RevocationReason: in.RevocationReason,
	}
}
