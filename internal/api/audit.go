package api

import (
	"context"
	"errors"
	"io"
	"net/http"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// AuditService ingests a parsed, device-signed audit batch. The HTTP layer does
// transport authentication and schema parsing; the service verifies the device
// signature and appends accepted events to the hash chain.
type AuditService interface {
	IngestBatch(ctx context.Context, device *domain.Device, batch *audit.ParsedBatch) (*domain.AuditIngestResult, error)
}

// AuditOptions wires the S7 audit ingestion endpoint. Devices authenticates the
// deviceToken and, when RequirePeerCert is set, the mTLS peer certificate.
type AuditOptions struct {
	Service         AuditService
	Devices         DeviceService
	RequirePeerCert bool
}

// registerAuditRoutes owns the S7 audit ingestion route. When no service is
// configured the route keeps the contract-shaped 501 stub.
func registerAuditRoutes(mux *http.ServeMux, opts AuditOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	if opts.Service == nil || opts.Devices == nil {
		registerStub(mux, http.MethodPost, "/v1/audit/events")
		return
	}
	mux.HandleFunc("POST /v1/audit/events", func(w http.ResponseWriter, r *http.Request) {
		handleAuditEvents(w, r, opts, logger)
	})
}

func handleAuditEvents(w http.ResponseWriter, r *http.Request, opts AuditOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	device, ok := requireAuditDevice(w, r, opts)
	if !ok {
		return
	}
	if _, ok := requireIdempotencyKey(w, r); !ok {
		return
	}

	body, ok := readAuditBody(w, r)
	if !ok {
		return
	}
	batch, err := audit.ParseBatch(body)
	if err != nil {
		if errors.Is(err, audit.ErrAuditBatchTooLarge) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "VALIDATION_FAILED",
				"audit batch must contain at most 500 events")
			return
		}
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}

	result, err := opts.Service.IngestBatch(r.Context(), device, batch)
	if err != nil {
		writeAuditProblem(w, r, err)
		return
	}
	if logger != nil {
		logger.Debug("audit batch accepted", "batch_id", result.Receipt.BatchID,
			"device_uuid", device.UUID, "accepted", result.Receipt.Accepted,
			"duplicates", result.Receipt.Duplicates, "replayed", result.Replayed)
	}
	writeJSON(w, http.StatusAccepted, auditReceipt(result.Receipt))
}

func requireAuditDevice(w http.ResponseWriter, r *http.Request, opts AuditOptions) (*domain.Device, bool) {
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
		case errors.Is(err, domain.ErrDeviceRevoked), errors.Is(err, domain.ErrForbidden),
			errors.Is(err, domain.ErrDeviceMismatch), errors.Is(err, domain.ErrDeviceNotApprovalCapable):
			writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "device is not allowed to upload audit events")
		default:
			writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "device token is invalid or revoked")
		}
		return nil, false
	}
	return device, true
}

// readAuditBody bounds the whole batch before parsing so an oversized body is a
// 413 even when it cannot be decoded. It intentionally does not reuse
// decodeBody's 64 KiB device limit: a legal 500-event batch is larger.
func readAuditBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	limited := http.MaxBytesReader(w, r.Body, audit.MaxAuditBatchBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "VALIDATION_FAILED",
				"audit batch exceeds the request body limit")
			return nil, false
		}
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "request body is unreadable")
		return nil, false
	}
	if len(body) == 0 {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "request body is required")
		return nil, false
	}
	return body, true
}

func writeAuditProblem(w http.ResponseWriter, r *http.Request, err error) {
	if writeCancellationProblem(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, domain.ErrAuditBatchConflict):
		// OpenAPI /v1/audit/events documents 400/401/403/413/422/429/503 and
		// no 409, so an idempotency conflict is a 422 like every other
		// semantic failure on this endpoint.
		writeProblem(w, r, http.StatusUnprocessableEntity, "IDEMPOTENCY_CONFLICT",
			"batch_id was already stored with different canonical bytes")
	case errors.Is(err, domain.ErrAuditEventConflict):
		writeProblem(w, r, http.StatusUnprocessableEntity, "IDEMPOTENCY_CONFLICT",
			"an event_id in this batch was repeated or already stored")
	case errors.Is(err, domain.ErrAuditBatchHashMismatch):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED",
			"batch_hash does not match the canonical batch bytes")
	case errors.Is(err, domain.ErrAuditBatchSignatureInvalid):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED",
			"batch signature does not verify against the authenticated device key")
	case errors.Is(err, domain.ErrAuditBatchKeyMismatch):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED",
			"signature.key_id does not match the authenticated device")
	case errors.Is(err, domain.ErrAuditBatchDeviceMismatch):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED",
			"batch.device_uuid does not match the authenticated device")
	case errors.Is(err, domain.ErrAuditBatchInvalid):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
	case errors.Is(err, domain.ErrDeviceRevoked):
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "device token is invalid or revoked")
	case errors.Is(err, domain.ErrStorageUnavailable):
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "storage service unavailable")
	case errors.Is(err, domain.ErrAuditExportFailed):
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "audit storage is unavailable")
	default:
		writeProblem(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
	}
}

func auditReceipt(receipt domain.AuditBatchReceipt) contract.AuditBatchReceipt {
	out := contract.AuditBatchReceipt{
		BatchID:    contract.UUID(receipt.BatchID),
		Accepted:   receipt.Accepted,
		Duplicates: receipt.Duplicates,
		Rejected:   make([]contract.RejectedAuditEvent, 0, len(receipt.Rejected)),
	}
	for _, rejection := range receipt.Rejected {
		out.Rejected = append(out.Rejected, contract.RejectedAuditEvent{
			EventID: contract.UUID(rejection.EventID),
			Code:    rejection.Code,
			Message: rejection.Message,
		})
	}
	return out
}
