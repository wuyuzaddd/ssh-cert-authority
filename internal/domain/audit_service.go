package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// AuditService ingests device-signed audit batches. Verification happens before
// the transaction, so an invalid signature never writes an audit_batches row;
// acceptance of individual events and the batch receipt commit atomically with
// the hash-chain appends.
type AuditService struct {
	repo Repository
	now  func() time.Time
}

// NewAuditService builds the S7 batch ingestion service.
func NewAuditService(repo Repository) *AuditService {
	return &AuditService{repo: repo, now: func() time.Time { return time.Now().UTC() }}
}

// WithClock replaces the time source for tests.
func (s *AuditService) WithClock(now func() time.Time) *AuditService {
	s.now = now
	return s
}

// IngestBatch verifies a parsed batch against the authenticated device and
// stores accepted events. The second return value is true when this is a replay
// of a previously stored batch; its original receipt is returned unchanged.
func (s *AuditService) IngestBatch(ctx context.Context, device *Device, batch *audit.ParsedBatch) (*AuditIngestResult, error) {
	if device == nil || device.Revoked() {
		return nil, ErrDeviceRevoked
	}
	if batch == nil {
		return nil, ErrAuditBatchInvalid
	}
	if batch.DeviceUUID != device.UUID {
		return nil, ErrAuditBatchDeviceMismatch
	}
	if batch.Signature.KeyID != device.UUID {
		return nil, ErrAuditBatchKeyMismatch
	}
	if err := audit.VerifyBatchSignature(device.SigningPublicKeyPEM, batch); err != nil {
		if strings.Contains(err.Error(), "batch_hash") {
			return nil, fmt.Errorf("%w: %v", ErrAuditBatchHashMismatch, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrAuditBatchSignatureInvalid, err)
	}

	var result AuditIngestResult
	err := s.repo.WithTx(ctx, func(repo Repository) error {
		if err := repo.LockIdempotency(ctx, "audit_batch", batch.BatchID); err != nil {
			return err
		}
		existing, err := repo.GetAuditBatch(ctx, batch.BatchID)
		if err == nil {
			if existing.BatchHash != batch.BatchHash {
				return ErrAuditBatchConflict
			}
			receipt, err := decodeAuditReceipt(existing.Receipt)
			if err != nil {
				return fmt.Errorf("decode stored audit batch receipt: %w", err)
			}
			result = AuditIngestResult{Receipt: receipt, Replayed: true}
			return nil
		}
		if !errors.Is(err, ErrAuditBatchNotFound) && !errors.Is(err, ErrNotFound) {
			return err
		}

		signature, err := json.Marshal(batch.Signature)
		if err != nil {
			return fmt.Errorf("encode audit batch signature: %w", err)
		}
		record := &AuditBatch{
			BatchID:        batch.BatchID,
			DeviceUUID:     batch.DeviceUUID,
			BatchHash:      batch.BatchHash,
			CanonicalBytes: batch.CanonicalBytes,
			Signature:      signature,
			Receipt:        []byte(`{}`),
			ReceivedAt:     s.now().UTC(),
		}
		if err := repo.CreateAuditBatch(ctx, record); err != nil {
			return err
		}

		receipt := AuditBatchReceipt{BatchID: batch.BatchID, Rejected: []AuditRejection{}}
		for _, event := range batch.Events {
			existingEvent, existingBatch, err := repo.GetAuditEvent(ctx, event.EventID)
			switch {
			case err == nil:
				sameDevice := existingBatch != nil && existingBatch.DeviceUUID == device.UUID
				if sameDevice && audit.EventPayloadEqual(existingEvent.Payload, event.Payload) {
					receipt.Duplicates++
				} else {
					receipt.Rejected = append(receipt.Rejected, AuditRejection{
						EventID: event.EventID,
						Code:    "DUPLICATE",
						Message: "event_id was already stored with a different payload or device",
					})
				}
				continue
			case !errors.Is(err, ErrNotFound):
				return err
			}

			// The hot row may already have been purged after its WORM export.
			// The tombstone keeps the dedup identity, so a retry is still a
			// duplicate (or a conflict) instead of a second chain record.
			tombstone, err := repo.GetAuditEventTombstone(ctx, event.EventID)
			switch {
			case err == nil:
				contentHash, hashErr := audit.PayloadContentHash(event.Payload)
				sameDevice := tombstone.DeviceUUID != "" && tombstone.DeviceUUID == device.UUID
				if hashErr == nil && sameDevice && tombstone.ContentHash == contentHash {
					receipt.Duplicates++
				} else {
					receipt.Rejected = append(receipt.Rejected, AuditRejection{
						EventID: event.EventID,
						Code:    "DUPLICATE",
						Message: "event_id was already purged to WORM with a different payload or device",
					})
				}
				continue
			case !errors.Is(err, ErrNotFound):
				return err
			}

			if err := repo.AppendAudit(ctx, audit.Event{
				EventID:       event.EventID,
				SchemaVersion: audit.SchemaVersion,
				RequestID:     event.RequestID,
				EventType:     event.EventType,
				EventTime:     event.EventTime,
				RecordedAt:    event.RecordedAt,
				Payload:       event.Payload,
				BatchID:       batch.BatchID,
				Source:        "DEVICE",
			}); err != nil {
				return err
			}
			receipt.Accepted++
		}

		encoded, err := json.Marshal(receipt)
		if err != nil {
			return fmt.Errorf("encode audit batch receipt: %w", err)
		}
		if err := repo.UpdateAuditBatchReceipt(ctx, batch.BatchID, encoded); err != nil {
			return err
		}
		result = AuditIngestResult{Receipt: receipt}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func decodeAuditReceipt(raw []byte) (AuditBatchReceipt, error) {
	if len(raw) == 0 {
		return AuditBatchReceipt{}, nil
	}
	var receipt AuditBatchReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return AuditBatchReceipt{}, err
	}
	if receipt.Rejected == nil {
		receipt.Rejected = []AuditRejection{}
	}
	return receipt, nil
}
