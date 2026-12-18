package domain

import (
	"bytes"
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
	if !audit.SameUUIDValue(batch.DeviceUUID, device.UUID) {
		return nil, ErrAuditBatchDeviceMismatch
	}
	if !audit.SameUUIDValue(batch.Signature.KeyID, device.UUID) {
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
		// audit_batches.batch_id is a uuid column. Serialize on the UUID value so
		// uppercase/lowercase spellings of one batch never take two locks.
		var (
			existing *AuditBatch
			err      error
		)
		if combined, ok := repo.(interface {
			LockAndGetAuditBatch(context.Context, string) (*AuditBatch, error)
		}); ok {
			existing, err = combined.LockAndGetAuditBatch(ctx, batch.BatchID)
		} else {
			if err = repo.LockIdempotency(ctx, "audit_batch", audit.UUIDValueKey(batch.BatchID)); err == nil {
				existing, err = repo.GetAuditBatch(ctx, batch.BatchID)
			}
		}
		if err == nil {
			// Only an exact canonical replay of the stored batch is 202. The
			// wire body may use a different timestamp offset or property order;
			// the canonical bytes are what the device signed, so they are the
			// replay identity.
			if !bytes.Equal(existing.CanonicalBytes, batch.CanonicalBytes) {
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

		// Classify every event before writing anything. Every event must appear
		// exactly once across the whole audit stream: a repeated event_id inside
		// this batch, or one already stored in a hot row or tombstone under any
		// batch, rejects the batch as a whole (ErrAuditEventConflict, HTTP 422).
		// The batch receipt and all events are written in this same transaction,
		// so a rejected batch leaves no audit_batches row and no event behind.
		plan, err := planBatchEvents(ctx, repo, batch)
		if err != nil {
			return err
		}

		acceptedEvents := make([]audit.Event, 0, len(plan.accepted))
		for _, event := range plan.accepted {
			acceptedEvents = append(acceptedEvents, audit.Event{
				EventID:            event.EventID,
				SchemaVersion:      audit.SchemaVersion,
				RequestID:          event.RequestID,
				EventType:          event.EventType,
				EventTime:          event.EventTime,
				RecordedAt:         event.RecordedAt,
				Payload:            event.Payload,
				BatchID:            batch.BatchID,
				Source:             "DEVICE",
				PreparedProjection: event.Prepared,
			})
		}
		receipt := AuditBatchReceipt{
			BatchID:    batch.BatchID,
			Accepted:   len(acceptedEvents),
			Duplicates: 0,
			Rejected:   plan.rejected,
		}
		if receipt.Rejected == nil {
			receipt.Rejected = []AuditRejection{}
		}
		encoded, err := json.Marshal(receipt)
		if err != nil {
			return fmt.Errorf("encode audit batch receipt: %w", err)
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
			Receipt:        encoded,
			ReceivedAt:     s.now().UTC(),
		}
		if err := repo.CreateAuditBatch(ctx, record); err != nil {
			return err
		}
		if bulk, ok := repo.(auditBatchAppendRepository); ok {
			// One chain-head lock/read/update and one bulk insert per batch.
			// The transaction still rolls back the whole batch on any error.
			if err := bulk.AppendAuditBatch(ctx, acceptedEvents); err != nil {
				return err
			}
		} else {
			for _, event := range acceptedEvents {
				if err := repo.AppendAudit(ctx, event); err != nil {
					return err
				}
			}
		}
		result = AuditIngestResult{Receipt: receipt}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// batchPlan is the classified form of a parsed batch: the events that still
// need appending and the per-event rejections recorded in the receipt. It is
// built before the audit_batches row is inserted so a conflict aborts the whole
// batch.
type batchPlan struct {
	accepted []audit.ParsedEvent
	rejected []AuditRejection
}

// auditEventLookupRepository is an optional bulk capability used by
// planBatchEvents. Returned maps are keyed by audit.UUIDValueKey. Repositories
// without it keep the per-event GetAuditEvent/GetAuditEventTombstone fallback.
type auditEventLookupRepository interface {
	FindExistingAuditEvents(ctx context.Context, eventIDs []string) (hot map[string]struct{}, tombstoned map[string]struct{}, err error)
}

// auditBatchAppendRepository is an optional bulk capability used by
// IngestBatch to append all accepted events in one chain-head critical section.
// Repositories without it keep the per-event AppendAudit fallback.
type auditBatchAppendRepository interface {
	AppendAuditBatch(ctx context.Context, events []audit.Event) error
}

// planBatchEvents resolves every event_id before any write. Event IDs are
// globally unique in the audit stream: a repeat inside this batch, or an
// event_id already present in a hot audit row or a purge tombstone under any
// batch, is a whole-batch conflict. Only an exact same batch_id canonical
// replay is accepted before this point.
//
// After the whole-batch conflict classification, BREAK_GLASS_ACTIVATION events
// must satisfy EventTime <= RecordedAt <= batch.sent_at. A timing violation
// rejects only that event in the receipt (VALIDATION_FAILED); it never rejects
// the whole batch and never reaches audit_events, the chain or the WORM outbox.
func planBatchEvents(ctx context.Context, repo Repository, batch *audit.ParsedBatch) (*batchPlan, error) {
	plan := &batchPlan{}
	seen := make(map[string]struct{}, len(batch.Events))
	lookupIDs := make([]string, 0, len(batch.Events))
	firstDuplicate := -1
	for i, event := range batch.Events {
		eventKey := audit.UUIDValueKey(event.EventID)
		if _, duplicate := seen[eventKey]; duplicate {
			// Preserve the old per-event precedence: conflicts on earlier
			// events are reported before an in-batch duplicate later in the
			// wire order. Events after the first duplicate are unreachable.
			firstDuplicate = i
			break
		}
		seen[eventKey] = struct{}{}
		lookupIDs = append(lookupIDs, event.EventID)
	}

	var hot, tombstoned map[string]struct{}
	bulkLookup := false
	if lookup, ok := repo.(auditEventLookupRepository); ok {
		var err error
		hot, tombstoned, err = lookup.FindExistingAuditEvents(ctx, lookupIDs)
		if err != nil {
			return nil, err
		}
		bulkLookup = true
	}

	for i, event := range batch.Events {
		if i == firstDuplicate {
			return nil, fmt.Errorf("%w: event_id %s appears more than once in the batch",
				ErrAuditEventConflict, event.EventID)
		}
		eventKey := audit.UUIDValueKey(event.EventID)
		if bulkLookup {
			if _, exists := hot[eventKey]; exists {
				return nil, fmt.Errorf("%w: event_id %s is already stored",
					ErrAuditEventConflict, event.EventID)
			}
			if _, exists := tombstoned[eventKey]; exists {
				return nil, fmt.Errorf("%w: event_id %s is already stored as a tombstone",
					ErrAuditEventConflict, event.EventID)
			}
			if message := activationTimeViolation(event, batch.SentAt); message != "" {
				plan.rejected = append(plan.rejected, AuditRejection{
					EventID: event.EventID,
					Code:    "VALIDATION_FAILED",
					Message: message,
				})
			} else {
				plan.accepted = append(plan.accepted, event)
			}
			continue
		}

		_, _, err := repo.GetAuditEvent(ctx, event.EventID)
		switch {
		case err == nil:
			return nil, fmt.Errorf("%w: event_id %s is already stored",
				ErrAuditEventConflict, event.EventID)
		case errors.Is(err, ErrNotFound):
			// The hot row may already have been purged after its WORM export.
			// The tombstone keeps the dedup identity, but T64 no longer treats a
			// cross-batch retry as idempotent: the batch conflicts.
			_, tombstoneErr := repo.GetAuditEventTombstone(ctx, event.EventID)
			switch {
			case tombstoneErr == nil:
				return nil, fmt.Errorf("%w: event_id %s is already stored as a tombstone",
					ErrAuditEventConflict, event.EventID)
			case errors.Is(tombstoneErr, ErrNotFound):
				if message := activationTimeViolation(event, batch.SentAt); message != "" {
					plan.rejected = append(plan.rejected, AuditRejection{
						EventID: event.EventID,
						Code:    "VALIDATION_FAILED",
						Message: message,
					})
				} else {
					plan.accepted = append(plan.accepted, event)
				}
			default:
				return nil, tombstoneErr
			}
		default:
			return nil, err
		}
	}
	return plan, nil
}

// activationTimeViolation enforces the v1.5.0 BreakGlass activation ordering
// rule. EventTime may be historical; only future EventTime/RecordedAt values
// are rejected. The message names every offending field and stays well under
// the contract's 512-rune receipt message limit.
func activationTimeViolation(event audit.ParsedEvent, sentAt time.Time) string {
	if event.EventType != audit.EventTypeBreakGlassActivation {
		return ""
	}
	var violations []string
	if event.EventTime.After(event.RecordedAt) {
		violations = append(violations, "EventTime must be <= RecordedAt")
	}
	if event.RecordedAt.After(sentAt) {
		violations = append(violations, "RecordedAt must be <= sent_at")
	}
	return strings.Join(violations, "; ")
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
