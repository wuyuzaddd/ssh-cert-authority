package memory

import (
	"context"
	"sort"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func cloneAuditBatch(in *domain.AuditBatch) *domain.AuditBatch {
	if in == nil {
		return nil
	}
	out := *in
	out.CanonicalBytes = append([]byte(nil), in.CanonicalBytes...)
	out.Signature = append([]byte(nil), in.Signature...)
	out.Receipt = append([]byte(nil), in.Receipt...)
	return &out
}

func (s *Store) CreateAuditBatch(_ context.Context, batch *domain.AuditBatch) error {
	defer s.lock()()
	if _, ok := s.state.auditBatches[batch.BatchID]; ok {
		return domain.ErrAuditBatchConflict
	}
	s.state.auditBatches[batch.BatchID] = cloneAuditBatch(batch)
	return nil
}

func (s *Store) GetAuditBatch(_ context.Context, batchID string) (*domain.AuditBatch, error) {
	defer s.lock()()
	batch, ok := s.state.auditBatches[batchID]
	if !ok {
		return nil, domain.ErrAuditBatchNotFound
	}
	return cloneAuditBatch(batch), nil
}

func (s *Store) UpdateAuditBatchReceipt(_ context.Context, batchID string, receipt []byte) error {
	defer s.lock()()
	batch, ok := s.state.auditBatches[batchID]
	if !ok {
		return domain.ErrAuditBatchNotFound
	}
	batch.Receipt = append([]byte(nil), receipt...)
	return nil
}

func (s *Store) GetAuditEvent(_ context.Context, eventID string) (*audit.Event, *domain.AuditBatch, error) {
	defer s.lock()()
	for i := range s.state.events {
		event := s.state.events[i]
		if event.EventID != eventID {
			continue
		}
		event.Payload = append([]byte(nil), event.Payload...)
		if event.PublishedAt != nil {
			at := *event.PublishedAt
			event.PublishedAt = &at
		}
		if event.NextAttemptAt != nil {
			at := *event.NextAttemptAt
			event.NextAttemptAt = &at
		}
		var batch *domain.AuditBatch
		if event.BatchID != "" {
			batch = cloneAuditBatch(s.state.auditBatches[event.BatchID])
		}
		return &event, batch, nil
	}
	return nil, nil, domain.ErrNotFound
}

func (s *Store) ListPendingAuditExports(_ context.Context, now time.Time, limit int) ([]domain.AuditExportRecord, error) {
	defer s.lock()()
	var out []domain.AuditExportRecord
	for i := range s.state.events {
		event := s.state.events[i]
		if event.OutboxState != "" && event.OutboxState != "PENDING" && event.OutboxState != "FAILED" {
			continue
		}
		if event.OutboxState == "FAILED" {
			// FAILED rows are retryable; only retry once next_attempt_at passes.
		}
		if event.NextAttemptAt != nil && event.NextAttemptAt.After(now) {
			continue
		}
		event.Payload = append([]byte(nil), event.Payload...)
		record := domain.AuditExportRecord{Event: event}
		if event.BatchID != "" {
			record.Batch = cloneAuditBatch(s.state.auditBatches[event.BatchID])
		}
		out = append(out, record)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Event.ChainSeq < out[j].Event.ChainSeq })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) MarkAuditExportPublished(_ context.Context, eventIDs []string, at time.Time) error {
	defer s.lock()()
	ids := stringSet(eventIDs)
	for i := range s.state.events {
		event := &s.state.events[i]
		if !ids[event.EventID] {
			continue
		}
		event.OutboxState = "PUBLISHED"
		event.PublishedAt = &at
		event.NextAttemptAt = nil
		event.LastError = ""
	}
	return nil
}

func (s *Store) MarkAuditExportFailed(_ context.Context, eventIDs []string, at, nextAttempt time.Time, reason string) error {
	defer s.lock()()
	ids := stringSet(eventIDs)
	for i := range s.state.events {
		event := &s.state.events[i]
		if !ids[event.EventID] {
			continue
		}
		event.OutboxState = "FAILED"
		event.WORMAttempts++
		event.NextAttemptAt = &nextAttempt
		event.LastError = reason
		event.PublishedAt = nil
	}
	return nil
}

func (s *Store) PurgePublishedAuditEvents(_ context.Context, publishedBefore time.Time, limit int) (int, error) {
	defer s.lock()()
	removed := 0
	kept := s.state.events[:0]
	for _, event := range s.state.events {
		if removed < limit && event.OutboxState == "PUBLISHED" &&
			event.PublishedAt != nil && event.PublishedAt.Before(publishedBefore) {
			removed++
			continue
		}
		kept = append(kept, event)
	}
	s.state.events = kept
	return removed, nil
}

func stringSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}
