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
	if limit <= 0 {
		limit = 1000
	}
	// Mirror Postgres: only remove a contiguous prefix in chain order. A gap or
	// a PENDING/FAILED row stops the purge so the surviving chain stays
	// verifiable from its new anchor.
	cut := 0
	removed := 0
	expectedSeq := int64(0)
	for cut < len(s.state.events) && removed < limit {
		event := s.state.events[cut]
		if expectedSeq != 0 && event.ChainSeq != expectedSeq+1 {
			break
		}
		if event.OutboxState != "PUBLISHED" || event.PublishedAt == nil ||
			!event.PublishedAt.Before(publishedBefore) {
			break
		}
		expectedSeq = event.ChainSeq
		cut++
		removed++
	}
	if removed == 0 {
		return 0, nil
	}
	s.state.events = append([]audit.Event(nil), s.state.events[cut:]...)
	// The head deliberately keeps its last_seq/last_hash so a deleted tail is
	// still detectable; ChainAnchor reports the first survivor instead.
	return removed, nil
}

// ChainAnchor returns the purge anchor implied by the surviving in-memory
// chain: the first surviving chain_seq and its predecessor hash, or
// last_seq+1/last_hash when the table is empty.
func (s *Store) ChainAnchor() audit.ChainAnchor {
	defer s.lock()()
	if len(s.state.events) == 0 {
		hash := s.state.chainLastHash
		if hash == "" {
			hash = audit.GenesisHash
		}
		return audit.ChainAnchor{StartSeq: s.state.chainLastSeq + 1, StartHash: hash}
	}
	first := s.state.events[0]
	return audit.ChainAnchor{StartSeq: first.ChainSeq, StartHash: first.PrevRecordHash}
}

func stringSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}
