package memory

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func cloneAuditEvent(in audit.Event) audit.Event {
	out := in
	out.Payload = append([]byte(nil), in.Payload...)
	if in.PublishedAt != nil {
		at := *in.PublishedAt
		out.PublishedAt = &at
	}
	if in.NextAttemptAt != nil {
		at := *in.NextAttemptAt
		out.NextAttemptAt = &at
	}
	return out
}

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
	key := audit.UUIDValueKey(batch.BatchID)
	if _, ok := s.state.auditBatches[key]; ok {
		return domain.ErrAuditBatchConflict
	}
	s.state.auditBatches[key] = cloneAuditBatch(batch)
	return nil
}

func (s *Store) GetAuditBatch(_ context.Context, batchID string) (*domain.AuditBatch, error) {
	defer s.lock()()
	batch, ok := s.state.auditBatches[audit.UUIDValueKey(batchID)]
	if !ok {
		return nil, domain.ErrAuditBatchNotFound
	}
	return cloneAuditBatch(batch), nil
}

func (s *Store) UpdateAuditBatchReceipt(_ context.Context, batchID string, receipt []byte) error {
	defer s.lock()()
	batch, ok := s.state.auditBatches[audit.UUIDValueKey(batchID)]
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
		if !audit.SameUUIDValue(event.EventID, eventID) {
			continue
		}
		cloned := cloneAuditEvent(event)
		var batch *domain.AuditBatch
		if event.BatchID != "" {
			batch = cloneAuditBatch(s.state.auditBatches[audit.UUIDValueKey(event.BatchID)])
		}
		return &cloned, batch, nil
	}
	return nil, nil, domain.ErrNotFound
}

func (s *Store) ClaimPendingAuditExport(_ context.Context, now time.Time, limit int) (*domain.AuditExportClaim, error) {
	defer s.lock()()
	if limit <= 0 {
		limit = 1000
	}
	head := -1
	for i := range s.state.events {
		if memoryAuditExportDue(s.state.events[i], now) {
			head = i
			break
		}
	}
	if head < 0 {
		return nil, nil
	}
	headEvent := s.state.events[head]
	if headEvent.BatchID != "" {
		// One complete batch: every stored hot row of that batch, in chain
		// order. A batch is exported as one file, so any published/waiting row
		// (including the first or last) or a chain gap makes the whole unit
		// unexportable; the due tail is never written as a partial file.
		headBatchKey := audit.UUIDValueKey(headEvent.BatchID)
		var (
			events      []audit.Event
			notDue      bool
			nonContig   bool
			expectedSeq int64
		)
		for i := range s.state.events {
			event := s.state.events[i]
			if audit.UUIDValueKey(event.BatchID) != headBatchKey {
				continue
			}
			if expectedSeq != 0 && event.ChainSeq != expectedSeq+1 {
				nonContig = true
			}
			expectedSeq = event.ChainSeq
			if !memoryAuditExportDue(event, now) {
				notDue = true
				continue
			}
			events = append(events, cloneAuditEvent(event))
		}
		if len(events) == 0 {
			return nil, nil
		}
		claim := &domain.AuditExportClaim{
			Batch:  cloneAuditBatch(s.state.auditBatches[headBatchKey]),
			Events: events,
		}
		switch {
		case nonContig:
			claim.Problem = fmt.Sprintf(
				"audit batch %s is not contiguous in the chain; refusing to export a partial batch",
				headEvent.BatchID)
		case notDue:
			claim.Problem = fmt.Sprintf(
				"audit batch %s cannot be exported as one file: a row is already published or waiting, "+
					"so exporting the due rows would write a partial batch",
				headEvent.BatchID)
		}
		return claim, nil
	}

	var events []audit.Event
	for i := head; i < len(s.state.events) && len(events) < limit; i++ {
		event := s.state.events[i]
		if event.BatchID != "" || !memoryAuditExportDue(event, now) {
			break
		}
		if len(events) > 0 && event.ChainSeq != events[len(events)-1].ChainSeq+1 {
			break
		}
		events = append(events, cloneAuditEvent(event))
	}
	if len(events) == 0 {
		return nil, nil
	}
	return &domain.AuditExportClaim{Events: events}, nil
}

func memoryAuditExportDue(event audit.Event, now time.Time) bool {
	switch event.OutboxState {
	case "", "PENDING", "FAILED":
	default:
		return false
	}
	return event.NextAttemptAt == nil || !event.NextAttemptAt.After(now)
}

func (s *Store) GetAuditEventTombstone(_ context.Context, eventID string) (*domain.AuditEventTombstone, error) {
	defer s.lock()()
	tombstone, ok := s.state.auditTombstones[audit.UUIDValueKey(eventID)]
	if !ok {
		return nil, domain.ErrNotFound
	}
	out := *tombstone
	return &out, nil
}

func (s *Store) MarkAuditExportPublished(_ context.Context, eventIDs []string, at time.Time) error {
	defer s.lock()()
	ids := uuidValueSet(eventIDs)
	for i := range s.state.events {
		event := &s.state.events[i]
		if !ids[audit.UUIDValueKey(event.EventID)] {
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
	ids := uuidValueSet(eventIDs)
	for i := range s.state.events {
		event := &s.state.events[i]
		if !ids[audit.UUIDValueKey(event.EventID)] {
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
	// verifiable from its new anchor. Every removed event leaves a tombstone so
	// a later device retry is still deduplicated.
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
	purgedAt := time.Now().UTC()
	for _, event := range s.state.events[:cut] {
		contentHash, err := audit.PayloadContentHash(event.Payload)
		if err != nil {
			return 0, fmt.Errorf("hash purged audit event %s: %w", event.EventID, err)
		}
		tombstone := &domain.AuditEventTombstone{
			EventID:     event.EventID,
			BatchID:     event.BatchID,
			ContentHash: contentHash,
			PurgedAt:    purgedAt,
		}
		if event.BatchID != "" {
			if batch := s.state.auditBatches[audit.UUIDValueKey(event.BatchID)]; batch != nil {
				tombstone.DeviceUUID = batch.DeviceUUID
			}
		}
		s.state.auditTombstones[audit.UUIDValueKey(event.EventID)] = tombstone
	}
	s.state.events = append([]audit.Event(nil), s.state.events[cut:]...)

	// Drop batch provenance once nothing hot references it and its tombstone is
	// written; the WORM file keeps the canonical bytes.
	for batchKey := range s.state.auditBatches {
		referenced := false
		for _, event := range s.state.events {
			if audit.UUIDValueKey(event.BatchID) == batchKey {
				referenced = true
				break
			}
		}
		if referenced {
			continue
		}
		tombstoned := false
		for _, tombstone := range s.state.auditTombstones {
			if audit.UUIDValueKey(tombstone.BatchID) == batchKey {
				tombstoned = true
				break
			}
		}
		if tombstoned {
			delete(s.state.auditBatches, batchKey)
		}
	}
	// The head deliberately keeps its last_seq/last_hash so a deleted tail is
	// still detectable; ChainAnchor reports the first survivor instead.
	return removed, nil
}

// AuditTombstones returns the retained tombstone rows.
func (s *Store) AuditTombstones() []domain.AuditEventTombstone {
	defer s.lock()()
	out := make([]domain.AuditEventTombstone, 0, len(s.state.auditTombstones))
	for _, tombstone := range s.state.auditTombstones {
		out = append(out, *tombstone)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EventID < out[j].EventID })
	return out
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

func uuidValueSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[audit.UUIDValueKey(value)] = true
	}
	return set
}
