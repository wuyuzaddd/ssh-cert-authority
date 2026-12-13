package memory_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T68: Postgres stores these identities in uuid columns and therefore compares
// them by value. The memory repository must do the same for batch provenance,
// hot events, tombstones and the published/failed ID sets, so an uppercase and
// lowercase spelling address one record.
func TestMemoryAuditUUIDValueLookupsIgnoreCase(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	const (
		upperBatch = "B0000000-0000-4000-8000-000000000081"
		lowerBatch = "b0000000-0000-4000-8000-000000000081"
	)
	if err := store.CreateAuditBatch(ctx, &domain.AuditBatch{
		BatchID:    upperBatch,
		DeviceUUID: "d0000000-0000-4000-8000-000000000081",
		BatchHash:  audit.SHA256Hex([]byte("{}")),
		Signature:  []byte(`{}`),
		Receipt:    []byte(`{}`),
		ReceivedAt: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	// The same batch UUID value with other casing is the same primary key.
	if err := store.CreateAuditBatch(ctx, &domain.AuditBatch{BatchID: lowerBatch}); err != domain.ErrAuditBatchConflict {
		t.Fatalf("second CreateAuditBatch = %v, want ErrAuditBatchConflict", err)
	}
	batch, err := store.GetAuditBatch(ctx, lowerBatch)
	if err != nil {
		t.Fatalf("GetAuditBatch(lowercase): %v", err)
	}
	if !audit.SameUUIDValue(batch.BatchID, upperBatch) {
		t.Fatalf("GetAuditBatch returned batch_id %q, want UUID value %q", batch.BatchID, upperBatch)
	}
	if err := store.UpdateAuditBatchReceipt(ctx, lowerBatch, []byte(`{"accepted":1}`)); err != nil {
		t.Fatalf("UpdateAuditBatchReceipt(lowercase): %v", err)
	}
	batch, err = store.GetAuditBatch(ctx, upperBatch)
	if err != nil {
		t.Fatalf("GetAuditBatch(uppercase): %v", err)
	}
	if string(batch.Receipt) != `{"accepted":1}` {
		t.Fatalf("receipt after lowercase update = %s", batch.Receipt)
	}

	// Store the event with uppercase IDs and the batch reference in lowercase:
	// every cross-reference must resolve by UUID value.
	event := t57MemoryEvent(1)
	event.EventID = strings.ToUpper(event.EventID)
	event.BatchID = lowerBatch
	event.Source = "DEVICE"
	if err := store.AppendAudit(ctx, event); err != nil {
		t.Fatal(err)
	}
	stored, eventBatch, err := store.GetAuditEvent(ctx, strings.ToLower(event.EventID))
	if err != nil {
		t.Fatalf("GetAuditEvent(lowercase): %v", err)
	}
	if !audit.SameUUIDValue(stored.EventID, event.EventID) {
		t.Fatalf("GetAuditEvent returned event_id %q, want UUID value %q", stored.EventID, event.EventID)
	}
	if eventBatch == nil || !audit.SameUUIDValue(eventBatch.BatchID, upperBatch) {
		t.Fatalf("GetAuditEvent batch = %+v, want batch %q", eventBatch, upperBatch)
	}

	now := time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC)
	claim, err := store.ClaimPendingAuditExport(ctx, now, 100)
	if err != nil {
		t.Fatalf("ClaimPendingAuditExport: %v", err)
	}
	if claim == nil || claim.Batch == nil || !audit.SameUUIDValue(claim.Batch.BatchID, upperBatch) {
		t.Fatalf("claim batch = %+v, want batch %q", claim, upperBatch)
	}

	if err := store.MarkAuditExportPublished(ctx, []string{strings.ToLower(event.EventID)},
		now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("MarkAuditExportPublished(lowercase): %v", err)
	}
	removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 100)
	if err != nil || removed != 1 {
		t.Fatalf("purge = %d, %v; want 1, nil", removed, err)
	}
	if _, err := store.GetAuditEventTombstone(ctx, strings.ToLower(event.EventID)); err != nil {
		t.Fatalf("GetAuditEventTombstone(lowercase): %v", err)
	}
	if _, err := store.GetAuditEventTombstone(ctx, strings.ToUpper(event.EventID)); err != nil {
		t.Fatalf("GetAuditEventTombstone(uppercase): %v", err)
	}
	if _, err := store.GetAuditBatch(ctx, strings.ToUpper(upperBatch)); err != domain.ErrAuditBatchNotFound {
		t.Fatalf("orphan batch after purge = %v, want ErrAuditBatchNotFound", err)
	}
}
