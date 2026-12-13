package memory_test

import (
	"context"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T61: purging a hot audit row must leave a tombstone with the dedup identity, and
// a batch provenance row may only be dropped once nothing hot references it and
// its tombstone is written.

func t61PurgeStore(t *testing.T, events int, batchID string) (*memory.Store, []audit.Event) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	if batchID != "" {
		if err := store.CreateAuditBatch(ctx, &domain.AuditBatch{
			BatchID:    batchID,
			DeviceUUID: "d0000000-0000-4000-8000-000000000001",
			BatchHash:  audit.SHA256Hex([]byte("{}")),
			Signature:  []byte(`{"algorithm":"ED25519","key_id":"d0000000-0000-4000-8000-000000000001","signature":"AAAA","batch_hash":"` + audit.SHA256Hex([]byte("{}")) + `"}`),
			Receipt:    []byte(`{}`),
			ReceivedAt: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= events; i++ {
		event := t57MemoryEvent(i)
		event.EventID = t61EventID(i)
		if batchID != "" {
			event.BatchID = batchID
			event.Source = "DEVICE"
		}
		if err := store.AppendAudit(ctx, event); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	return store, store.Events()
}

func t61EventID(n int) string {
	return "e0000000-0000-4000-8000-" + fmtSeq(n)
}

func fmtSeq(n int) string {
	const digits = "0123456789"
	out := []byte("000000000000")
	pos := len(out) - 1
	for n > 0 {
		out[pos] = digits[n%10]
		n /= 10
		pos--
	}
	return string(out)
}

func TestMemoryPurgeWritesTombstonesAndDropsOrphanBatch(t *testing.T) {
	ctx := context.Background()
	batchID := "b0000000-0000-4000-8000-000000000001"
	store, events := t61PurgeStore(t, 2, batchID)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ids := []string{events[0].EventID, events[1].EventID}
	if err := store.MarkAuditExportPublished(ctx, ids, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000); err != nil || removed != 2 {
		t.Fatalf("purge = %d, %v; want 2, nil", removed, err)
	}
	if remaining := store.Events(); len(remaining) != 0 {
		t.Fatalf("remaining events = %d, want 0", len(remaining))
	}

	tombstones := store.AuditTombstones()
	if len(tombstones) != 2 {
		t.Fatalf("tombstones = %d, want one per purged event", len(tombstones))
	}
	for _, tombstone := range tombstones {
		if tombstone.BatchID != batchID {
			t.Fatalf("tombstone batch_id = %q, want %q", tombstone.BatchID, batchID)
		}
		if tombstone.DeviceUUID != "d0000000-0000-4000-8000-000000000001" {
			t.Fatalf("tombstone device_uuid = %q", tombstone.DeviceUUID)
		}
		if tombstone.ContentHash == "" || tombstone.PurgedAt.IsZero() {
			t.Fatalf("tombstone = %+v, want content hash and purged_at", tombstone)
		}
	}

	// The content hash is the ingest dedup identity: it must match the stored
	// payload after the server-owned chain fields are removed.
	contentHash, err := audit.PayloadContentHash(events[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := store.GetAuditEventTombstone(ctx, events[0].EventID)
	if err != nil {
		t.Fatalf("GetAuditEventTombstone: %v", err)
	}
	if stored.ContentHash != contentHash {
		t.Fatalf("tombstone content_hash = %s, want %s", stored.ContentHash, contentHash)
	}

	// Nothing hot references the batch and its tombstone is written, so the
	// provenance row is removed.
	if _, err := store.GetAuditBatch(ctx, batchID); err != domain.ErrAuditBatchNotFound {
		t.Fatalf("audit batch after purge = %v, want ErrAuditBatchNotFound", err)
	}

	// An event that was never purged has no tombstone.
	if _, err := store.GetAuditEventTombstone(ctx, "e0000000-0000-4000-8000-000000000099"); err != domain.ErrNotFound {
		t.Fatalf("unknown tombstone = %v, want ErrNotFound", err)
	}
}

func TestMemoryPurgeKeepsReferencedBatchAndTombstones(t *testing.T) {
	ctx := context.Background()
	batchID := "b0000000-0000-4000-8000-000000000002"
	store, events := t61PurgeStore(t, 2, batchID)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	// Only the first event is PUBLISHED, so the purge removes exactly it and the
	// batch still has a hot event referencing it.
	if err := store.MarkAuditExportPublished(ctx, []string{events[0].EventID}, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000); err != nil || removed != 1 {
		t.Fatalf("purge = %d, %v; want 1, nil", removed, err)
	}
	if _, err := store.GetAuditBatch(ctx, batchID); err != nil {
		t.Fatalf("referenced audit batch was deleted: %v", err)
	}
	if tombstones := store.AuditTombstones(); len(tombstones) != 1 {
		t.Fatalf("tombstones = %d, want 1", len(tombstones))
	}

	// Once the remaining event is published and purged the batch row goes too.
	if err := store.MarkAuditExportPublished(ctx, []string{events[1].EventID}, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000); err != nil || removed != 1 {
		t.Fatalf("second purge = %d, %v; want 1, nil", removed, err)
	}
	if _, err := store.GetAuditBatch(ctx, batchID); err != domain.ErrAuditBatchNotFound {
		t.Fatalf("audit batch after full purge = %v, want ErrAuditBatchNotFound", err)
	}
	if tombstones := store.AuditTombstones(); len(tombstones) != 2 {
		t.Fatalf("tombstones after full purge = %d, want 2", len(tombstones))
	}
}
