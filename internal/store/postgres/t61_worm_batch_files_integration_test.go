package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// T61: WORM export writes exactly one complete batch per file with the batch
// metadata once, CA events go to their own anchored file, and hot-retention
// purging leaves tombstones that keep deduplication working.

func t61IntegrationDevice(t *testing.T) (*domain.Device, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &domain.Device{
		UUID:                t58DeviceUUID,
		Hostname:            "cli-alice",
		Platform:            domain.PlatformLinux,
		ClientType:          domain.ClientTypeLinuxHeadless,
		SubjectUUID:         "a0000000-0000-4000-8000-000000000001",
		SigningPublicKeyPEM: t58PEM(t, public),
		CreatedAt:           time.Now().UTC(),
		UpdatedAt:           time.Now().UTC(),
	}, private
}

func t61AppendCAEvent(t *testing.T, store *postgres.Store, n int) int64 {
	t.Helper()
	ctx := context.Background()
	event := t57PostgresEvent(n)
	event.Source = "CA"
	if err := store.WithTx(ctx, func(repo domain.Repository) error {
		return repo.AppendAudit(ctx, event)
	}); err != nil {
		t.Fatalf("append CA event %d: %v", n, err)
	}
	t162WaitAuditChainLinked(t, store)
	var seq int64
	if err := store.Pool().QueryRow(ctx,
		`SELECT chain_seq FROM audit_events WHERE event_id = $1`, event.EventID).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	return seq
}

func TestIntegrationWORMOneFilePerBatchAndSeparateCAFile(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)

	const batchSize = audit.MaxAuditBatchEvents
	events := make([]map[string]any, batchSize)
	for i := range events {
		events[i] = t58Event(i, 300)
	}
	batch := t58ParseBatch(t, private, "b0000000-0000-4000-8000-0000000000a1", events)
	if _, err := svc.IngestBatch(ctx, device, batch); err != nil {
		t.Fatalf("ingest 500-event batch: %v", err)
	}
	caSeq := t61AppendCAEvent(t, store, batchSize+1)

	dir := t.TempDir()
	// Limit=1 must still export the whole 500-event batch as one file.
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 1}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if result.Exported != batchSize+1 || result.Failed != 0 || result.Files != 2 {
		t.Fatalf("export result = %+v, want 501 events in 2 files", result)
	}

	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("verify WORM directory: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("WORM files = %d, want the batch file and the CA file", len(files))
	}
	batchFile, caFile := files[0], files[1]
	if batchFile.Header.BatchID != batch.BatchID || batchFile.Header.EventCount != batchSize {
		t.Fatalf("batch file header = %+v, want batch %s with %d events", batchFile.Header, batch.BatchID, batchSize)
	}
	if len(batchFile.Records) != batchSize {
		t.Fatalf("batch file records = %d, want %d (never split by limit)", len(batchFile.Records), batchSize)
	}
	if caFile.Header.BatchID != "" || caFile.Header.Source != audit.ExportSourceCA {
		t.Fatalf("CA file header = %+v, want an anchored CA file", caFile.Header)
	}
	if caFile.Header.StartSeq != caSeq {
		t.Fatalf("CA file start_seq = %d, want %d", caFile.Header.StartSeq, caSeq)
	}

	body, err := os.ReadFile(batchFile.Path)
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(body), `"canonical_bytes"`); count != 1 {
		t.Fatalf("canonical_bytes appears %d times in the 500-event file, want 1", count)
	}
	name := filepath.Base(batchFile.Path)
	if name != "audit-v1-batch-"+batch.BatchID+".jsonl" {
		t.Fatalf("batch file name = %q, want the deterministic batch name", name)
	}

	var published, pending int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE `+t163LogicalStateSQL("e")+` = 'PUBLISHED'),
		       count(*) FILTER (WHERE `+t163LogicalStateSQL("e")+` <> 'PUBLISHED')
		FROM audit_events e`).Scan(&published, &pending); err != nil {
		t.Fatal(err)
	}
	if published != batchSize+1 || pending != 0 {
		t.Fatalf("published=%d pending=%d, want 501/0", published, pending)
	}
}

// TestIntegrationWORMOneClaimOneBatch proves a claim publishes exactly one batch:
// with MaxClaims=1 the first run exports only the first batch and leaves the
// second PENDING.
func TestIntegrationWORMOneClaimOneBatch(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)

	first := t58ParseBatch(t, private, "b0000000-0000-4000-8000-0000000000b1", []map[string]any{
		t58Event(0, 300), t58Event(1, 300),
	})
	second := t58ParseBatch(t, private, "b0000000-0000-4000-8000-0000000000b2", []map[string]any{
		t58Event(2, 300), t58Event(3, 300), t58Event(4, 300),
	})
	for _, batch := range []*audit.ParsedBatch{first, second} {
		if _, err := svc.IngestBatch(ctx, device, batch); err != nil {
			t.Fatalf("ingest %s: %v", batch.BatchID, err)
		}
	}

	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100, MaxClaims: 1}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if result.Exported != 2 || result.Files != 1 {
		t.Fatalf("first claim result = %+v, want only the first batch (2 events, 1 file)", result)
	}

	state := t61EventStates(t, store)
	if len(state) != 5 {
		t.Fatalf("events = %d, want 5", len(state))
	}
	for _, eventID := range []string{t61EventID(3), t61EventID(4), t61EventID(5)} {
		if state[eventID] != "PENDING" {
			t.Fatalf("second batch event %s = %q, want PENDING before its claim", eventID, state[eventID])
		}
	}
	for _, eventID := range []string{t61EventID(1), t61EventID(2)} {
		if state[eventID] != "PUBLISHED" {
			t.Fatalf("first batch event %s = %q, want PUBLISHED", eventID, state[eventID])
		}
	}

	result, err = exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("second export: %v", err)
	}
	if result.Exported != 3 || result.Files != 1 {
		t.Fatalf("second claim result = %+v, want the second batch (3 events, 1 file)", result)
	}
	if _, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM); err != nil {
		t.Fatalf("verify WORM directory: %v", err)
	}
}

// TestIntegrationWORMPurgeTombstonesKeepDedup exports a batch, purges the hot
// rows, and replays the same batch: the tombstones must reject every event_id
// instead of writing a second chain record, and the batch provenance row is
// deleted only after its tombstone exists. With no hot audit_batches row the
// canonical bytes cannot be compared, so T64 treats this as a conflict rather
// than a replay.
func TestIntegrationWORMPurgeTombstonesKeepDedup(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)

	batch := t58ParseBatch(t, private, "b0000000-0000-4000-8000-0000000000c1", []map[string]any{
		t58Event(0, 300), t58Event(1, 301), t58Event(2, 302),
	})
	if _, err := svc.IngestBatch(ctx, device, batch); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	// Remember the dedup identity the tombstone must carry.
	rows, err := store.Pool().Query(ctx, `
		SELECT event_id::text, payload, payload_compact, payload_encoding
		FROM audit_events ORDER BY chain_seq`)
	if err != nil {
		t.Fatal(err)
	}
	wantHashes := map[string]string{}
	for rows.Next() {
		var (
			eventID    string
			legacy     []byte
			compact    []byte
			payloadEnc int16
		)
		if err := rows.Scan(&eventID, &legacy, &compact, &payloadEnc); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		payload, err := postgres.DecodeStoredAuditPayload(payloadEnc, compact, legacy)
		if err != nil {
			rows.Close()
			t.Fatal(err)
		}
		hash, err := audit.PayloadContentHash(payload)
		if err != nil {
			rows.Close()
			t.Fatal(err)
		}
		wantHashes[eventID] = hash
	}
	rows.Close()
	if len(wantHashes) != 3 {
		t.Fatalf("events = %d, want 3", len(wantHashes))
	}

	dir := t.TempDir()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return now })
	if result, err := exporter.ExportPending(ctx); err != nil || result.Exported != 3 {
		t.Fatalf("export = %+v, %v", result, err)
	}

	// The hot retention window (2h) ended well before the purge runs.
	purger := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return now.Add(3 * time.Hour) })
	if removed, err := purger.PurgeHot(ctx, 2*time.Hour, 1000); err != nil || removed != 3 {
		t.Fatalf("purge hot = %d, %v; want 3", removed, err)
	}
	var events, batchRows int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_batches WHERE batch_id = $1`,
		batch.BatchID).Scan(&batchRows); err != nil {
		t.Fatal(err)
	}
	if events != 0 || batchRows != 0 {
		t.Fatalf("after purge events=%d batch_rows=%d, want 0/0", events, batchRows)
	}

	tombstones := map[string]struct {
		batchID     string
		contentHash string
		deviceUUID  string
		purgedAt    time.Time
	}{}
	rows, err = store.Pool().Query(ctx, `
		SELECT event_id::text, batch_id::text, content_hash, device_uuid::text, purged_at
		FROM audit_event_tombstones`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var (
			eventID string
			entry   struct {
				batchID     string
				contentHash string
				deviceUUID  string
				purgedAt    time.Time
			}
		)
		if err := rows.Scan(&eventID, &entry.batchID, &entry.contentHash, &entry.deviceUUID,
			&entry.purgedAt); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		tombstones[eventID] = entry
	}
	rows.Close()
	if len(tombstones) != 3 {
		t.Fatalf("tombstones = %d, want one per purged event", len(tombstones))
	}
	for eventID, want := range wantHashes {
		got, ok := tombstones[eventID]
		if !ok {
			t.Fatalf("event %s has no tombstone", eventID)
		}
		if got.contentHash != want {
			t.Fatalf("tombstone %s content_hash = %s, want %s", eventID, got.contentHash, want)
		}
		if got.batchID != batch.BatchID || got.deviceUUID != device.UUID || got.purgedAt.IsZero() {
			t.Fatalf("tombstone %s = %+v, want batch %s device %s", eventID, got, batch.BatchID, device.UUID)
		}
	}
	tombstone, err := store.GetAuditEventTombstone(ctx, t61EventID(1))
	if err != nil {
		t.Fatalf("GetAuditEventTombstone: %v", err)
	}
	if tombstone.ContentHash != wantHashes[t61EventID(1)] {
		t.Fatalf("repository tombstone = %+v", tombstone)
	}

	// Replaying the purged batch is no longer a 202 replay: its audit_batches
	// row is gone, so the event_id tombstones make it a whole-batch conflict
	// and nothing is appended.
	if _, err := svc.IngestBatch(ctx, device, batch); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("replay after purge error = %v, want ErrAuditEventConflict", err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 0 {
		t.Fatalf("replay after purge wrote %d events, want 0", events)
	}

	// The same event_id with different content is a conflict, not a new record.
	conflicting := t58ParseBatch(t, private, "b0000000-0000-4000-8000-0000000000c2", []map[string]any{
		t58Event(0, 400),
	})
	if _, err := svc.IngestBatch(ctx, device, conflicting); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("conflicting replay error = %v, want ErrAuditEventConflict", err)
	}

	// The chain still verifies from its purge anchor and the WORM directory from
	// its own headers (the files were written before the hot purge, so the
	// directory itself still starts at genesis).
	anchor := t60ReadAnchor(t, store.Pool())
	head := t57ReadHead(t, store.Pool())
	if issue := audit.VerifyChainHead(t57ReadEvents(t, store.Pool()), anchor, head); issue != nil {
		t.Fatalf("chain after purge: %v", issue)
	}
	if _, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM); err != nil {
		t.Fatalf("WORM directory after purge: %v", err)
	}
}

// TestIntegrationWORMExportFailureThenRetryNoDuplicateSequence proves a failed
// export leaves the rows retryable and the retry re-uses the same immutable file
// instead of adding a second one with an overlapping chain range.
func TestIntegrationWORMExportFailureThenRetryNoDuplicateSequence(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)
	batch := t58ParseBatch(t, private, "b0000000-0000-4000-8000-0000000000d1", []map[string]any{
		t58Event(0, 300), t58Event(1, 300),
	})
	if _, err := svc.IngestBatch(ctx, device, batch); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	dir := t.TempDir()
	// An immutable file with different content blocks the export.
	blocked := filepath.Join(dir, "audit-v1-batch-"+batch.BatchID+".jsonl")
	if err := os.WriteFile(blocked, []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	failing := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100, Backoff: time.Minute}).
		WithClock(func() time.Time { return now })
	result, err := failing.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if result.Failed != 2 || result.Exported != 0 || !strings.Contains(result.Err, "immutable") {
		t.Fatalf("blocked export result = %+v", result)
	}
	rowsState, err := store.Pool().Query(ctx, `
		SELECT `+t163LogicalStateSQL("e")+`, COALESCE(r.attempts, e.worm_attempts),
		       COALESCE(r.next_attempt_at, e.next_attempt_at)
		FROM audit_events e
		LEFT JOIN LATERAL (
			SELECT attempts, next_attempt_at
			FROM audit_export_ranges r
			WHERE e.chain_seq > 0 AND r.start_seq <= e.chain_seq AND r.end_seq >= e.chain_seq
			LIMIT 1
		) r ON true`)
	if err != nil {
		t.Fatal(err)
	}
	var state, attempts int
	var nextAttempt *time.Time
	for rowsState.Next() {
		var rowState string
		var rowAttempts int32
		var rowNext *time.Time
		if err := rowsState.Scan(&rowState, &rowAttempts, &rowNext); err != nil {
			rowsState.Close()
			t.Fatal(err)
		}
		if rowState == "FAILED" {
			state++
		}
		if int(rowAttempts) > attempts {
			attempts = int(rowAttempts)
		}
		if rowNext != nil && (nextAttempt == nil || rowNext.Before(*nextAttempt)) {
			nextAttempt = rowNext
		}
	}
	rowsState.Close()
	if state != 2 || attempts != 1 || nextAttempt == nil {
		t.Fatalf("failed rows = state %d attempts %d next %v", state, attempts, nextAttempt)
	}

	// A later run adopts a byte-identical file: remove the blocker and let the
	// retry write the real file, then simulate a crash after the rename by
	// resetting the rows to PENDING and exporting again.
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	retry := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100, Backoff: time.Minute}).
		WithClock(func() time.Time { return now.Add(2 * time.Minute) })
	if result, err := retry.ExportPending(ctx); err != nil || result.Exported != 2 {
		t.Fatalf("retry export = %+v, %v", result, err)
	}
	if _, err := store.Pool().Exec(ctx, `
		UPDATE audit_export_ranges
		SET state = 'PENDING', published_at = NULL, attempts = 0,
		    next_attempt_at = NULL, last_error = '', updated_at = now()`); err != nil {
		t.Fatal(err)
	}
	if result, err := retry.ExportPending(ctx); err != nil || result.Exported != 2 || result.Files != 1 {
		t.Fatalf("adopting export = %+v, %v", result, err)
	}

	paths, err := filepath.Glob(filepath.Join(dir, "audit-v1-*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 {
		t.Fatalf("export files = %v, want the single accepted file", paths)
	}
	manifest, err := worm.LoadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Entries) != 1 {
		t.Fatalf("manifest entries = %d, want 1 (no duplicate chain range)", len(manifest.Entries))
	}
	if _, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM); err != nil {
		t.Fatalf("verify WORM directory: %v", err)
	}
}

func t61EventID(n int) string {
	return fmt.Sprintf("e0000000-0000-4000-8000-%012d", n)
}

func t61EventStates(t *testing.T, store *postgres.Store) map[string]string {
	t.Helper()
	rows, err := store.Pool().Query(context.Background(),
		`SELECT event_id::text, `+t163LogicalStateSQL("e")+` FROM audit_events e`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var eventID, state string
		if err := rows.Scan(&eventID, &state); err != nil {
			t.Fatal(err)
		}
		out[eventID] = state
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
