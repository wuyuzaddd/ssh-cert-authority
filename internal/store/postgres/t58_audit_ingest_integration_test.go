package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// T58/T64: a signed batch is verified, appended to the T57 chain, idempotent on
// an exact canonical replay, conflicts when batch_id is reused with different
// bytes or when any event_id is already stored, and exports to an immutable
// WORM file.
func TestIntegrationAuditBatchIngestIdempotencyAndExport(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := &domain.Device{
		UUID:                t58DeviceUUID,
		Hostname:            "cli-alice",
		Platform:            domain.PlatformLinux,
		ClientType:          domain.ClientTypeLinuxHeadless,
		SubjectUUID:         "a0000000-0000-4000-8000-000000000001",
		SigningPublicKeyPEM: t58PEM(t, public),
		CreatedAt:           time.Now().UTC(),
		UpdatedAt:           time.Now().UTC(),
	}
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}

	svc := domain.NewAuditService(store)
	batch := t58ParseBatch(t, private, "b0000000-0000-4000-8000-000000000001", []map[string]any{
		t58Event(0, 300), t58Event(1, 300),
	})
	result, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if result.Replayed || result.Receipt.Accepted != 2 || result.Receipt.Duplicates != 0 {
		t.Fatalf("first result = %+v", result)
	}

	var (
		storedHash       string
		legacyCanonical  []byte
		compactCanonical []byte
		canonicalEnc     int16
		signatureAlg     string
		receiptRaw       []byte
	)
	if err := store.Pool().QueryRow(ctx, `
		SELECT batch_hash, canonical_bytes, canonical_compact, canonical_encoding,
		       signature->>'algorithm', receipt
		FROM audit_batches WHERE batch_id = $1`, batch.BatchID).
		Scan(&storedHash, &legacyCanonical, &compactCanonical, &canonicalEnc, &signatureAlg, &receiptRaw); err != nil {
		t.Fatal(err)
	}
	canonical, err := postgres.DecodeStoredAuditCanonical(canonicalEnc, compactCanonical, legacyCanonical)
	if err != nil {
		t.Fatal(err)
	}
	if storedHash != batch.BatchHash || string(canonical) != string(batch.CanonicalBytes) {
		t.Fatal("stored canonical bytes/hash do not match the verified batch")
	}
	if signatureAlg != "ED25519" {
		t.Fatalf("stored signature algorithm = %q", signatureAlg)
	}
	var storedReceipt domain.AuditBatchReceipt
	if err := json.Unmarshal(receiptRaw, &storedReceipt); err != nil {
		t.Fatal(err)
	}
	if storedReceipt.Accepted != 2 {
		t.Fatalf("stored receipt = %+v", storedReceipt)
	}

	var deviceEvents, caEvents int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE source = 'DEVICE'), count(*) FILTER (WHERE source = 'CA')
		FROM audit_events`).Scan(&deviceEvents, &caEvents); err != nil {
		t.Fatal(err)
	}
	if deviceEvents != 2 || caEvents != 0 {
		t.Fatalf("events DEVICE=%d CA=%d, want 2/0", deviceEvents, caEvents)
	}
	events := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after ingest: %v", issue)
	}

	// Same batch_id + same bytes returns the stored receipt without writing.
	replay, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Replayed || replay.Receipt.Accepted != 2 {
		t.Fatalf("replay result = %+v", replay)
	}
	var count int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("replay wrote events: %d", count)
	}

	// Same batch_id + different canonical bytes is a conflict.
	conflict := t58ParseBatch(t, private, batch.BatchID, []map[string]any{t58Event(0, 301)})
	if _, err := svc.IngestBatch(ctx, device, conflict); err != domain.ErrAuditBatchConflict {
		t.Fatalf("conflict error = %v, want ErrAuditBatchConflict", err)
	}

	// T64: a different batch_id cannot replay an already stored event, even
	// with the same content. The whole batch is a conflict and writes nothing.
	duplicate := t58ParseBatch(t, private, "b0000000-0000-4000-8000-000000000002", []map[string]any{t58Event(0, 300)})
	if _, err := svc.IngestBatch(ctx, device, duplicate); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("duplicate error = %v, want ErrAuditEventConflict", err)
	}
	if _, err := store.GetAuditBatch(ctx, duplicate.BatchID); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("duplicate batch wrote an audit_batches row: %v", err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("duplicate batch wrote events: %d", count)
	}

	// T63: a different payload for the same event_id aborts the whole batch
	// before the audit_batches row or any event is written.
	conflictingEvent := t58Event(0, 302)
	conflictBatch := t58ParseBatch(t, private, "b0000000-0000-4000-8000-000000000003", []map[string]any{conflictingEvent})
	if _, err := svc.IngestBatch(ctx, device, conflictBatch); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("conflicting event error = %v, want ErrAuditEventConflict", err)
	}
	if _, err := store.GetAuditBatch(ctx, conflictBatch.BatchID); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("conflicting batch wrote an audit_batches row: %v", err)
	}

	// T61 WORM export writes one file per batch; the batch header carries the
	// canonical bytes and the detached signature once, not once per event.
	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if exported.Exported != 2 || exported.Failed != 0 || exported.Files != 1 {
		t.Fatalf("export result = %+v", exported)
	}
	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("verify WORM: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("WORM files = %d, want one file per batch", len(files))
	}
	header := files[0].Header
	if header.BatchID != batch.BatchID || header.CanonicalBytes == "" || header.Signature == nil {
		t.Fatalf("WORM header missing batch provenance: %+v", header)
	}
	if header.EventCount != 2 || len(files[0].Records) != 2 {
		t.Fatalf("WORM file has %d records (header event_count %d), want 2",
			len(files[0].Records), header.EventCount)
	}
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events e
		WHERE `+t163LogicalStateSQL("e")+` = 'PUBLISHED'
		  AND EXISTS (SELECT 1 FROM audit_export_ranges r
		              WHERE r.start_seq <= e.chain_seq AND r.end_seq >= e.chain_seq
		                AND r.published_at IS NOT NULL)`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("PUBLISHED events = %d, want 2", count)
	}

	// Migration 0012 exposed all required bookkeeping columns.
	var columns int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'audit_events'
		  AND column_name IN ('batch_id','source','worm_attempts','next_attempt_at','last_error')`).
		Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 5 {
		t.Fatalf("audit_events S7 columns = %d, want 5", columns)
	}
}

const t58DeviceUUID = "d0000000-0000-4000-8000-000000000001"

func t58ParseBatch(t *testing.T, private ed25519.PrivateKey, batchID string, events []map[string]any) *audit.ParsedBatch {
	t.Helper()
	at := "2026-12-12T12:00:00Z"
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = event
	}
	payload := map[string]any{
		"batch_id":    batchID,
		"device_uuid": t58DeviceUUID,
		"sent_at":     at,
		"events":      eventValues,
	}
	canonical, err := audit.CanonicalizeValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    batchID,
		"device_uuid": t58DeviceUUID,
		"sent_at":     at,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     t58DeviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			"signed_at":  at,
			"batch_hash": audit.SHA256Hex(canonical),
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := audit.ParseBatch(raw)
	if err != nil {
		t.Fatalf("parse batch: %v", err)
	}
	return batch
}

func t58Event(index, ttl int) map[string]any {
	at := time.Date(2026, 12, 12, 12, 0, index, 0, time.UTC).Format(time.RFC3339Nano)
	return map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            fmt.Sprintf("e0000000-0000-4000-8000-%012d", index+1),
		"RequestID":          fmt.Sprintf("70000000-0000-4000-8000-%012d", index+1),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          at,
		"RecordedAt":         at,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       "a0000000-0000-4000-8000-000000000001",
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     "c0000000-0000-4000-8000-000000000001",
		"Initiator_Hostname": "cli-alice",
		"Initiator_IP":       "10.0.0.10",
		"Target_UUID":        "80000000-0000-4000-8000-000000000001",
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        ttl,
		"Request_Origin":     "CLI",
	}
}

func t58PEM(t *testing.T, public ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
