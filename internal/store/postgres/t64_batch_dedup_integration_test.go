package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// T64: a canonical, not raw-body, replay of the same batch is 202; a later
// batch that reuses an old event alongside a new one is a whole-batch 422 with
// no audit_batches or event writes. The exported WORM batch must keep verifying.
func TestIntegrationT64CanonicalReplayAndPartialOldEventConflict(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)

	batchID := "b6400000-0000-4000-8000-000000000001"
	attested := t58Event(0, 300)
	attested["Attestation"] = map[string]any{
		"signer":         "CLI",
		"signature":      base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"signed_at":      "2026-12-12T20:00:00+08:00",
		"nonce":          base64.StdEncoding.EncodeToString([]byte("nonce-1234")),
		"payload_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	events := []map[string]any{attested, t58Event(1, 300)}
	batch := t64ParseBatchAt(t, private, batchID, "2026-12-12T12:00:00Z", events)
	if !bytes.Contains(batch.CanonicalBytes, []byte(`"signed_at":"2026-12-12T12:00:00Z"`)) ||
		bytes.Contains(batch.CanonicalBytes, []byte("+08:00")) {
		t.Fatalf("batch canonical bytes were not normalized: %s", batch.CanonicalBytes)
	}
	first, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if first.Replayed || first.Receipt.Accepted != 2 {
		t.Fatalf("first result = %+v", first)
	}

	// Same batch_id, same canonical bytes, different wire offset in sent_at.
	// The replay must be recognised by canonical bytes, not the raw body.
	replayBatch := t64ParseBatchAt(t, private, batchID, "2026-12-12T20:00:00+08:00", events)
	if string(replayBatch.CanonicalBytes) != string(batch.CanonicalBytes) {
		t.Fatalf("offset replay canonical bytes differ:\n%s\n%s",
			replayBatch.CanonicalBytes, batch.CanonicalBytes)
	}
	replay, err := svc.IngestBatch(ctx, device, replayBatch)
	if err != nil {
		t.Fatalf("canonical replay: %v", err)
	}
	if !replay.Replayed || replay.Receipt.Accepted != 2 {
		t.Fatalf("replay result = %+v", replay)
	}

	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if exported.Exported != 2 || exported.Files != 1 {
		t.Fatalf("export result = %+v", exported)
	}
	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("verify WORM before conflict: %v", err)
	}
	if len(files) != 1 || files[0].Header.BatchID != batchID {
		t.Fatalf("WORM files = %+v, want one file for %s", files, batchID)
	}

	// Old event 0 + new event 2 in a different batch: conflict, no writes.
	conflictID := "b6400000-0000-4000-8000-000000000002"
	partial := t58ParseBatch(t, private, conflictID, []map[string]any{
		t58Event(0, 300), t58Event(2, 300),
	})
	seqBefore, hashBefore := t63ChainHead(t, store, ctx)
	if _, err := svc.IngestBatch(ctx, device, partial); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("partial old/new batch error = %v, want ErrAuditEventConflict", err)
	}
	t63RequireNoAuditWrite(t, store, ctx, conflictID, 2, seqBefore, hashBefore)

	// The rejected batch did not disturb the exported directory.
	if _, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM); err != nil {
		t.Fatalf("verify WORM after conflict: %v", err)
	}
}

// t64ParseBatchAt builds a batch whose canonical payload normalizes sentAt and
// every event timestamp, including nested Attestation.signed_at, while the wire
// body keeps the supplied offsets.
func t64ParseBatchAt(t *testing.T, private ed25519.PrivateKey, batchID, sentAt string,
	events []map[string]any) *audit.ParsedBatch {
	t.Helper()
	parsedAt, err := time.Parse(time.RFC3339Nano, sentAt)
	if err != nil {
		t.Fatal(err)
	}
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = t64CanonicalEvent(t, event)
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": t58DeviceUUID,
		"sent_at":     parsedAt.UTC().Format(time.RFC3339Nano),
		"events":      eventValues,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    batchID,
		"device_uuid": t58DeviceUUID,
		"sent_at":     sentAt,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     t58DeviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			"signed_at":  sentAt,
			"batch_hash": audit.SHA256Hex(canonical),
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := audit.ParseBatch(raw)
	if err != nil {
		t.Fatalf("parse batch: %v", err)
	}
	return parsed
}

func t64CanonicalEvent(t *testing.T, event map[string]any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var cloned map[string]any
	if err := json.Unmarshal(encoded, &cloned); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"EventTime", "RecordedAt"} {
		cloned[key] = t64NormalizeTime(t, cloned[key].(string))
	}
	if attestation, ok := cloned["Attestation"].(map[string]any); ok {
		attestation["signed_at"] = t64NormalizeTime(t, attestation["signed_at"].(string))
	}
	return cloned
}

func t64NormalizeTime(t *testing.T, value string) string {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.UTC().Format(time.RFC3339Nano)
}
