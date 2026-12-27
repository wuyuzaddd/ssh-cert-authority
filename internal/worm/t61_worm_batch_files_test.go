package worm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const t61DeviceUUID = "d0000000-0000-4000-8000-000000000001"

// t61BatchKey builds a device key pair plus the PEM a verifier is given.
func t61BatchKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return private, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// t61BatchCanonical builds the RFC 8785 batch payload the device signs. padding
// inflates it, which is what the 500-event size test needs.
func t61BatchCanonical(t *testing.T, batchID string, padding, eventCount int) []byte {
	t.Helper()
	return t61BatchCanonicalFrom(t, batchID, padding, eventCount, 0)
}

func t61BatchCanonicalFrom(t *testing.T, batchID string, padding, eventCount, startIndex int) []byte {
	t.Helper()
	events := make([]any, 0, eventCount)
	perEventPadding := 0
	if padding > 0 && eventCount > 0 {
		perEventPadding = padding/eventCount + 1
	}
	for i := 0; i < eventCount; i++ {
		projected, err := audit.ProjectEvent(t61Event(startIndex+i, batchID, 0))
		if err != nil {
			t.Fatal(err)
		}
		var event map[string]any
		if err := json.Unmarshal(projected, &event); err != nil {
			t.Fatal(err)
		}
		if perEventPadding > 0 {
			remaining := perEventPadding
			reasons := make([]any, 0, 32)
			for len(reasons) < 32 && remaining > 0 {
				n := 256
				if remaining < n {
					n = remaining
				}
				reasons = append(reasons, strings.Repeat("a", n))
				remaining -= n
			}
			event["Policy_Reasons"] = reasons
			if remaining > 0 {
				n := 1024
				if remaining < n {
					n = remaining
				}
				event["Decision_Reason"] = strings.Repeat("b", n)
				remaining -= n
			}
			if remaining > 0 {
				t.Fatalf("t61 size padding %d per event exceeds valid AuditEvent field capacity", remaining)
			}
		}
		events = append(events, event)
	}
	payload := map[string]any{
		"batch_id":    batchID,
		"device_uuid": t61DeviceUUID,
		"sent_at":     "2026-12-12T12:00:00Z",
		"events":      events,
	}
	canonical, err := audit.CanonicalizeValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

// t61Batch builds a stored audit_batches row signed by private.
func t61Batch(t *testing.T, private ed25519.PrivateKey, batchID string, padding, eventCount int) *domain.AuditBatch {
	t.Helper()
	return t61BatchFrom(t, private, batchID, padding, eventCount, 0)
}

func t61BatchFrom(t *testing.T, private ed25519.PrivateKey, batchID string, padding, eventCount, startIndex int) *domain.AuditBatch {
	t.Helper()
	canonical := t61BatchCanonicalFrom(t, batchID, padding, eventCount, startIndex)
	signature, err := json.Marshal(audit.BatchSignature{
		Algorithm: "ED25519",
		KeyID:     t61DeviceUUID,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
		SignedAt:  "2026-12-12T12:00:00Z",
		BatchHash: audit.SHA256Hex(canonical),
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := json.Marshal(domain.AuditBatchReceipt{
		BatchID:  batchID,
		Accepted: eventCount,
		Rejected: []domain.AuditRejection{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &domain.AuditBatch{
		BatchID:        batchID,
		DeviceUUID:     t61DeviceUUID,
		BatchHash:      audit.SHA256Hex(canonical),
		CanonicalBytes: canonical,
		Signature:      signature,
		Receipt:        receipt,
		ReceivedAt:     time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}
}

// t61Event builds one outbox event; batchID empty means a CA-originated event.
func t61Event(seq int, batchID string, payloadSize int) audit.Event {
	at := time.Date(2026, 12, 12, 12, 0, seq%60, 0, time.UTC)
	payloadMap := map[string]any{
		"SchemaVersion":      audit.SchemaVersion,
		"EventID":            fmt.Sprintf("e0000000-0000-4000-8000-%012d", seq),
		"RequestID":          fmt.Sprintf("70000000-0000-4000-8000-%012d", seq),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          at.Format(time.RFC3339Nano),
		"RecordedAt":         at.Format(time.RFC3339Nano),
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
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
	if payloadSize > 0 {
		payloadMap["Policy_Reasons"] = []any{strings.Repeat("x", payloadSize)}
	}
	payload, err := json.Marshal(payloadMap)
	if err != nil {
		panic(err)
	}
	source := "CA"
	if batchID != "" {
		source = "DEVICE"
	}
	return audit.Event{
		EventID:       fmt.Sprintf("e0000000-0000-4000-8000-%012d", seq),
		SchemaVersion: audit.SchemaVersion,
		RequestID:     fmt.Sprintf("70000000-0000-4000-8000-%012d", seq),
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     at,
		RecordedAt:    at,
		Payload:       payload,
		BatchID:       batchID,
		Source:        source,
	}
}

// t61SeedBatch stores a batch and appends the signed canonical events in chain
// order, so even padded large-batch fixtures stay membership-identical to the
// canonical payload the device signed.
func t61SeedBatch(t *testing.T, store *memory.Store, batch *domain.AuditBatch, count int) {
	t.Helper()
	if err := store.CreateAuditBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(batch.CanonicalBytes, &payload); err != nil {
		t.Fatalf("decode batch canonical events: %v", err)
	}
	if len(payload.Events) < count {
		t.Fatalf("signed canonical events = %d, want at least %d", len(payload.Events), count)
	}
	for i := 0; i < count; i++ {
		eventMap := payload.Events[i]
		eventID, _ := eventMap["EventID"].(string)
		requestID, _ := eventMap["RequestID"].(string)
		eventType, _ := eventMap["EventType"].(string)
		eventTimeText, _ := eventMap["EventTime"].(string)
		recordedAtText, _ := eventMap["RecordedAt"].(string)
		eventTime, err := time.Parse(time.RFC3339Nano, eventTimeText)
		if err != nil {
			t.Fatal(err)
		}
		recordedAt, err := time.Parse(time.RFC3339Nano, recordedAtText)
		if err != nil {
			t.Fatal(err)
		}
		payloadRaw, err := audit.CanonicalizeValue(eventMap)
		if err != nil {
			t.Fatal(err)
		}
		event := audit.Event{
			EventID:       eventID,
			SchemaVersion: audit.SchemaVersion,
			RequestID:     requestID,
			EventType:     audit.EventType(eventType),
			EventTime:     eventTime,
			RecordedAt:    recordedAt,
			Payload:       payloadRaw,
			BatchID:       batch.BatchID,
			Source:        "DEVICE",
		}
		if err := store.AppendAudit(context.Background(), event); err != nil {
			t.Fatalf("append batch event %d: %v", i, err)
		}
	}
}

func t61SortedGlob(t *testing.T, dir, pattern string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func t61ReadLines(t *testing.T, path string) []string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
}

// TestExportWritesOneFilePerBatchAndSeparateCAFile covers the core T61 format:
// one batch is one file, the batch header appears exactly once, and CA events go
// to their own anchored file.
func TestExportWritesOneFilePerBatchAndSeparateCAFile(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	private, publicPEM := t61BatchKey(t)

	batch := t61Batch(t, private, "b0000000-0000-4000-8000-000000000001", 0, 3)
	t61SeedBatch(t, store, batch, 3)
	store.AppendAudit(ctx, t61Event(3, "", 0)) // CA event after the batch

	exporter := NewExporter(store, Config{Directory: dir, Limit: 10}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Exported != 4 || result.Failed != 0 || result.Files != 2 {
		t.Fatalf("result = %+v, want 4 exported in 2 files", result)
	}

	paths := t61SortedGlob(t, dir, "audit-v1-*.jsonl")
	if len(paths) != 2 {
		t.Fatalf("export files = %v, want 2", paths)
	}

	batchLines := t61ReadLines(t, filepath.Join(dir, "audit-v1-batch-"+batch.BatchID+".jsonl"))
	if len(batchLines) != 4 {
		t.Fatalf("batch file lines = %d, want one header plus 3 events", len(batchLines))
	}
	var header audit.ExportHeader
	if err := json.Unmarshal([]byte(batchLines[0]), &header); err != nil {
		t.Fatal(err)
	}
	if header.FormatVersion != audit.ExportFormatVersion || header.RecordType != audit.ExportRecordTypeBatchHeader {
		t.Fatalf("header = %+v, want format_version 1 batch_header", header)
	}
	if header.BatchID != batch.BatchID || header.DeviceUUID != t61DeviceUUID ||
		header.BatchHash != batch.BatchHash || header.Signature == nil {
		t.Fatalf("header batch metadata = %+v", header)
	}
	if header.StartSeq != 1 || header.EndSeq != 3 || header.EventCount != 3 {
		t.Fatalf("header chain range = %+v, want 1..3 event_count 3", header)
	}
	if header.PrevRecordHash != audit.GenesisHash {
		t.Fatalf("header prev = %s, want genesis", header.PrevRecordHash)
	}

	body := strings.Join(batchLines, "\n")
	if count := strings.Count(body, `"canonical_bytes"`); count != 1 {
		t.Fatalf("canonical_bytes appears %d times, want only in the header", count)
	}
	if count := strings.Count(body, `"record_type":"batch_header"`); count != 1 {
		t.Fatalf("batch header appears %d times, want exactly once", count)
	}
	for _, line := range batchLines[1:] {
		var record audit.ExportRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		if record.RecordType != audit.ExportRecordTypeEvent || record.BatchID != batch.BatchID {
			t.Fatalf("event record = %+v, want type event with the batch_id", record)
		}
		if strings.Contains(line, "canonical_bytes") {
			t.Fatal("event record repeats the batch canonical bytes")
		}
	}

	caLines := t61ReadLines(t, filepath.Join(dir, "audit-v1-ca-000000000004.jsonl"))
	if len(caLines) != 2 {
		t.Fatalf("CA file lines = %d, want header plus one event", len(caLines))
	}
	var caHeader audit.ExportHeader
	if err := json.Unmarshal([]byte(caLines[0]), &caHeader); err != nil {
		t.Fatal(err)
	}
	if caHeader.RecordType != audit.ExportRecordTypeAnchorHeader || caHeader.Source != audit.ExportSourceCA {
		t.Fatalf("CA header = %+v, want anchor_header CA", caHeader)
	}
	if caHeader.StartSeq != 4 || caHeader.EndSeq != 4 || caHeader.BatchID != "" {
		t.Fatalf("CA header = %+v, want chain_seq 4 without batch provenance", caHeader)
	}

	manifest, err := LoadManifest(dir)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if len(manifest.Entries) != 2 {
		t.Fatalf("manifest entries = %d, want 2", len(manifest.Entries))
	}
	if manifest.Entries[0].StartSeq != 1 || manifest.Entries[0].BatchID != batch.BatchID ||
		manifest.Entries[1].StartSeq != 4 || manifest.Entries[1].BatchID != "" {
		t.Fatalf("manifest order = %+v, want batch 1..3 then CA 4", manifest.Entries)
	}

	files, err := VerifyDirectory(dir, publicPEM)
	if err != nil {
		t.Fatalf("VerifyDirectory: %v", err)
	}
	records := 0
	for _, file := range files {
		records += len(file.Records)
	}
	if records != 4 {
		t.Fatalf("verified records = %d, want 4", records)
	}

	for _, event := range store.Events() {
		if event.OutboxState != "PUBLISHED" || event.PublishedAt == nil {
			t.Fatalf("event %s not published: %+v", event.EventID, event)
		}
	}
}

// TestExportNeverSplitsBatchByLimit proves the claim unit is a whole batch:
// Limit=1 must still produce one file with both events of the batch.
func TestExportNeverSplitsBatchByLimit(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	private, _ := t61BatchKey(t)

	first := t61Batch(t, private, "b0000000-0000-4000-8000-000000000001", 0, 2)
	if err := store.CreateAuditBatch(ctx, first); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := store.AppendAudit(ctx, t61Event(i, first.BatchID, 0)); err != nil {
			t.Fatal(err)
		}
	}
	second := t61BatchFrom(t, private, "b0000000-0000-4000-8000-000000000002", 0, 2, 2)
	if err := store.CreateAuditBatch(ctx, second); err != nil {
		t.Fatal(err)
	}
	for i := 2; i < 4; i++ {
		if err := store.AppendAudit(ctx, t61Event(i, second.BatchID, 0)); err != nil {
			t.Fatal(err)
		}
	}

	exporter := NewExporter(store, Config{Directory: dir, Limit: 1}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Exported != 4 || result.Files != 2 {
		t.Fatalf("result = %+v, want 4 events in 2 whole batches", result)
	}

	for _, batch := range []*domain.AuditBatch{first, second} {
		lines := t61ReadLines(t, filepath.Join(dir, "audit-v1-batch-"+batch.BatchID+".jsonl"))
		if len(lines) != 3 {
			t.Fatalf("batch %s lines = %d, want header plus 2 events (never split by limit)",
				batch.BatchID, len(lines))
		}
	}
}

// TestExportLargeBatchStaysProportionalToBatchSize covers the OOM fix: a
// 500-event batch with multi-megabyte canonical bytes must produce a file of
// roughly canonical_bytes (base64 once) plus the events, not one copy per event.
func TestExportLargeBatchStaysProportionalToBatchSize(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	private, publicPEM := t61BatchKey(t)

	const padding = 4 << 20 // 4 MiB of canonical bytes
	batch := t61Batch(t, private, "b0000000-0000-4000-8000-000000000009", padding, audit.MaxAuditBatchEvents)
	t61SeedBatch(t, store, batch, audit.MaxAuditBatchEvents)

	exporter := NewExporter(store, Config{Directory: dir, Limit: 10}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Exported != audit.MaxAuditBatchEvents || result.Files != 1 {
		t.Fatalf("result = %+v, want 500 events in 1 file", result)
	}

	path := filepath.Join(dir, "audit-v1-batch-"+batch.BatchID+".jsonl")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// The canonical bytes appear once base64-encoded in the header, and the
	// per-event payload itself is about the same size as the canonical events;
	// a per-event canonical copy would be hundreds of megabytes.
	limit := int64(len(batch.CanonicalBytes))*4/3 + int64(len(batch.CanonicalBytes)) + 2<<20
	if info.Size() > limit {
		t.Fatalf("export file is %d bytes, want at most %d (canonical bytes once plus event lines, not repeated per event)",
			info.Size(), limit)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(body), `"canonical_bytes"`); count != 1 {
		t.Fatalf("canonical_bytes appears %d times in a 500-event file, want 1", count)
	}
	if _, err := VerifyFile(path, publicPEM); err != nil {
		t.Fatalf("VerifyFile on the large batch: %v", err)
	}
}
