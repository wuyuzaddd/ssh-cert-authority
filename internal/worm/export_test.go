package worm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

func TestExportPendingWritesEnvelopeAndMarksPublished(t *testing.T) {
	store := memory.New()
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	batch := testBatch(t, private)
	if err := store.CreateAuditBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	event1 := testEvent(1, batch.BatchID)
	event2 := testEvent(2, "")
	for _, event := range []audit.Event{event1, event2} {
		if err := store.AppendAudit(context.Background(), event); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exporter := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: time.Minute}).
		WithClock(func() time.Time { return now })
	result, err := exporter.ExportPending(context.Background())
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Exported != 2 || result.Failed != 0 || result.Path == "" || result.Checksum == "" {
		t.Fatalf("result = %+v", result)
	}
	if _, err := os.Stat(result.Path + ".sha256"); err != nil {
		t.Fatalf("checksum sidecar: %v", err)
	}

	envelopes, err := VerifyDirectory(dir, string(pem.EncodeToMemory(&pem.Block{
		Type: "PUBLIC KEY", Bytes: mustPKIX(t, public),
	})))
	if err != nil {
		t.Fatalf("VerifyDirectory: %v", err)
	}
	if len(envelopes) != 2 {
		t.Fatalf("envelopes = %d, want 2", len(envelopes))
	}
	if envelopes[0].Batch == nil || envelopes[0].Batch.BatchID != batch.BatchID {
		t.Fatalf("first envelope batch = %+v", envelopes[0].Batch)
	}
	if envelopes[1].Batch != nil {
		t.Fatalf("CA event unexpectedly has batch provenance: %+v", envelopes[1].Batch)
	}

	for _, event := range store.Events() {
		if event.OutboxState != "PUBLISHED" || event.PublishedAt == nil {
			t.Fatalf("event %s not published: %+v", event.EventID, event)
		}
	}
}

func TestExportFailureMarksFailedAndRetriesAfterBackoff(t *testing.T) {
	store := memory.New()
	dir := t.TempDir()
	event := testEvent(1, "")
	if err := store.AppendAudit(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exporter := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: 5 * time.Minute}).
		WithClock(func() time.Time { return now })
	exporter.write = func(string, []byte, time.Time) (string, string, error) {
		return "", "", errors.New("disk full")
	}

	result, err := exporter.ExportPending(context.Background())
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Failed != 1 || result.Exported != 0 {
		t.Fatalf("result = %+v", result)
	}
	stored := store.Events()[0]
	if stored.OutboxState != "FAILED" || stored.WORMAttempts != 1 ||
		stored.NextAttemptAt == nil || !stored.NextAttemptAt.Equal(now.Add(5*time.Minute)) ||
		!strings.Contains(stored.LastError, "disk full") {
		t.Fatalf("failed row = %+v", stored)
	}

	// Before the backoff deadline the row must not be claimed again.
	if result, err = exporter.ExportPending(context.Background()); err != nil || result.Exported != 0 || result.Failed != 0 {
		t.Fatalf("early retry result=%+v err=%v", result, err)
	}

	// After the deadline a healthy writer publishes the same row.
	exporter = NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: 5 * time.Minute}).
		WithClock(func() time.Time { return now.Add(6 * time.Minute) })
	result, err = exporter.ExportPending(context.Background())
	if err != nil {
		t.Fatalf("retry ExportPending: %v", err)
	}
	if result.Exported != 1 || result.Failed != 0 {
		t.Fatalf("retry result = %+v", result)
	}
	stored = store.Events()[0]
	if stored.OutboxState != "PUBLISHED" || stored.WORMAttempts != 1 || stored.NextAttemptAt != nil {
		t.Fatalf("retried row = %+v", stored)
	}
	if _, err := VerifyDirectory(dir, ""); err != nil {
		t.Fatalf("VerifyDirectory: %v", err)
	}
}

func TestVerifyDirectoryDetectsChecksumTamper(t *testing.T) {
	store := memory.New()
	dir := t.TempDir()
	if err := store.AppendAudit(context.Background(), testEvent(1, "")); err != nil {
		t.Fatal(err)
	}
	exporter := NewExporter(store, Config{Directory: dir})
	if _, err := exporter.ExportPending(context.Background()); err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("paths=%v err=%v", paths, err)
	}
	if err := os.WriteFile(paths[0], []byte(`{"tampered":true}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(dir, ""); err == nil {
		t.Fatal("tampered file passed verification")
	}
}

func TestPurgeFilesHonorsRetention(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "audit-old.jsonl")
	newPath := filepath.Join(dir, "audit-new.jsonl")
	for _, path := range []string{oldPath, newPath} {
		if err := os.WriteFile(path, []byte("{}\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(path+".sha256", []byte("checksum\n"), 0o640)
	}
	now := time.Now().UTC()
	old := now.Add(-8 * 365 * 24 * time.Hour)
	if err := os.Chtimes(oldPath, old, old); err != nil {
		t.Fatal(err)
	}
	removed, err := PurgeFiles(dir, now.Add(-7*365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if _, err := os.Stat(oldPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired WORM file still exists")
	}
	if _, err := os.Stat(newPath); err != nil {
		t.Fatalf("retained WORM file missing: %v", err)
	}
}

func testEvent(seq int, batchID string) audit.Event {
	at := time.Date(2026, 12, 12, 12, 0, seq, 0, time.UTC)
	return audit.Event{
		EventID:       "e0000000-0000-4000-8000-00000000000" + string(rune('0'+seq)),
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "70000000-0000-4000-8000-000000000001",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     at,
		RecordedAt:    at,
		Payload:       []byte(`{"Subject_UUID":"a0000000-0000-4000-8000-000000000001","TTL_Seconds":300}`),
		BatchID:       batchID,
		Source:        "CA",
	}
}

func testBatch(t *testing.T, private ed25519.PrivateKey) *domain.AuditBatch {
	t.Helper()
	canonical := []byte(`{"batch_id":"b0000000-0000-4000-8000-000000000001","device_uuid":"d0000000-0000-4000-8000-000000000001","events":[],"sent_at":"2026-12-12T12:00:00Z"}`)
	signature, err := json.Marshal(audit.BatchSignature{
		Algorithm: "ED25519",
		KeyID:     "d0000000-0000-4000-8000-000000000001",
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
		SignedAt:  "2026-12-12T12:00:00Z",
		BatchHash: audit.SHA256Hex(canonical),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &domain.AuditBatch{
		BatchID:        "b0000000-0000-4000-8000-000000000001",
		DeviceUUID:     "d0000000-0000-4000-8000-000000000001",
		BatchHash:      audit.SHA256Hex(canonical),
		CanonicalBytes: canonical,
		Signature:      signature,
		Receipt:        []byte(`{}`),
		ReceivedAt:     time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}
}

func mustPKIX(t *testing.T, public ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
