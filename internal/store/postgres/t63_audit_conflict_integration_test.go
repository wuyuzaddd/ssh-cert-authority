package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

// T63/T64: an event_id that is already stored (same or different payload, same
// or another device, hot row or tombstone) or repeated inside one batch aborts
// the whole batch before the audit_batches row or any event is written. Only an
// exact same-batch_id canonical replay is a 202.
func TestIntegrationAuditEventConflictWritesNothing(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()

	firstKey, secondKey := t63Device(t, store, ctx, t58DeviceUUID, "cli-alice")
	secondUUID := "d0000000-0000-4000-8000-000000000002"
	t63DeviceWithKey(t, store, ctx, secondUUID, "cli-bob", secondKey)

	svc := domain.NewAuditService(store)

	// Seed one accepted event.
	seed := t63ParseBatch(t, firstKey, t58DeviceUUID, "b1000000-0000-4000-8000-000000000001",
		[]map[string]any{t58Event(0, 300)})
	if _, err := svc.IngestBatch(ctx, t63StoredDevice(t, store, ctx, t58DeviceUUID), seed); err != nil {
		t.Fatalf("seed ingest: %v", err)
	}
	seedSeq, seedHash := t63ChainHead(t, store, ctx)

	// Same event_id, different payload, preceded by a brand-new event: the
	// whole batch is rejected and nothing is written.
	conflict := t63ParseBatch(t, firstKey, t58DeviceUUID, "b1000000-0000-4000-8000-000000000002",
		[]map[string]any{t58Event(1, 300), t58Event(0, 301)})
	_, err := svc.IngestBatch(ctx, t63StoredDevice(t, store, ctx, t58DeviceUUID), conflict)
	if !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("conflict error = %v, want ErrAuditEventConflict", err)
	}
	t63RequireNoAuditWrite(t, store, ctx, conflict.BatchID, 1, seedSeq, seedHash)

	// The same event_id uploaded by another device also conflicts.
	crossDevice := t63ParseBatch(t, secondKey, secondUUID, "b1000000-0000-4000-8000-000000000003",
		[]map[string]any{t58Event(0, 300)})
	_, err = svc.IngestBatch(ctx, t63StoredDevice(t, store, ctx, secondUUID), crossDevice)
	if !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("cross-device error = %v, want ErrAuditEventConflict", err)
	}
	t63RequireNoAuditWrite(t, store, ctx, crossDevice.BatchID, 1, seedSeq, seedHash)

	// T64: an exact duplicate in a new batch is also a whole-batch conflict.
	duplicate := t63ParseBatch(t, firstKey, t58DeviceUUID, "b1000000-0000-4000-8000-000000000004",
		[]map[string]any{t58Event(0, 300)})
	_, err = svc.IngestBatch(ctx, t63StoredDevice(t, store, ctx, t58DeviceUUID), duplicate)
	if !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("duplicate error = %v, want ErrAuditEventConflict", err)
	}
	t63RequireNoAuditWrite(t, store, ctx, duplicate.BatchID, 1, seedSeq, seedHash)

	// A repeated event_id inside one batch conflicts even when the repeated
	// event is byte-identical, before the first occurrence is appended.
	repeated := t63ParseBatch(t, firstKey, t58DeviceUUID, "b1000000-0000-4000-8000-000000000005",
		[]map[string]any{t58Event(2, 300), t58Event(2, 300)})
	_, err = svc.IngestBatch(ctx, t63StoredDevice(t, store, ctx, t58DeviceUUID), repeated)
	if !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("in-batch duplicate error = %v, want ErrAuditEventConflict", err)
	}
	t63RequireNoAuditWrite(t, store, ctx, repeated.BatchID, 1, seedSeq, seedHash)

	// Duplicate and conflicting event_ids inside one batch are classified
	// before the insert as well.
	mixed := t63ParseBatch(t, firstKey, t58DeviceUUID, "b1000000-0000-4000-8000-000000000006",
		[]map[string]any{t58Event(3, 300), t58Event(3, 301)})
	_, err = svc.IngestBatch(ctx, t63StoredDevice(t, store, ctx, t58DeviceUUID), mixed)
	if !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("in-batch conflict error = %v, want ErrAuditEventConflict", err)
	}
	t63RequireNoAuditWrite(t, store, ctx, mixed.BatchID, 1, seedSeq, seedHash)
}

func t63Device(t *testing.T, store *postgres.Store, ctx context.Context, uuid, hostname string) (ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	_, first, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t63DeviceWithKey(t, store, ctx, uuid, hostname, first)
	return first, second
}

func t63DeviceWithKey(t *testing.T, store *postgres.Store, ctx context.Context, uuid, hostname string, private ed25519.PrivateKey) {
	t.Helper()
	device := &domain.Device{
		UUID:                uuid,
		Hostname:            hostname,
		Platform:            domain.PlatformLinux,
		ClientType:          domain.ClientTypeLinuxHeadless,
		SubjectUUID:         "a0000000-0000-4000-8000-000000000001",
		SigningPublicKeyPEM: t58PEM(t, private.Public().(ed25519.PublicKey)),
		CreatedAt:           time.Now().UTC(),
		UpdatedAt:           time.Now().UTC(),
	}
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
}

func t63StoredDevice(t *testing.T, store *postgres.Store, ctx context.Context, uuid string) *domain.Device {
	t.Helper()
	device, err := store.GetDevice(ctx, uuid)
	if err != nil {
		t.Fatal(err)
	}
	return device
}

func t63RequireNoAuditWrite(t *testing.T, store *postgres.Store, ctx context.Context, batchID string, wantEvents int, wantSeq int64, wantHash string) {
	t.Helper()
	var events int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != wantEvents {
		t.Fatalf("audit_events = %d, want %d", events, wantEvents)
	}
	if batchID != "" {
		var batches int
		if err := store.Pool().QueryRow(ctx,
			`SELECT count(*) FROM audit_batches WHERE batch_id = $1`, batchID).Scan(&batches); err != nil {
			t.Fatal(err)
		}
		if batches != 0 {
			t.Fatalf("conflicting batch %s wrote an audit_batches row", batchID)
		}
	}
	seq, hash := t63ChainHead(t, store, ctx)
	if seq != wantSeq || hash != wantHash {
		t.Fatalf("audit chain advanced to seq=%d hash=%s, want seq=%d hash=%s", seq, hash, wantSeq, wantHash)
	}
}

func t63ChainHead(t *testing.T, store *postgres.Store, ctx context.Context) (int64, string) {
	t.Helper()
	t162WaitAuditChainLinked(t, store)
	var seq int64
	var hash string
	if err := store.Pool().QueryRow(ctx,
		`SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).Scan(&seq, &hash); err != nil {
		t.Fatal(err)
	}
	return seq, hash
}

func t63ParseBatch(t *testing.T, private ed25519.PrivateKey, deviceUUID, batchID string, events []map[string]any) *audit.ParsedBatch {
	t.Helper()
	at := "2026-12-12T12:00:00Z"
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = event
	}
	payload := map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     at,
		"events":      eventValues,
	}
	canonical, err := audit.CanonicalizeValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     at,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     deviceUUID,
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

// T63: when two uploads pass the pre-flight event_id check concurrently, the
// losing append hits the audit_events primary key. That race is an event_id
// conflict (HTTP 422), not an internal error.
func TestIntegrationAuditEventUniqueViolationIsConflict(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	event := audit.Event{
		EventID:       "e9000000-0000-4000-8000-000000000001",
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "79000000-0000-4000-8000-000000000001",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     at,
		RecordedAt:    at,
		Payload:       []byte(`{"EventID":"e9000000-0000-4000-8000-000000000001"}`),
	}
	if err := store.AppendAudit(ctx, event); err != nil {
		t.Fatalf("first append: %v", err)
	}
	if err := store.AppendAudit(ctx, event); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("duplicate append error = %v, want ErrAuditEventConflict", err)
	}
	var events int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("audit_events = %d, want 1", events)
	}
}
