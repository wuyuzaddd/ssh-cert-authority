package domain_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

func t135DomainEvent(index int, activation bool, result, eventTime, recordedAt string) map[string]any {
	event := map[string]any{
		"SchemaVersion":      "1.0",
		"EventID":            fmt.Sprintf("e1350000-0000-4000-8000-%012d", index+1),
		"RequestID":          fmt.Sprintf("71350000-0000-4000-8000-%012d", index+1),
		"EventType":          "REQUEST_RECEIVED",
		"EventTime":          eventTime,
		"RecordedAt":         recordedAt,
		"ConnectionMode":     "DIRECT",
		"Subject_UUID":       "a1350000-0000-4000-8000-000000000001",
		"Subject_Account":    "alice@example.com",
		"Subject_Type":       "HUMAN",
		"Initiator_UUID":     "c1350000-0000-4000-8000-000000000001",
		"Initiator_Hostname": "cli-alice",
		"Initiator_IP":       "10.0.0.10",
		"Target_UUID":        "81350000-0000-4000-8000-000000000001",
		"Target_Hostname":    "prod-db",
		"Target_IP":          "10.0.0.20",
		"App_Context":        "ssh",
		"App_Context_Source": "DECLARED",
		"Principals":         []any{"alice"},
		"TTL_Seconds":        300,
		"Request_Origin":     "CLI",
	}
	if !activation {
		return event
	}
	event["EventType"] = "BREAK_GLASS_ACTIVATION"
	event["Certificate_Purpose"] = "BREAK_GLASS_CACHE"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	event["Break_Glass_Entitlement_ID"] = "bge-2026-12-15-001"
	event["Cached_Certificate_Serial"] = "1844674407370955162"
	event["Activation_Result"] = result
	event["Activation_Mode"] = "OFFLINE"
	event["Activation_Reason"] = "Primary CA outage; emergency maintenance access"
	event["Request_Origin"] = "BREAK_GLASS"
	if result == "SUCCEEDED" {
		event["Reauthenticated"] = true
		event["Explicit_Confirmed"] = true
		event["Reauth_Method"] = "WINDOWS_HELLO"
	} else {
		event["Failure_Reason"] = "Local re-authentication failed"
		event["Reauthenticated"] = false
		event["Explicit_Confirmed"] = false
	}
	return event
}

func t135ParsedBatch(t *testing.T, private ed25519.PrivateKey, deviceUUID, batchID, sentAt string, events []map[string]any) *audit.ParsedBatch {
	t.Helper()
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = event
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      eventValues,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAt,
		"events":      events,
		"signature": map[string]any{
			"algorithm":  "ED25519",
			"key_id":     deviceUUID,
			"signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(private, canonical)),
			"signed_at":  sentAt,
			"batch_hash": audit.SHA256Hex(canonical),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := audit.ParseBatch(raw)
	if err != nil {
		t.Fatalf("ParseBatch: %v", err)
	}
	return batch
}

func t135Device(t *testing.T) (*domain.Device, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &domain.Device{
		UUID:                "d1350000-0000-4000-8000-000000000001",
		SigningPublicKeyPEM: t68PEM(t, public),
	}, private
}

func TestT135IngestBatchActivationTimingRejectionsAndReplay(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	service := domain.NewAuditService(store)
	device, private := t135Device(t)
	sentAt := "2026-12-15T06:45:00Z"
	batch := t135ParsedBatch(t, private, device.UUID, "b1350000-0000-4000-8000-000000000001", sentAt, []map[string]any{
		t135DomainEvent(0, true, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
		t135DomainEvent(1, true, "SUCCEEDED", "2026-12-15T06:31:00Z", "2026-12-15T06:30:05Z"),
		t135DomainEvent(2, false, "", "2026-12-15T06:30:00Z", "2026-12-15T06:30:00Z"),
		t135DomainEvent(3, true, "FAILED", "2026-12-15T06:46:00Z", "2026-12-15T06:46:05Z"),
	})
	result, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	if result.Replayed || result.Receipt.Accepted != 2 || len(result.Receipt.Rejected) != 2 {
		t.Fatalf("receipt = %+v, want accepted=2 rejected=2", result.Receipt)
	}
	first, second := result.Receipt.Rejected[0], result.Receipt.Rejected[1]
	if first.EventID != "e1350000-0000-4000-8000-000000000002" || first.Code != "VALIDATION_FAILED" ||
		!strings.Contains(first.Message, "EventTime") || !strings.Contains(first.Message, "RecordedAt") {
		t.Fatalf("first rejection = %+v", first)
	}
	if second.EventID != "e1350000-0000-4000-8000-000000000004" || second.Code != "VALIDATION_FAILED" ||
		!strings.Contains(second.Message, "RecordedAt") || !strings.Contains(second.Message, "sent_at") {
		t.Fatalf("second rejection = %+v", second)
	}
	events := store.Events()
	if len(events) != 2 {
		t.Fatalf("stored events = %d, want 2", len(events))
	}
	if events[0].EventID != "e1350000-0000-4000-8000-000000000001" ||
		events[1].EventID != "e1350000-0000-4000-8000-000000000003" {
		t.Fatalf("accepted event order = %s, %s", events[0].EventID, events[1].EventID)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
	}
	if _, _, err := store.GetAuditEvent(ctx, "e1350000-0000-4000-8000-000000000002"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("rejected event stored: %v", err)
	}
	storedBatch, err := store.GetAuditBatch(ctx, "b1350000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatalf("GetAuditBatch: %v", err)
	}
	var storedReceipt domain.AuditBatchReceipt
	if err := json.Unmarshal(storedBatch.Receipt, &storedReceipt); err != nil {
		t.Fatal(err)
	}
	if storedReceipt.Accepted != 2 || len(storedReceipt.Rejected) != 2 {
		t.Fatalf("stored receipt = %+v", storedReceipt)
	}

	replay, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Replayed || replay.Receipt.Accepted != 2 || len(replay.Receipt.Rejected) != 2 ||
		replay.Receipt.Rejected[0].EventID != first.EventID ||
		replay.Receipt.Rejected[1].EventID != second.EventID {
		t.Fatalf("replay result = %+v, want original receipt", replay)
	}
	if len(store.Events()) != 2 {
		t.Fatalf("replay wrote events: %d", len(store.Events()))
	}
}

func TestT135IngestBatchAllRejectedStillStoresReceipt(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	service := domain.NewAuditService(store)
	device, private := t135Device(t)
	batch := t135ParsedBatch(t, private, device.UUID, "b1350000-0000-4000-8000-000000000002",
		"2026-12-15T06:45:00Z", []map[string]any{
			t135DomainEvent(0, true, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z"),
		})
	result, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	if result.Receipt.Accepted != 0 || len(result.Receipt.Rejected) != 1 {
		t.Fatalf("receipt = %+v, want accepted=0 rejected=1", result.Receipt)
	}
	if len(store.Events()) != 0 {
		t.Fatalf("stored events = %d, want 0", len(store.Events()))
	}
	if _, err := store.GetAuditBatch(ctx, "b1350000-0000-4000-8000-000000000002"); err != nil {
		t.Fatalf("all-rejected batch row missing: %v", err)
	}
	if head := store.ChainHead(); head.LastSeq != 0 || head.LastHash != audit.GenesisHash {
		t.Fatalf("all-rejected batch advanced chain: %+v", head)
	}
	replay, err := service.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Replayed || replay.Receipt.Accepted != 0 || len(replay.Receipt.Rejected) != 1 {
		t.Fatalf("replay = %+v", replay)
	}
}

func TestT135IngestBatchDuplicateConflictPrecedesTimingRejection(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	service := domain.NewAuditService(store)
	device, private := t135Device(t)

	seed := t135ParsedBatch(t, private, device.UUID, "b1350000-0000-4000-8000-000000000003",
		"2026-12-15T06:45:00Z", []map[string]any{
			t135DomainEvent(0, true, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
		})
	if _, err := service.IngestBatch(ctx, device, seed); err != nil {
		t.Fatalf("seed ingest: %v", err)
	}
	conflictEvent := t135DomainEvent(0, true, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z")
	conflict := t135ParsedBatch(t, private, device.UUID, "b1350000-0000-4000-8000-000000000004",
		"2026-12-15T06:45:00Z", []map[string]any{conflictEvent})
	if _, err := service.IngestBatch(ctx, device, conflict); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("stored duplicate with time violation = %v, want ErrAuditEventConflict", err)
	}
	if _, err := store.GetAuditBatch(ctx, conflict.BatchID); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("conflicting batch wrote a row: %v", err)
	}
	if len(store.Events()) != 1 {
		t.Fatalf("events = %d, want 1", len(store.Events()))
	}

	first := t135DomainEvent(4, true, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z")
	second := t135DomainEvent(4, true, "SUCCEEDED", "2026-12-15T06:47:00Z", "2026-12-15T06:45:40Z")
	repeated := t135ParsedBatch(t, private, device.UUID, "b1350000-0000-4000-8000-000000000005",
		"2026-12-15T06:45:00Z", []map[string]any{first, second})
	if _, err := service.IngestBatch(ctx, device, repeated); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("in-batch duplicate with time violations = %v, want ErrAuditEventConflict", err)
	}
	if _, err := store.GetAuditBatch(ctx, repeated.BatchID); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("repeated batch wrote a row: %v", err)
	}
	if len(store.Events()) != 1 {
		t.Fatalf("events = %d, want 1", len(store.Events()))
	}
}
