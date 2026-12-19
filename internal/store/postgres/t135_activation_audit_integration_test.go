package postgres_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

func t135PgActivationEvent(index int, result, eventTime, recordedAt string) map[string]any {
	event := t58Event(index, 300)
	event["EventType"] = "BREAK_GLASS_ACTIVATION"
	event["Certificate_Purpose"] = "BREAK_GLASS_CACHE"
	event["PublicKey_Fingerprint_SHA256"] = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	event["Break_Glass_Entitlement_ID"] = "bge-2026-12-15-001"
	event["Cached_Certificate_Serial"] = "1844674407370955162"
	event["Activation_Result"] = result
	event["Activation_Mode"] = "OFFLINE"
	event["Activation_Reason"] = "Primary CA outage; emergency maintenance access"
	event["Request_Origin"] = "BREAK_GLASS"
	event["EventTime"] = eventTime
	event["RecordedAt"] = recordedAt
	switch result {
	case "SUCCEEDED":
		event["Reauthenticated"] = true
		event["Explicit_Confirmed"] = true
		event["Reauth_Method"] = "WINDOWS_HELLO"
	case "FAILED":
		event["Failure_Reason"] = "Local re-authentication failed"
		event["Reauthenticated"] = false
		event["Explicit_Confirmed"] = false
	}
	return event
}

func t135PgParsedBatch(t *testing.T, private ed25519.PrivateKey, batchID, sentAt string, events []map[string]any) *audit.ParsedBatch {
	t.Helper()
	eventValues := make([]any, len(events))
	for i, event := range events {
		eventValues[i] = event
	}
	canonical, err := audit.CanonicalizeValue(map[string]any{
		"batch_id":    batchID,
		"device_uuid": t58DeviceUUID,
		"sent_at":     sentAt,
		"events":      eventValues,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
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
	})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := audit.ParseBatch(body)
	if err != nil {
		t.Fatalf("ParseBatch: %v", err)
	}
	return batch
}

func TestIntegrationT135ActivationAuditIngestExportReplay(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)
	sentAt := "2026-12-15T06:45:00Z"
	batch := t135PgParsedBatch(t, private, "b1350000-0000-4000-8000-000000000011", sentAt, []map[string]any{
		t135PgActivationEvent(0, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
		t135PgActivationEvent(1, "FAILED", "2026-12-15T06:30:10Z", "2026-12-15T06:30:12Z"),
		t135PgActivationEvent(2, "SUCCEEDED", "2024-01-01T00:00:00Z", "2026-12-15T06:30:20Z"),
	})
	result, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if result.Receipt.Accepted != 3 || len(result.Receipt.Rejected) != 0 {
		t.Fatalf("receipt = %+v, want accepted=3", result.Receipt)
	}

	var wrongVersion int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events WHERE projection_version <> $1`,
		audit.ProjectionVersionCurrent).Scan(&wrongVersion); err != nil {
		t.Fatal(err)
	}
	if wrongVersion != 0 {
		t.Fatalf("activation rows with non-current projection_version = %d", wrongVersion)
	}
	activationPayloads := t163ReadPayloads(t, store, `
		SELECT payload, payload_compact, payload_encoding FROM audit_events`)
	if len(activationPayloads) != 3 {
		t.Fatalf("audit payload rows = %d, want 3", len(activationPayloads))
	}
	for _, key := range []string{
		"Activation_Mode", "Activation_Reason", "Activation_Result",
		"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial",
		"Explicit_Confirmed", "Reauthenticated",
	} {
		var present int
		for _, raw := range activationPayloads {
			if strings.Contains(string(raw), `"`+key+`":`) {
				present++
			}
		}
		if present != 3 {
			t.Fatalf("payload key %s present in %d rows, want 3", key, present)
		}
	}
	var reauthMethod, failedReason int
	for _, raw := range activationPayloads {
		if strings.Contains(string(raw), `"Reauth_Method":`) {
			reauthMethod++
		}
		if strings.Contains(string(raw), `"Failure_Reason":`) {
			failedReason++
		}
	}
	if reauthMethod != 2 || failedReason != 1 {
		t.Fatalf("Reauth_Method rows = %d, want 2; Failure_Reason rows = %d, want 1",
			reauthMethod, failedReason)
	}
	events := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after activation ingest: %v", issue)
	}
	historical := events[2]
	if historical.EventTime.UTC() != time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("historical EventTime = %s, want 2024-01-01T00:00:00Z", historical.EventTime.UTC())
	}

	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 15, 7, 0, 0, 0, time.UTC) })
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if exported.Exported != 3 || exported.Failed != 0 || exported.Files != 1 {
		t.Fatalf("export result = %+v", exported)
	}
	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("VerifyDirectory: %v", err)
	}
	if len(files) != 1 || len(files[0].Records) != 3 {
		t.Fatalf("verified files/records = %d/%v, want 1/3", len(files), files)
	}
	var exportedEvent map[string]any
	if err := json.Unmarshal(files[0].Records[0].Event, &exportedEvent); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"Activation_Mode", "Activation_Reason", "Activation_Result",
		"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial",
		"Explicit_Confirmed", "Reauth_Method", "Reauthenticated",
	} {
		if _, ok := exportedEvent[key]; !ok {
			t.Fatalf("WORM export dropped activation field %s: %s", key, files[0].Records[0].Event)
		}
	}
	var failedEvent map[string]any
	if err := json.Unmarshal(files[0].Records[1].Event, &failedEvent); err != nil {
		t.Fatal(err)
	}
	if failedEvent["Failure_Reason"] != "Local re-authentication failed" {
		t.Fatalf("WORM export Failure_Reason = %v", failedEvent["Failure_Reason"])
	}

	head := t57ReadHead(t, store.Pool())
	replay, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Replayed || replay.Receipt.Accepted != 3 || len(replay.Receipt.Rejected) != 0 {
		t.Fatalf("replay result = %+v", replay)
	}
	var count int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("replay wrote events: count=%d", count)
	}
	if got := t57ReadHead(t, store.Pool()); got != head {
		t.Fatalf("replay changed chain head: got %+v want %+v", got, head)
	}
}

func TestIntegrationT135ActivationAuditTimingRejectionsPerEvent(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)
	sentAt := "2026-12-15T06:45:00Z"
	validActivation := t135PgActivationEvent(0, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z")
	eventAfterRecorded := t135PgActivationEvent(1, "SUCCEEDED", "2026-12-15T06:31:00Z", "2026-12-15T06:30:05Z")
	recordedAfterSent := t135PgActivationEvent(2, "FAILED", "2026-12-15T06:46:00Z", "2026-12-15T06:46:05Z")
	validPlain := t58Event(3, 300)
	batch := t135PgParsedBatch(t, private, "b1350000-0000-4000-8000-000000000012", sentAt, []map[string]any{
		validActivation, eventAfterRecorded, validPlain, recordedAfterSent,
	})
	result, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	receipt := result.Receipt
	if receipt.Accepted != 2 || len(receipt.Rejected) != 2 {
		t.Fatalf("receipt = %+v, want accepted=2 rejected=2", receipt)
	}
	first, second := receipt.Rejected[0], receipt.Rejected[1]
	if first.EventID != eventAfterRecorded["EventID"] || first.Code != "VALIDATION_FAILED" ||
		!strings.Contains(first.Message, "EventTime") || !strings.Contains(first.Message, "RecordedAt") ||
		len(first.Message) > 512 {
		t.Fatalf("first rejection = %+v", first)
	}
	if second.EventID != recordedAfterSent["EventID"] || second.Code != "VALIDATION_FAILED" ||
		!strings.Contains(second.Message, "RecordedAt") || !strings.Contains(second.Message, "sent_at") ||
		len(second.Message) > 512 {
		t.Fatalf("second rejection = %+v", second)
	}

	var stored int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 2 {
		t.Fatalf("audit_events = %d, want 2", stored)
	}
	for _, rejectedID := range []string{first.EventID, second.EventID} {
		var events, tombstones int
		if err := store.Pool().QueryRow(ctx, `
			SELECT count(*) FROM audit_events WHERE event_id = $1`, rejectedID).Scan(&events); err != nil {
			t.Fatal(err)
		}
		if err := store.Pool().QueryRow(ctx, `
			SELECT count(*) FROM audit_event_tombstones WHERE event_id = $1`, rejectedID).Scan(&tombstones); err != nil {
			t.Fatal(err)
		}
		if events != 0 || tombstones != 0 {
			t.Fatalf("rejected event %s wrote events=%d tombstones=%d", rejectedID, events, tombstones)
		}
		for _, acceptedID := range []string{validActivation["EventID"].(string), validPlain["EventID"].(string)} {
			if rejectedID == acceptedID {
				t.Fatalf("rejected/accept collision %s", rejectedID)
			}
		}
	}
	events := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after mixed batch: %v", issue)
	}

	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 15, 7, 0, 0, 0, time.UTC) })
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export mixed batch: %v", err)
	}
	if exported.Exported != 2 || exported.Failed != 0 || exported.Files != 1 {
		t.Fatalf("mixed export result = %+v, want exported=2 files=1", exported)
	}
	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("VerifyDirectory mixed batch: %v", err)
	}
	if len(files) != 1 || len(files[0].Records) != 2 {
		t.Fatalf("verified mixed files/records = %d/%d, want 1/2", len(files), len(files[0].Records))
	}
	if got := files[0].Header.RejectedEventIDs; len(got) != 2 ||
		got[0] != first.EventID || got[1] != second.EventID {
		t.Fatalf("exported rejected_event_ids = %v, want [%s %s]", got, first.EventID, second.EventID)
	}
	for _, record := range files[0].Records {
		var exportedEvent map[string]any
		if err := json.Unmarshal(record.Event, &exportedEvent); err != nil {
			t.Fatal(err)
		}
		if exportedEvent["EventID"] == first.EventID || exportedEvent["EventID"] == second.EventID {
			t.Fatalf("rejected event %v was exported", exportedEvent["EventID"])
		}
	}

	storedBatch, err := store.GetAuditBatch(ctx, batch.BatchID)
	if err != nil {
		t.Fatalf("GetAuditBatch: %v", err)
	}
	var storedReceipt domain.AuditBatchReceipt
	if err := json.Unmarshal(storedBatch.Receipt, &storedReceipt); err != nil {
		t.Fatal(err)
	}
	if storedReceipt.Accepted != 2 || len(storedReceipt.Rejected) != 2 ||
		storedReceipt.Rejected[0].EventID != first.EventID ||
		storedReceipt.Rejected[1].EventID != second.EventID {
		t.Fatalf("stored receipt = %+v", storedReceipt)
	}

	head := t57ReadHead(t, store.Pool())
	replay, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Replayed || replay.Receipt.Accepted != 2 || len(replay.Receipt.Rejected) != 2 ||
		replay.Receipt.Rejected[0].EventID != first.EventID ||
		replay.Receipt.Rejected[1].EventID != second.EventID ||
		replay.Receipt.Rejected[0].Message != first.Message ||
		replay.Receipt.Rejected[1].Message != second.Message {
		t.Fatalf("replay receipt = %+v, want original %+v", replay.Receipt, receipt)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 2 {
		t.Fatalf("replay wrote events: %d", stored)
	}
	if got := t57ReadHead(t, store.Pool()); got != head {
		t.Fatalf("replay changed chain head: %+v vs %+v", got, head)
	}
}

func TestIntegrationT135ActivationAuditAllRejectedBatch(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)
	batch := t135PgParsedBatch(t, private, "b1350000-0000-4000-8000-000000000013",
		"2026-12-15T06:45:00Z", []map[string]any{
			t135PgActivationEvent(0, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z"),
		})
	result, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if result.Receipt.Accepted != 0 || len(result.Receipt.Rejected) != 1 {
		t.Fatalf("receipt = %+v, want accepted=0 rejected=1", result.Receipt)
	}
	message := result.Receipt.Rejected[0].Message
	for _, field := range []string{"EventTime", "RecordedAt", "sent_at"} {
		if !strings.Contains(message, field) {
			t.Fatalf("message = %q, want %s", message, field)
		}
	}
	var events, batches int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_batches WHERE batch_id = $1`,
		batch.BatchID).Scan(&batches); err != nil {
		t.Fatal(err)
	}
	if events != 0 || batches != 1 {
		t.Fatalf("all-rejected stored events=%d batches=%d, want 0/1", events, batches)
	}
	if head := t57ReadHead(t, store.Pool()); head.LastSeq != 0 || head.LastHash != audit.GenesisHash {
		t.Fatalf("all-rejected batch advanced chain: %+v", head)
	}
	replay, err := svc.IngestBatch(ctx, device, batch)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Replayed || replay.Receipt.Accepted != 0 || len(replay.Receipt.Rejected) != 1 ||
		replay.Receipt.Rejected[0].Message != message {
		t.Fatalf("replay = %+v, want same receipt", replay)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 0 {
		t.Fatalf("replay wrote events: %d", events)
	}
	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 15, 7, 0, 0, 0, time.UTC) })
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if exported.Exported != 0 || exported.Files != 0 {
		t.Fatalf("all-rejected batch exported %+v, want no files", exported)
	}
}

func TestIntegrationT135ActivationAuditDuplicateConflictPrecedence(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)
	seed := t135PgParsedBatch(t, private, "b1350000-0000-4000-8000-000000000014",
		"2026-12-15T06:45:00Z", []map[string]any{
			t135PgActivationEvent(0, "SUCCEEDED", "2026-12-15T06:30:00Z", "2026-12-15T06:30:05Z"),
		})
	if _, err := svc.IngestBatch(ctx, device, seed); err != nil {
		t.Fatalf("seed ingest: %v", err)
	}
	head := t57ReadHead(t, store.Pool())

	conflictEvent := t135PgActivationEvent(0, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z")
	conflict := t135PgParsedBatch(t, private, "b1350000-0000-4000-8000-000000000015",
		"2026-12-15T06:45:00Z", []map[string]any{conflictEvent})
	if _, err := svc.IngestBatch(ctx, device, conflict); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("stored duplicate with time violation = %v, want ErrAuditEventConflict", err)
	}
	if _, err := store.GetAuditBatch(ctx, conflict.BatchID); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("conflict batch wrote a row: %v", err)
	}

	first := t135PgActivationEvent(4, "SUCCEEDED", "2026-12-15T06:46:00Z", "2026-12-15T06:45:30Z")
	second := t135PgActivationEvent(4, "SUCCEEDED", "2026-12-15T06:47:00Z", "2026-12-15T06:45:40Z")
	repeated := t135PgParsedBatch(t, private, "b1350000-0000-4000-8000-000000000016",
		"2026-12-15T06:45:00Z", []map[string]any{first, second})
	if _, err := svc.IngestBatch(ctx, device, repeated); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("in-batch duplicate with time violation = %v, want ErrAuditEventConflict", err)
	}
	if _, err := store.GetAuditBatch(ctx, repeated.BatchID); !errors.Is(err, domain.ErrAuditBatchNotFound) {
		t.Fatalf("repeated batch wrote a row: %v", err)
	}
	var events int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("audit_events = %d, want 1 seeded", events)
	}
	if got := t57ReadHead(t, store.Pool()); got != head {
		t.Fatalf("conflict advanced chain head: %+v vs %+v", got, head)
	}
}

func t135ScratchBeforeV3Projection(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	store, _ := integrationStore(t)
	ctx := context.Background()
	schema := fmt.Sprintf("t135_proj_%d", time.Now().UnixNano())
	if _, err := store.Pool().Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = store.Pool().Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `
		CREATE TABLE schema_migrations (
			version    text PRIMARY KEY,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		t.Fatalf("create scratch schema_migrations: %v", err)
	}
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && entry.Name() < "0017" {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		body, err := os.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name); err != nil {
			t.Fatalf("record %s: %v", name, err)
		}
	}
	return pool, schema
}

func t135ScratchStore(t *testing.T, schema string) *postgres.Store {
	t.Helper()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	store, err := postgres.Open(context.Background(), dsn+sep+"search_path="+url.QueryEscape(schema))
	if err != nil {
		t.Fatalf("open scratch store: %v", err)
	}
	t.Cleanup(store.Close)
	return store
}

func TestIntegrationT135ProjectionV3MigrationPreservesV1AndV2(t *testing.T) {
	pool, schema := t135ScratchBeforeV3Projection(t)
	ctx := context.Background()
	at := func(seq int) time.Time {
		return time.Date(2026, 12, 15, 8, 0, seq, 0, time.UTC)
	}
	common := `"Subject_UUID":"22222222-2222-4222-8222-222222222222","Subject_Account":"alice@example.com","Subject_Type":"HUMAN","ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001","Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10","Target_UUID":"80000000-0000-4000-8000-000000000001","Target_Hostname":"prod-db","Target_IP":"10.0.0.20","App_Context":"ssh","App_Context_Source":"DECLARED","Principals":["alice"],"TTL_Seconds":300`
	insert := func(seq int, version int, eventType audit.EventType, payload string) string {
		event := audit.Event{
			EventID:           fmt.Sprintf("c1350000-0000-4000-8000-%012d", seq),
			SchemaVersion:     audit.SchemaVersion,
			RequestID:         "11111111-1111-4111-8111-111111111111",
			EventType:         eventType,
			EventTime:         at(seq),
			RecordedAt:        at(seq),
			Payload:           []byte(payload),
			ProjectionVersion: version,
		}
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		prev := audit.GenesisHash
		if seq > 1 {
			if err := pool.QueryRow(ctx, `SELECT record_hash FROM audit_events WHERE chain_seq = $1`, seq-1).Scan(&prev); err != nil {
				t.Fatal(err)
			}
		}
		hash, err := audit.RecordHash(projected, prev)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, projection_version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'PENDING',$11)`,
			event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
			event.EventTime, event.RecordedAt, event.Payload, seq, prev, hash, version); err != nil {
			t.Fatalf("insert seed row %d: %v", seq, err)
		}
		if _, err := pool.Exec(ctx, `
			UPDATE audit_chain SET last_seq = $1, last_hash = $2 WHERE id = 1`, seq, hash); err != nil {
			t.Fatal(err)
		}
		return hash
	}
	v1Payload := `{` + common + `,"Request_Origin":"CLI","Grant_ID":"not-a-uuid","Activation_Reason":"ignored-v1"}`
	v2Payload := `{` + common + `,"Request_Origin":"CLI","Grant_ID":"f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b","Grant_Type":"LOCAL_GRANT","Local_Grant_Status":"VERIFIED","Activation_Reason":"ignored-v2"}`
	v1Hash := insert(1, audit.ProjectionVersionLegacy, audit.EventTypeRequestReceived, v1Payload)
	v2Hash := insert(2, audit.ProjectionVersionV14, audit.EventTypeRequestReceived, v2Payload)

	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 0017: %v", err)
	}
	rows, err := pool.Query(ctx, `SELECT chain_seq, record_hash, projection_version FROM audit_events ORDER BY chain_seq`)
	if err != nil {
		t.Fatal(err)
	}
	var versions []int
	var hashes []string
	for rows.Next() {
		var seq int64
		var hash string
		var version int
		if err := rows.Scan(&seq, &hash, &version); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		versions = append(versions, version)
		hashes = append(hashes, hash)
	}
	rows.Close()
	if len(versions) != 2 || versions[0] != 1 || versions[1] != 2 {
		t.Fatalf("projection versions after 0017 = %v, want [1 2]", versions)
	}
	if hashes[0] != v1Hash || hashes[1] != v2Hash {
		t.Fatalf("0017 rewrote historical hashes: got %v want [%s %s]", hashes, v1Hash, v2Hash)
	}

	store := t135ScratchStore(t, schema)
	newEvent := audit.Event{
		EventID:       "c1350000-0000-4000-8000-000000000003",
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "11111111-1111-4111-8111-111111111111",
		EventType:     audit.EventTypeBreakGlassActivation,
		EventTime:     at(3),
		RecordedAt:    at(3),
		Payload: []byte(`{` + common + `,` +
			`"Request_Origin":"BREAK_GLASS",` +
			`"Certificate_Purpose":"BREAK_GLASS_CACHE",` +
			`"PublicKey_Fingerprint_SHA256":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",` +
			`"Break_Glass_Entitlement_ID":"bge-2026-12-15-001",` +
			`"Cached_Certificate_Serial":"1844674407370955162",` +
			`"Activation_Mode":"OFFLINE","Activation_Reason":"Primary CA outage",` +
			`"Activation_Result":"SUCCEEDED","Reauthenticated":true,` +
			`"Explicit_Confirmed":true,"Reauth_Method":"WINDOWS_HELLO"}`),
	}
	if err := store.WithTx(ctx, func(repo domain.Repository) error {
		return repo.AppendAudit(ctx, newEvent)
	}); err != nil {
		t.Fatalf("append new v3 row: %v", err)
	}
	var newVersion int
	if err := pool.QueryRow(ctx,
		`SELECT projection_version FROM audit_events WHERE event_id = $1`, newEvent.EventID).
		Scan(&newVersion); err != nil {
		t.Fatal(err)
	}
	if newVersion != audit.ProjectionVersionCurrent {
		t.Fatalf("new row projection_version = %d, want %d", newVersion, audit.ProjectionVersionCurrent)
	}
	reasonRows, err := pool.Query(ctx, `
		SELECT payload, payload_compact, payload_encoding FROM audit_events WHERE event_id = $1`,
		newEvent.EventID)
	if err != nil {
		t.Fatal(err)
	}
	var reasonLegacy, reasonCompact []byte
	var reasonEnc int16
	if !reasonRows.Next() {
		reasonRows.Close()
		t.Fatal("new row payload missing")
	}
	if err := reasonRows.Scan(&reasonLegacy, &reasonCompact, &reasonEnc); err != nil {
		reasonRows.Close()
		t.Fatal(err)
	}
	reasonRows.Close()
	reasonRaw, err := postgres.DecodeStoredAuditPayload(reasonEnc, reasonCompact, reasonLegacy)
	if err != nil {
		t.Fatal(err)
	}
	var reasonBody map[string]any
	if err := json.Unmarshal(reasonRaw, &reasonBody); err != nil {
		t.Fatal(err)
	}
	activationReason, _ := reasonBody["Activation_Reason"].(string)
	if activationReason != "Primary CA outage" {
		t.Fatalf("v3 payload Activation_Reason = %q", activationReason)
	}
	events := t57ReadEvents(t, pool)
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3", len(events))
	}
	for index, version := range []int{1, 2, 3} {
		projected, err := audit.ProjectEvent(events[index])
		if err != nil {
			t.Fatalf("project row %d: %v", index, err)
		}
		hasReason := strings.Contains(string(projected), `"Activation_Reason"`)
		if version == 3 && !hasReason {
			t.Fatalf("v3 projection dropped Activation_Reason: %s", projected)
		}
		if version < 3 && hasReason {
			t.Fatalf("v%d projection kept v1.5 Activation_Reason: %s", version, projected)
		}
	}
	if events[0].EventType != audit.EventTypeRequestReceived || events[1].EventType != audit.EventTypeRequestReceived ||
		events[2].EventType != audit.EventTypeBreakGlassActivation {
		t.Fatalf("unexpected event types: %s/%s/%s", events[0].EventType, events[1].EventType, events[2].EventType)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("mixed v1/v2/v3 chain failed verification: %v", issue)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, projection_version)
		VALUES ('c1350000-0000-4000-8000-0000000000ff',$1,$2,$3,$4,$4,'{}'::jsonb,99,
			$5,$5,'PENDING',4)`,
		audit.SchemaVersion, "11111111-1111-4111-8111-111111111111",
		string(audit.EventTypeRequestReceived), at(4), strings.Repeat("0", 64)); err == nil {
		t.Fatal("projection_version=4 was accepted by the 0017 check constraint")
	}
}
