package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// T163: compact internal payload storage must materially shrink per-event
// storage, and exporting a full batch/CA set must not issue per-row UPDATEs or
// create dead tuples on audit_events.
func TestIntegrationT163CompactStorageAndNoPerEventExportUpdate(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)

	const (
		batchCount = 4
		batchSize  = 500
		caCount    = 20
	)
	total := batchCount*batchSize + caCount
	for b := 0; b < batchCount; b++ {
		events := make([]map[string]any, batchSize)
		for i := range events {
			events[i] = t58Event(b*batchSize+i, 300)
		}
		batchID := fmt.Sprintf("b1630000-0000-4000-8000-%012d", b+1)
		batch := t58ParseBatch(t, private, batchID, events)
		if _, err := svc.IngestBatch(ctx, device, batch); err != nil {
			t.Fatalf("ingest batch %d: %v", b, err)
		}
	}
	for i := 0; i < caCount; i++ {
		event := t57PostgresEvent(9000 + i)
		event.Source = "CA"
		if err := store.WithTx(ctx, func(repo domain.Repository) error {
			return repo.AppendAudit(ctx, event)
		}); err != nil {
			t.Fatalf("append CA event %d: %v", i, err)
		}
	}
	t162WaitAuditChainLinked(t, store)

	var eventRows int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&eventRows); err != nil {
		t.Fatal(err)
	}
	if eventRows != total {
		t.Fatalf("audit_events rows = %d, want %d", eventRows, total)
	}
	var legacyPayloadRows, compactPayloadRows int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE payload IS NOT NULL),
		       count(*) FILTER (WHERE payload_compact IS NOT NULL AND payload IS NULL
		                          AND payload_encoding IN (1,2))
		FROM audit_events`).Scan(&legacyPayloadRows, &compactPayloadRows); err != nil {
		t.Fatal(err)
	}
	if legacyPayloadRows != 0 || compactPayloadRows != total {
		t.Fatalf("payload storage legacy=%d compact=%d, want 0/%d",
			legacyPayloadRows, compactPayloadRows, total)
	}

	// Measure live compact storage (VACUUM FULL removes the linker's
	// insert+link dead versions so the assertion is about the stored row/index
	// format, not historical heap pages from asynchronous chaining).
	if _, err := store.Pool().Exec(ctx, `VACUUM (FULL, ANALYZE) audit_events`); err != nil {
		t.Fatalf("vacuum full audit_events: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `VACUUM (FULL, ANALYZE) audit_export_ranges`); err != nil {
		t.Fatalf("vacuum full audit_export_ranges: %v", err)
	}
	var eventsBytes, indexBytes, rangeBytes, rangeIndexBytes int64
	if err := store.Pool().QueryRow(ctx, `
		SELECT pg_relation_size('audit_events'),
		       pg_indexes_size('audit_events'),
		       pg_relation_size('audit_export_ranges'),
		       pg_indexes_size('audit_export_ranges')`).
		Scan(&eventsBytes, &indexBytes, &rangeBytes, &rangeIndexBytes); err != nil {
		t.Fatal(err)
	}
	bytesPerEvent := float64(eventsBytes+indexBytes+rangeBytes+rangeIndexBytes) / float64(total)
	t.Logf("T163 storage: audit_events heap=%d index=%d ranges heap=%d index=%d bytes/event=%.1f for %d events",
		eventsBytes, indexBytes, rangeBytes, rangeIndexBytes, bytesPerEvent, total)
	if bytesPerEvent > 900 {
		t.Fatalf("compact audit storage = %.1f bytes/event, want <= 900", bytesPerEvent)
	}
	var rangeCount int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_export_ranges`).Scan(&rangeCount); err != nil {
		t.Fatal(err)
	}
	if rangeCount > batchCount+caCount {
		t.Fatalf("export ranges = %d for %d events; expected batch/range granularity", rangeCount, total)
	}

	// Deterministic per-row update proof: install an AFTER UPDATE trigger on
	// audit_events (only after the linker has finished) and fingerprint each
	// row's physical tuple identity + xmin. Export must leave both unchanged.
	if _, err := store.Pool().Exec(ctx, `
		DROP TRIGGER IF EXISTS t163_audit_update_probe ON audit_events;
		DROP FUNCTION IF EXISTS t163_audit_update_probe_fn();
		DROP TABLE IF EXISTS t163_audit_update_probe;
		CREATE TABLE t163_audit_update_probe (id integer PRIMARY KEY, updates bigint NOT NULL);
		INSERT INTO t163_audit_update_probe VALUES (1, 0);
		CREATE FUNCTION t163_audit_update_probe_fn() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			UPDATE t163_audit_update_probe SET updates = updates + 1 WHERE id = 1;
			RETURN NEW;
		END $$;
		CREATE TRIGGER t163_audit_update_probe
			AFTER UPDATE ON audit_events FOR EACH ROW
			EXECUTE FUNCTION t163_audit_update_probe_fn();`); err != nil {
		t.Fatalf("install audit update probe: %v", err)
	}
	t.Cleanup(func() {
		_, _ = store.Pool().Exec(context.Background(), `
			DROP TRIGGER IF EXISTS t163_audit_update_probe ON audit_events;
			DROP FUNCTION IF EXISTS t163_audit_update_probe_fn();
			DROP TABLE IF EXISTS t163_audit_update_probe;`)
	})
	var rowFingerprintBefore string
	if err := store.Pool().QueryRow(ctx, `
		SELECT md5(string_agg(event_id::text || ':' || ctid::text || ':' || xmin::text, ',' ORDER BY event_id))
		FROM audit_events`).Scan(&rowFingerprintBefore); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return now })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if result.Exported != total || result.Failed != 0 {
		t.Fatalf("export result = %+v, want exported=%d failed=0", result, total)
	}
	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("verify exported directory: %v", err)
	}
	if len(files) < batchCount {
		t.Fatalf("verified export files = %d, want at least %d batch files", len(files), batchCount)
	}

	var observedUpdates int64
	if err := store.Pool().QueryRow(ctx, `
		SELECT updates FROM t163_audit_update_probe WHERE id = 1`).Scan(&observedUpdates); err != nil {
		t.Fatal(err)
	}
	if observedUpdates != 0 {
		t.Fatalf("export issued %d audit_events row UPDATE(s), want 0", observedUpdates)
	}
	var rowFingerprintAfter string
	if err := store.Pool().QueryRow(ctx, `
		SELECT md5(string_agg(event_id::text || ':' || ctid::text || ':' || xmin::text, ',' ORDER BY event_id))
		FROM audit_events`).Scan(&rowFingerprintAfter); err != nil {
		t.Fatal(err)
	}
	if rowFingerprintAfter != rowFingerprintBefore {
		t.Fatal("export changed audit_events physical row identity/xmin")
	}
	var legacyPublished int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE outbox_state <> 'PENDING' OR published_at IS NOT NULL
		   OR worm_attempts <> 0 OR last_error <> ''`).Scan(&legacyPublished); err != nil {
		t.Fatal(err)
	}
	if legacyPublished != 0 {
		t.Fatalf("export rewrote %d legacy audit_events outbox rows, want 0", legacyPublished)
	}
	var publishedCoverage int
	if err := store.Pool().QueryRow(ctx, `
		SELECT COALESCE(sum(end_seq - start_seq + 1), 0)
		FROM audit_export_ranges WHERE state = 'PUBLISHED'`).Scan(&publishedCoverage); err != nil {
		t.Fatal(err)
	}
	if publishedCoverage != total {
		t.Fatalf("published range coverage = %d, want %d", publishedCoverage, total)
	}
}

type t163Scratch struct {
	pool   *pgxpool.Pool
	schema string
}

func t163ScratchBefore0026(t *testing.T) *t163Scratch {
	t.Helper()
	return t163ScratchBeforeMigration(t, "0026")
}

func t163ScratchBeforeMigration(t *testing.T, cutoff string) *t163Scratch {
	t.Helper()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	store, _ := integrationStore(t)
	ctx := context.Background()
	schema := fmt.Sprintf("t163_mig_%d", time.Now().UnixNano())
	if _, err := store.Pool().Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = store.Pool().Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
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
			version text PRIMARY KEY,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		t.Fatalf("create scratch schema_migrations: %v", err)
	}
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && entry.Name() < cutoff {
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
			t.Fatal(err)
		}
	}
	return &t163Scratch{pool: pool, schema: schema}
}

func t163Event(seq int64, at time.Time) audit.Event {
	return audit.Event{
		EventID:       fmt.Sprintf("e1630000-0000-4000-8000-%012d", seq),
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "71111111-1111-4111-8111-111111111111",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     at,
		RecordedAt:    at,
		Payload: []byte(`{"App_Context":"ssh","App_Context_Source":"DECLARED",` +
			`"ConnectionMode":"DIRECT","EventType":"REQUEST_RECEIVED",` +
			`"Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10",` +
			`"Initiator_Platform":"LINUX","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
			`"Principals":["alice"],"Request_Origin":"CLI",` +
			`"Subject_Account":"alice@example.com","Subject_Type":"HUMAN",` +
			`"Subject_UUID":"a0000000-0000-4000-8000-000000000001",` +
			`"TTL_Seconds":300,"Target_Hostname":"prod-db","Target_IP":"10.0.0.20",` +
			`"Target_UUID":"80000000-0000-4000-8000-000000000001"}`),
	}
}

func t163Hash(t *testing.T, event audit.Event, prev string) string {
	t.Helper()
	projected, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := audit.RecordHash(projected, prev)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

// T163: migration 0026 upgrades legacy JSONB/bytea rows, backfills ranges from
// per-row outbox bookkeeping, keeps mixed-version legacy writes readable,
// preserves export/chain equivalence, and supports converting back to legacy
// storage before a downgrade/rollback.
func TestIntegrationT163MigrationBackfillMixedVersionRollbackAndExport(t *testing.T) {
	scratch := t163ScratchBefore0026(t)
	ctx := context.Background()
	old := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	base := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	e1 := t163Event(1, base)
	e2 := t163Event(2, base.Add(time.Second))
	e3 := t163Event(3, base.Add(2*time.Second))
	e4 := t163Event(4, base.Add(3*time.Second))
	h1 := t163Hash(t, e1, audit.GenesisHash)
	h2 := t163Hash(t, e2, h1)
	h3 := t163Hash(t, e3, h2)
	h4 := t163Hash(t, e4, h3)
	rows := []struct {
		event      audit.Event
		seq        int64
		prev, hash string
		state      string
		published  *time.Time
		attempts   int
		next       *time.Time
		lastError  string
	}{
		{e1, 1, audit.GenesisHash, h1, "PUBLISHED", ptrTime(old.Add(-2 * time.Hour)), 0, nil, ""},
		{e2, 2, h1, h2, "FAILED", nil, 2, ptrTime(old.Add(time.Hour)), "blocked export"},
		{e3, 3, h2, h3, "PENDING", nil, 0, nil, ""},
		{e4, 4, h3, h4, "PENDING", nil, 0, nil, ""},
	}
	for _, row := range rows {
		if _, err := scratch.pool.Exec(ctx, `
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, published_at,
				 worm_attempts, next_attempt_at, last_error, source, projection_version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'CA',3)`,
			row.event.EventID, row.event.SchemaVersion, row.event.RequestID, string(row.event.EventType),
			row.event.EventTime, row.event.RecordedAt, row.event.Payload, row.seq, row.prev, row.hash,
			row.state, row.published, row.attempts, row.next, row.lastError); err != nil {
			t.Fatalf("seed legacy event %d: %v", row.seq, err)
		}
	}
	if _, err := scratch.pool.Exec(ctx, `
		UPDATE audit_chain SET last_seq = 4, last_hash = $1, start_seq = 1, start_hash = $2
		WHERE id = 1`, h4, audit.GenesisHash); err != nil {
		t.Fatal(err)
	}

	canonical := []byte(`{"batch_id":"b1630000-0000-4000-8000-000000000001","device_uuid":"d0000000-0000-4000-8000-000000000001"}`)
	batchID := "b1630000-0000-4000-8000-000000000001"
	batchHash := audit.SHA256Hex(canonical)
	at := time.Date(2026, 12, 17, 1, 2, 3, 0, time.UTC)
	if _, err := scratch.pool.Exec(ctx, `
		INSERT INTO audit_batches
			(batch_id, device_uuid, batch_hash, canonical_bytes, signature, receipt, received_at)
		VALUES ($1,$2,$3,$4,'{"algorithm":"ED25519"}'::jsonb,'{"accepted":0,"rejected":[]}'::jsonb,$5)`,
		batchID, t58DeviceUUID, batchHash, canonical, at); err != nil {
		t.Fatal(err)
	}
	if _, err := scratch.pool.Exec(ctx, `
		INSERT INTO idempotency_keys
			(scope, idempotency_key, request_hash, status_code, response, created_at, expires_at)
		VALUES ('t163','compact-idem','reqhash',201,'{"ok":true,"value":1}'::jsonb,$1,$2)`,
		at, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	payloadSnapshots := make([]string, len(rows))
	for i, row := range rows {
		if err := scratch.pool.QueryRow(ctx, `
			SELECT payload::text FROM audit_events WHERE event_id = $1`, row.event.EventID).
			Scan(&payloadSnapshots[i]); err != nil {
			t.Fatal(err)
		}
	}
	var batchSnapshot, responseSnapshot string
	if err := scratch.pool.QueryRow(ctx, `
		SELECT encode(canonical_bytes, 'hex') FROM audit_batches WHERE batch_id = $1`, batchID).
		Scan(&batchSnapshot); err != nil {
		t.Fatal(err)
	}
	if err := scratch.pool.QueryRow(ctx, `
		SELECT response::text FROM idempotency_keys WHERE scope = 't163' AND idempotency_key = 'compact-idem'`).
		Scan(&responseSnapshot); err != nil {
		t.Fatal(err)
	}

	if err := postgres.Migrate(ctx, scratch.pool); err != nil {
		t.Fatalf("Migrate 0026: %v", err)
	}
	// Idempotent rerun.
	if err := postgres.Migrate(ctx, scratch.pool); err != nil {
		t.Fatalf("second Migrate 0026: %v", err)
	}
	store := t121ScratchStore(t, scratch.schema)

	for i, row := range rows {
		stored, _, err := store.GetAuditEvent(ctx, row.event.EventID)
		if err != nil {
			t.Fatalf("GetAuditEvent seq %d: %v", row.seq, err)
		}
		if string(stored.Payload) != payloadSnapshots[i] {
			t.Fatalf("seq %d payload changed after backfill", row.seq)
		}
		if stored.PrevRecordHash != row.prev || stored.RecordHash != row.hash {
			t.Fatalf("seq %d chain hash changed after backfill", row.seq)
		}
		if stored.OutboxState != row.state || stored.WORMAttempts != row.attempts ||
			stored.LastError != row.lastError {
			t.Fatalf("seq %d logical state = %s/%d/%q, want %s/%d/%q", row.seq,
				stored.OutboxState, stored.WORMAttempts, stored.LastError,
				row.state, row.attempts, row.lastError)
		}
		if (stored.PublishedAt == nil) != (row.published == nil) ||
			(stored.PublishedAt != nil && !stored.PublishedAt.Equal(*row.published)) {
			t.Fatalf("seq %d published_at = %v, want %v", row.seq, stored.PublishedAt, row.published)
		}
		if (stored.NextAttemptAt == nil) != (row.next == nil) ||
			(stored.NextAttemptAt != nil && !stored.NextAttemptAt.Equal(*row.next)) {
			t.Fatalf("seq %d next_attempt_at = %v, want %v", row.seq, stored.NextAttemptAt, row.next)
		}
	}
	var legacyRows, trackedRows int
	if err := scratch.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE payload_encoding = 0 OR payload IS NOT NULL OR payload_compact IS NULL),
		       count(*) FILTER (WHERE NOT export_tracked)
		FROM audit_events`).Scan(&legacyRows, &trackedRows); err != nil {
		t.Fatal(err)
	}
	if legacyRows != 0 || trackedRows != 0 {
		t.Fatalf("after 0026 legacy payloads=%d untracked=%d, want 0/0", legacyRows, trackedRows)
	}

	batch, err := store.GetAuditBatch(ctx, batchID)
	if err != nil {
		t.Fatalf("GetAuditBatch: %v", err)
	}
	if fmt.Sprintf("%x", batch.CanonicalBytes) != batchSnapshot {
		t.Fatalf("canonical bytes changed after backfill")
	}
	rec, err := store.GetIdempotency(ctx, "t163", "compact-idem")
	if err != nil {
		t.Fatalf("GetIdempotency: %v", err)
	}
	if string(rec.Response) != responseSnapshot {
		t.Fatalf("idempotency response = %q, want %q", rec.Response, responseSnapshot)
	}

	// A mixed-version/legacy writer inserts a row in the old payload/outbox
	// shape after 0026. New readers accept it, BackfillAuditStorage compacts it
	// on the next startup, and export range materialization covers it.
	e5 := t163Event(5, base.Add(4*time.Second))
	h5 := t163Hash(t, e5, h4)
	if _, err := scratch.pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source, projection_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,5,$8,$9,'PENDING','CA',3)`,
		e5.EventID, e5.SchemaVersion, e5.RequestID, string(e5.EventType), e5.EventTime,
		e5.RecordedAt, e5.Payload, h4, h5); err != nil {
		t.Fatal(err)
	}
	if _, err := scratch.pool.Exec(ctx, `
		UPDATE audit_chain SET last_seq = 5, last_hash = $1 WHERE id = 1`, h5); err != nil {
		t.Fatal(err)
	}
	legacyEvent, _, err := store.GetAuditEvent(ctx, e5.EventID)
	if err != nil {
		t.Fatalf("read mixed-version legacy row: %v", err)
	}
	if len(legacyEvent.Payload) == 0 || legacyEvent.OutboxState != "PENDING" {
		t.Fatalf("mixed-version legacy row payload/state = %q/%s", legacyEvent.Payload, legacyEvent.OutboxState)
	}

	// Export the due suffix (rows 3-5; row 2 is in backoff) and verify the WORM
	// directory offline from the explicit anchor at seq 3.
	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return old })
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export backfilled rows: %v", err)
	}
	if exported.Exported != 3 || exported.Failed != 0 || exported.Files != 2 {
		t.Fatalf("export result = %+v, want seq 3-5 in 2 CA files", exported)
	}
	anchor := audit.ChainAnchor{StartSeq: 3, StartHash: h2}
	if _, err := worm.VerifyDirectoryFrom(dir, "", anchor); err != nil {
		t.Fatalf("offline verify after compact backfill/export: %v", err)
	}

	// Convert back to legacy storage representation and verify the rollback
	// data path round-trips payloads, batch canonical bytes, idempotency
	// responses and export state.
	if err := postgres.ConvertAuditStorageToLegacy(ctx, scratch.pool); err != nil {
		t.Fatalf("ConvertAuditStorageToLegacy: %v", err)
	}
	var compactLeft, publishedRows int
	if err := scratch.pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_events WHERE payload_encoding <> 0 OR payload IS NULL),
		       (SELECT count(*) FROM audit_events WHERE outbox_state = 'PUBLISHED' AND published_at IS NOT NULL)`).
		Scan(&compactLeft, &publishedRows); err != nil {
		t.Fatal(err)
	}
	if compactLeft != 0 {
		t.Fatalf("legacy conversion left %d compact audit rows", compactLeft)
	}
	if publishedRows != 4 { // seq 1 plus exported seq 3-5; seq 2 stays FAILED
		t.Fatalf("legacy conversion published rows = %d, want 4", publishedRows)
	}
	var failedAttempts int
	var failedNext *time.Time
	var failedError string
	if err := scratch.pool.QueryRow(ctx, `
		SELECT worm_attempts, next_attempt_at, last_error FROM audit_events WHERE chain_seq = 2`).
		Scan(&failedAttempts, &failedNext, &failedError); err != nil {
		t.Fatal(err)
	}
	if failedAttempts != 2 || failedNext == nil || !failedNext.Equal(old.Add(time.Hour)) || failedError != "blocked export" {
		t.Fatalf("legacy conversion failed row = attempts=%d next=%v err=%q",
			failedAttempts, failedNext, failedError)
	}
	if err := scratch.pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_batches
		WHERE canonical_encoding <> 0 OR canonical_bytes IS NULL`).Scan(&compactLeft); err != nil {
		t.Fatal(err)
	}
	if compactLeft != 0 {
		t.Fatalf("legacy conversion left %d compact batch rows", compactLeft)
	}
	if err := scratch.pool.QueryRow(ctx, `
		SELECT count(*) FROM idempotency_keys
		WHERE response_encoding <> 0 OR response IS NULL`).Scan(&compactLeft); err != nil {
		t.Fatal(err)
	}
	if compactLeft != 0 {
		t.Fatalf("legacy conversion left %d compact idempotency rows", compactLeft)
	}

	// Actually revert the 0026 schema objects and schema_migrations row so the
	// next Migrate really reapplies 0026 and backfills from legacy columns.
	if _, err := scratch.pool.Exec(ctx, `
		ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_payload_encoding_check;
		ALTER TABLE idempotency_keys DROP CONSTRAINT IF EXISTS idempotency_keys_response_encoding_check;
		ALTER TABLE audit_batches DROP CONSTRAINT IF EXISTS audit_batches_canonical_encoding_check;
		DROP TABLE IF EXISTS audit_export_ranges;
		DROP INDEX IF EXISTS audit_events_export_legacy_idx;
		ALTER TABLE audit_events
			DROP COLUMN IF EXISTS payload_compact,
			DROP COLUMN IF EXISTS payload_encoding,
			DROP COLUMN IF EXISTS export_tracked;
		ALTER TABLE idempotency_keys
			DROP COLUMN IF EXISTS response_compact,
			DROP COLUMN IF EXISTS response_encoding;
		ALTER TABLE audit_batches
			DROP COLUMN IF EXISTS canonical_compact,
			DROP COLUMN IF EXISTS canonical_encoding;
		ALTER TABLE audit_events ALTER COLUMN payload SET NOT NULL;
		ALTER TABLE idempotency_keys ALTER COLUMN response SET NOT NULL;
		ALTER TABLE audit_batches ALTER COLUMN canonical_bytes SET NOT NULL;
		CREATE INDEX IF NOT EXISTS audit_events_batch_idx
			ON audit_events (batch_id) WHERE batch_id IS NOT NULL;
		DELETE FROM schema_migrations
		WHERE version = '0026_s13_audit_storage_compaction.sql';`); err != nil {
		t.Fatalf("drop 0026 objects for real re-upgrade: %v", err)
	}
	var rangesAfterDrop, compactColumnsAfterDrop int
	var migrationAfterDrop int
	if err := scratch.pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM information_schema.tables
		        WHERE table_schema = current_schema() AND table_name = 'audit_export_ranges'),
		       (SELECT count(*) FROM information_schema.columns
		        WHERE table_schema = current_schema()
		          AND column_name IN ('payload_compact','payload_encoding','export_tracked',
		                              'response_compact','response_encoding',
		                              'canonical_compact','canonical_encoding')),
		       (SELECT count(*) FROM schema_migrations
		        WHERE version = '0026_s13_audit_storage_compaction.sql')`).
		Scan(&rangesAfterDrop, &compactColumnsAfterDrop, &migrationAfterDrop); err != nil {
		t.Fatal(err)
	}
	if rangesAfterDrop != 0 || compactColumnsAfterDrop != 0 || migrationAfterDrop != 0 {
		t.Fatalf("pre-0026 rollback fixture still has ranges=%d compact=%d migration=%d",
			rangesAfterDrop, compactColumnsAfterDrop, migrationAfterDrop)
	}
	var legacyPublished, legacyFailed int
	if err := scratch.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE outbox_state = 'PUBLISHED' AND published_at IS NOT NULL),
		       count(*) FILTER (WHERE outbox_state = 'FAILED' AND worm_attempts = 2
		                        AND last_error = 'blocked export')
		FROM audit_events`).Scan(&legacyPublished, &legacyFailed); err != nil {
		t.Fatal(err)
	}
	if legacyPublished != 4 || legacyFailed != 1 {
		t.Fatalf("legacy outbox before re-upgrade published=%d failed=%d, want 4/1",
			legacyPublished, legacyFailed)
	}
	if err := postgres.Migrate(ctx, scratch.pool); err != nil {
		t.Fatalf("real re-Migrate 0026 after drop: %v", err)
	}
	var migrationReapplied, compactRows int
	var coveredRows, failedRows, rangeFailedAttempts int
	if err := scratch.pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM schema_migrations
		        WHERE version = '0026_s13_audit_storage_compaction.sql'),
		       (SELECT count(*) FROM audit_events
		        WHERE payload_encoding IN (1,2) AND payload IS NULL AND payload_compact IS NOT NULL),
		       (SELECT COALESCE(sum(end_seq - start_seq + 1), 0) FROM audit_export_ranges),
		       (SELECT count(*) FROM audit_export_ranges WHERE state = 'FAILED'),
		       (SELECT COALESCE(max(attempts), 0) FROM audit_export_ranges WHERE state = 'FAILED')`).
		Scan(&migrationReapplied, &compactRows, &coveredRows, &failedRows, &rangeFailedAttempts); err != nil {
		t.Fatal(err)
	}
	if migrationReapplied != 1 || compactRows != 5 || coveredRows != 5 ||
		failedRows < 1 || rangeFailedAttempts != 2 {
		t.Fatalf("re-applied 0026 = migration:%d compact:%d covered:%d failedRanges:%d maxAttempts:%d",
			migrationReapplied, compactRows, coveredRows, failedRows, rangeFailedAttempts)
	}
	var rangeFailedNext *time.Time
	var failedLastError string
	if err := scratch.pool.QueryRow(ctx, `
		SELECT next_attempt_at, last_error FROM audit_export_ranges
		WHERE state = 'FAILED' LIMIT 1`).Scan(&rangeFailedNext, &failedLastError); err != nil {
		t.Fatal(err)
	}
	if rangeFailedNext == nil || !rangeFailedNext.Equal(old.Add(time.Hour)) || failedLastError != "blocked export" {
		t.Fatalf("re-applied failed range next=%v error=%q", rangeFailedNext, failedLastError)
	}
	for _, row := range rows {
		stored, _, err := store.GetAuditEvent(ctx, row.event.EventID)
		if err != nil {
			t.Fatalf("GetAuditEvent after real re-upgrade: %v", err)
		}
		if stored.RecordHash != row.hash || string(stored.Payload) != payloadSnapshots[row.seq-1] {
			t.Fatalf("seq %d changed after real rollback/forward cycle", row.seq)
		}
		wantState := row.state
		if row.seq >= 3 {
			// seq 3..5 were published by the export step before conversion.
			wantState = "PUBLISHED"
		}
		if stored.OutboxState != wantState || stored.WORMAttempts != row.attempts {
			t.Fatalf("seq %d state after re-upgrade = %s/%d, want %s/%d",
				row.seq, stored.OutboxState, stored.WORMAttempts, wantState, row.attempts)
		}
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

// T163: idempotency responses are stored compactly while replay, conflict and
// legacy-row semantics stay byte-for-byte equivalent.
func TestIntegrationT163IdempotencyCompactReplayAndLegacyFallback(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)
	response := []byte(`{"request_id":"11111111-1111-4111-8111-111111111111","status":"PENDING",` +
		`"details":"` +
		`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef` +
		`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef` + `"}`)
	rec := &domain.IdempotencyRecord{
		Scope: "t163-idem", Key: "key-1", RequestHash: "hash-1", StatusCode: 202,
		Response: response, CreatedAt: at, ExpiresAt: at.Add(time.Hour),
	}
	if err := store.PutIdempotency(ctx, rec); err != nil {
		t.Fatalf("PutIdempotency: %v", err)
	}
	var legacy, compact []byte
	var encoding int16
	if err := store.Pool().QueryRow(ctx, `
		SELECT response, response_compact, response_encoding
		FROM idempotency_keys WHERE scope = $1 AND idempotency_key = $2`,
		rec.Scope, rec.Key).Scan(&legacy, &compact, &encoding); err != nil {
		t.Fatal(err)
	}
	if legacy != nil || compact == nil || (encoding != 1 && encoding != 2) {
		t.Fatalf("stored idempotency response legacy=%v compact=%d encoding=%d, want compact only",
			legacy, len(compact), encoding)
	}
	if len(compact) >= len(response) {
		t.Fatalf("compact response bytes = %d, want smaller than %d", len(compact), len(response))
	}
	got, err := store.GetIdempotency(ctx, rec.Scope, rec.Key)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Response) != string(response) || got.StatusCode != 202 || got.RequestHash != "hash-1" {
		t.Fatalf("replayed idempotency record = %+v", got)
	}
	// Same hash replay remains a no-op; different hash conflicts.
	if err := store.PutIdempotency(ctx, rec); err != nil {
		t.Fatalf("same-hash replay: %v", err)
	}
	conflict := *rec
	conflict.RequestHash = "hash-2"
	if err := store.PutIdempotency(ctx, &conflict); err != domain.ErrIdempotencyConflict {
		t.Fatalf("conflict error = %v, want ErrIdempotencyConflict", err)
	}

	// A mixed-version legacy row (encoding 0 JSONB) stays readable.
	legacyResponse := []byte(`{"legacy":true,"value":7}`)
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO idempotency_keys
			(scope, idempotency_key, request_hash, status_code, response, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)`,
		"t163-idem", "legacy-key", "hash-legacy", 200, string(legacyResponse), at, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	legacyGot, err := store.GetIdempotency(ctx, "t163-idem", "legacy-key")
	if err != nil {
		t.Fatal(err)
	}
	var legacySnapshot string
	if err := store.Pool().QueryRow(ctx, `
		SELECT response::text FROM idempotency_keys
		WHERE scope = 't163-idem' AND idempotency_key = 'legacy-key'`).Scan(&legacySnapshot); err != nil {
		t.Fatal(err)
	}
	if string(legacyGot.Response) != legacySnapshot {
		t.Fatalf("legacy idempotency response = %q, want %q", legacyGot.Response, legacySnapshot)
	}
}

// T163: export, background linker and purge remain safe together under the
// race detector (-race) with compact storage and range export state.
func TestIntegrationT163ConcurrentExportLinkerAndPurge(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewAuditService(store)
	events := make([]map[string]any, 20)
	for i := range events {
		events[i] = t58Event(i, 300)
	}
	batch := t58ParseBatch(t, private, "b1630000-0000-4000-8000-0000000000c1", events)
	if _, err := svc.IngestBatch(ctx, device, batch); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	t162WaitAuditChainLinked(t, store)

	dir := t.TempDir()
	past := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return past })
	exportErr := make(chan error, 1)
	go func() {
		_, err := exporter.ExportPending(ctx)
		exportErr <- err
	}()
	// Concurrently commit CA events while the exporter claims/publishes ranges.
	for i := 0; i < 8; i++ {
		event := t57PostgresEvent(9500 + i)
		event.Source = "CA"
		if err := store.WithTx(ctx, func(repo domain.Repository) error {
			return repo.AppendAudit(ctx, event)
		}); err != nil {
			t.Fatalf("append CA event: %v", err)
		}
	}
	if err := <-exportErr; err != nil {
		t.Fatalf("concurrent export: %v", err)
	}
	t162WaitAuditChainLinked(t, store)
	// Export any rows that committed after the concurrent export's last claim.
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("drain export: %v", err)
	}
	if exported.Failed != 0 {
		t.Fatalf("drain export failed rows = %d", exported.Failed)
	}
	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("verify concurrent export directory: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("concurrent export produced no files")
	}

	// Concurrent purge and new append: purge may delete the published prefix
	// while the append commits through the linker; both must land cleanly.
	var publishedBefore int
	if err := store.Pool().QueryRow(ctx, `
		SELECT COALESCE(sum(end_seq - start_seq + 1), 0)
		FROM audit_export_ranges WHERE state = 'PUBLISHED'`).Scan(&publishedBefore); err != nil {
		t.Fatal(err)
	}
	purgeErr := make(chan error, 1)
	go func() {
		_, err := store.PurgePublishedAuditEvents(ctx, past.Add(time.Hour), 1000)
		purgeErr <- err
	}()
	late := t57PostgresEvent(9600)
	late.Source = "CA"
	if err := store.WithTx(ctx, func(repo domain.Repository) error {
		return repo.AppendAudit(ctx, late)
	}); err != nil {
		t.Fatalf("late append: %v", err)
	}
	if err := <-purgeErr; err != nil {
		t.Fatalf("concurrent purge: %v", err)
	}
	t162WaitAuditChainLinked(t, store)
	// The late event is still pending; its range must keep it alive while the
	// published prefix was purged.
	var lateIDs int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_id = $1`,
		late.EventID).Scan(&lateIDs); err != nil {
		t.Fatal(err)
	}
	if lateIDs != 1 {
		t.Fatal("late pending event was purged")
	}
	anchor := t162ReadAnchor(t, store.Pool())
	head := t162ReadChainHead(t, store.Pool())
	remaining := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChainHead(remaining, anchor, head); issue != nil {
		t.Fatalf("chain after concurrent purge/append: %v", issue)
	}
}

func TestIntegrationT163LegacySchema0018BatchIdempotencyExportAndWriteGuards(t *testing.T) {
	scratch := t163ScratchBeforeMigration(t, "0019")
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := t58PEM(t, public)
	batchID := "b1630000-0000-4000-8000-0000000000a1"
	batch := t58ParseBatch(t, private, batchID, []map[string]any{
		t58Event(0, 300), t58Event(1, 300),
	})
	prev := audit.GenesisHash
	for i, parsed := range batch.Events {
		event := audit.Event{
			EventID: parsed.EventID, SchemaVersion: audit.SchemaVersion,
			RequestID: parsed.RequestID, EventType: parsed.EventType,
			EventTime: parsed.EventTime, RecordedAt: parsed.RecordedAt,
			Payload: parsed.Payload, ChainSeq: int64(i + 1), PrevRecordHash: prev,
		}
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := audit.RecordHash(projected, prev)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := scratch.pool.Exec(ctx, `
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, batch_id,
				 source, projection_version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'PENDING',$11,'DEVICE',3)`,
			event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
			event.EventTime, event.RecordedAt, event.Payload, event.ChainSeq, prev, hash,
			batchID); err != nil {
			t.Fatalf("seed legacy device event %d: %v", i, err)
		}
		prev = hash
	}
	if _, err := scratch.pool.Exec(ctx, `
		UPDATE audit_chain SET last_seq = 2, last_hash = $1, start_seq = 1, start_hash = $2
		WHERE id = 1`, prev, audit.GenesisHash); err != nil {
		t.Fatal(err)
	}
	signatureJSON, err := json.Marshal(batch.Signature)
	if err != nil {
		t.Fatal(err)
	}
	receiptJSON, err := json.Marshal(domain.AuditBatchReceipt{
		BatchID: batchID, Accepted: len(batch.Events), Duplicates: 0,
		Rejected: []domain.AuditRejection{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scratch.pool.Exec(ctx, `
		INSERT INTO audit_batches
			(batch_id, device_uuid, batch_hash, canonical_bytes, signature, receipt, received_at)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)`,
		batchID, batch.DeviceUUID, batch.BatchHash, batch.CanonicalBytes,
		signatureJSON, receiptJSON, at); err != nil {
		t.Fatalf("seed legacy audit batch: %v", err)
	}
	if _, err := scratch.pool.Exec(ctx, `
		INSERT INTO idempotency_keys
			(scope, idempotency_key, request_hash, status_code, response, created_at, expires_at)
		VALUES ('legacy-scope','legacy-key','hash-1',202,'{"legacy":true}'::jsonb,$1,$2)`,
		at, at.Add(time.Hour)); err != nil {
		t.Fatalf("seed legacy idempotency row: %v", err)
	}
	var eventPayloadSnapshot, responseSnapshot string
	if err := scratch.pool.QueryRow(ctx, `
		SELECT payload::text FROM audit_events WHERE event_id = $1`, batch.Events[0].EventID).
		Scan(&eventPayloadSnapshot); err != nil {
		t.Fatal(err)
	}
	if err := scratch.pool.QueryRow(ctx, `
		SELECT response::text FROM idempotency_keys
		WHERE scope = 'legacy-scope' AND idempotency_key = 'legacy-key'`).Scan(&responseSnapshot); err != nil {
		t.Fatal(err)
	}
	// Confirm the fixture really is pre-0026/0019.
	var hasAppendSeq, hasRanges bool
	if err := scratch.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = 'audit_events'
		   AND column_name = 'append_seq'), to_regclass('audit_export_ranges') IS NOT NULL`).
		Scan(&hasAppendSeq, &hasRanges); err != nil {
		t.Fatal(err)
	}
	if hasAppendSeq || hasRanges {
		t.Fatalf("schema 0018 fixture unexpectedly modern: append_seq=%v ranges=%v", hasAppendSeq, hasRanges)
	}

	store := t121ScratchStore(t, scratch.schema)
	if got, err := store.GetAuditBatch(ctx, batchID); err != nil {
		t.Fatalf("GetAuditBatch legacy: %v", err)
	} else if !bytes.Equal(got.CanonicalBytes, batch.CanonicalBytes) || got.BatchHash != batch.BatchHash {
		t.Fatalf("legacy batch canonical/hash mismatch")
	}
	if got, err := store.LockAndGetAuditBatch(ctx, batchID); err != nil {
		t.Fatalf("LockAndGetAuditBatch legacy: %v", err)
	} else if !bytes.Equal(got.CanonicalBytes, batch.CanonicalBytes) {
		t.Fatalf("locked legacy batch canonical mismatch")
	}
	event, eventBatch, err := store.GetAuditEvent(ctx, batch.Events[0].EventID)
	if err != nil {
		t.Fatalf("GetAuditEvent legacy device row: %v", err)
	}
	if string(event.Payload) != eventPayloadSnapshot || eventBatch == nil ||
		eventBatch.BatchID != batchID {
		t.Fatalf("legacy event payload/batch mismatch: payload=%q batch=%+v", event.Payload, eventBatch)
	}
	rec, err := store.GetIdempotency(ctx, "legacy-scope", "legacy-key")
	if err != nil {
		t.Fatalf("GetIdempotency legacy: %v", err)
	}
	if string(rec.Response) != responseSnapshot || rec.StatusCode != 202 {
		t.Fatalf("legacy idempotency = %+v, want snapshot %q", rec, responseSnapshot)
	}
	lockedRec, err := store.LockAndGetIdempotency(ctx, "legacy-scope", "legacy-key")
	if err != nil {
		t.Fatalf("LockAndGetIdempotency legacy: %v", err)
	}
	if string(lockedRec.Response) != responseSnapshot {
		t.Fatalf("locked legacy idempotency response = %q", lockedRec.Response)
	}

	// Write paths require Migrate with a clear sentinel instead of raw
	// missing-column storage errors.
	if err := store.PutIdempotency(ctx, &domain.IdempotencyRecord{
		Scope: "s", Key: "k", RequestHash: "h", StatusCode: 200,
		Response: []byte(`{}`), CreatedAt: at, ExpiresAt: at.Add(time.Hour),
	}); !errors.Is(err, postgres.ErrAuditStorageMigrationRequired) {
		t.Fatalf("PutIdempotency legacy err = %v, want ErrAuditStorageMigrationRequired", err)
	}
	if err := store.CreateAuditBatch(ctx, &domain.AuditBatch{
		BatchID: "b1630000-0000-4000-8000-0000000000a2", DeviceUUID: batch.DeviceUUID,
		BatchHash: batch.BatchHash, CanonicalBytes: batch.CanonicalBytes,
		Signature: signatureJSON, Receipt: receiptJSON, ReceivedAt: at,
	}); !errors.Is(err, postgres.ErrAuditStorageMigrationRequired) {
		t.Fatalf("CreateAuditBatch legacy err = %v, want ErrAuditStorageMigrationRequired", err)
	}
	appendEvent := t163Event(99, at)
	if err := store.WithTx(ctx, func(repo domain.Repository) error {
		return repo.AppendAudit(ctx, appendEvent)
	}); !errors.Is(err, postgres.ErrAuditStorageMigrationRequired) {
		t.Fatalf("AppendAudit legacy err = %v, want ErrAuditStorageMigrationRequired", err)
	}

	// Legacy device batch export/claim/publish works through the fallback and
	// produces an offline-verifiable WORM file.
	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return at })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("legacy batch export: %v", err)
	}
	if result.Exported != 2 || result.Failed != 0 || result.Files != 1 {
		t.Fatalf("legacy batch export result = %+v, want 2 events in 1 file", result)
	}
	files, err := worm.VerifyDirectory(dir, publicPEM)
	if err != nil {
		t.Fatalf("verify legacy batch export: %v", err)
	}
	if len(files) != 1 || files[0].Header.BatchID != batchID {
		t.Fatalf("verified legacy files = %+v", files)
	}
	after, _, err := store.GetAuditEvent(ctx, batch.Events[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if after.OutboxState != "PUBLISHED" || after.PublishedAt == nil {
		t.Fatalf("legacy export state = %s/%v, want PUBLISHED", after.OutboxState, after.PublishedAt)
	}
	// Standalone conversion on an already-legacy schema is a safe no-op.
	if err := postgres.ConvertAuditStorageToLegacy(ctx, scratch.pool); err != nil {
		t.Fatalf("ConvertAuditStorageToLegacy on pre-0026 schema: %v", err)
	}
	var payloadNotNull int
	if err := scratch.pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_events WHERE payload IS NOT NULL`).Scan(&payloadNotNull); err != nil {
		t.Fatal(err)
	}
	if payloadNotNull != 2 {
		t.Fatalf("legacy schema conversion changed payload rows = %d, want 2", payloadNotNull)
	}
}

func TestIntegrationT163BackfillAuditStorageFailureAndResume(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	_, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source, projection_version)
		SELECT ('e163b000-0000-4000-8000-' || lpad(i::text, 12, '0'))::uuid,
		       '1.0', '71111111-1111-4111-8111-111111111111', 'REQUEST_RECEIVED',
		       $1, $1,
		       jsonb_build_object('EventID', 'e163b000-0000-4000-8000-' || lpad(i::text, 12, '0'),
		                          'TTL_Seconds', 300, 'index', i),
		       1000000 + i, '', '', 'PENDING', 'CA', 3
		FROM generate_series(1, 600) AS i`, at)
	if err != nil {
		t.Fatalf("seed 600 legacy rows: %v", err)
	}
	t.Cleanup(func() {
		_, _ = store.Pool().Exec(context.Background(), `
			DROP TRIGGER IF EXISTS t163_backfill_fail ON audit_events;
			DROP FUNCTION IF EXISTS t163_backfill_fail_fn();
			DELETE FROM audit_events WHERE event_id::text LIKE 'e163b000-0000-4000-8000-%';`)
	})
	var snapshot string
	if err := store.Pool().QueryRow(ctx, `
		SELECT payload::text FROM audit_events
		WHERE event_id = 'e163b000-0000-4000-8000-000000000001'`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `
		CREATE OR REPLACE FUNCTION t163_backfill_fail_fn() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF OLD.event_id = 'e163b000-0000-4000-8000-000000000550' THEN
				RAISE EXCEPTION 'injected T163 backfill failure';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER t163_backfill_fail
			BEFORE UPDATE OF payload_encoding ON audit_events
			FOR EACH ROW EXECUTE FUNCTION t163_backfill_fail_fn();`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = store.Pool().Exec(context.Background(), `
			DROP TRIGGER IF EXISTS t163_backfill_fail ON audit_events;
			DROP FUNCTION IF EXISTS t163_backfill_fail_fn();`)
	})
	if err := postgres.BackfillAuditStorage(ctx, store.Pool()); err == nil ||
		!strings.Contains(err.Error(), "injected T163 backfill failure") {
		t.Fatalf("BackfillAuditStorage failure = %v, want injected failure", err)
	}
	var compacted, legacy int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE payload_encoding IN (1,2) AND payload IS NULL),
		       count(*) FILTER (WHERE payload_encoding = 0 AND payload IS NOT NULL)
		FROM audit_events`).Scan(&compacted, &legacy); err != nil {
		t.Fatal(err)
	}
	if compacted != 500 || legacy != 100 {
		t.Fatalf("partial backfill compacted=%d legacy=%d, want 500/100", compacted, legacy)
	}
	// The failed second batch rolled back atomically; no partial compact rows.
	var partial int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE event_id BETWEEN 'e163b000-0000-4000-8000-000000000501'
		                   AND 'e163b000-0000-4000-8000-000000000600'
		  AND payload_encoding <> 0`).Scan(&partial); err != nil {
		t.Fatal(err)
	}
	if partial != 0 {
		t.Fatalf("failed backfill batch left %d compacted rows", partial)
	}
	if _, err := store.Pool().Exec(ctx, `
		DROP TRIGGER t163_backfill_fail ON audit_events;
		DROP FUNCTION t163_backfill_fail_fn();`); err != nil {
		t.Fatal(err)
	}
	if err := postgres.BackfillAuditStorage(ctx, store.Pool()); err != nil {
		t.Fatalf("resume BackfillAuditStorage: %v", err)
	}
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE payload_encoding IN (1,2) AND payload IS NULL AND payload_compact IS NOT NULL),
		       count(*) FILTER (WHERE payload_encoding = 0 OR payload IS NOT NULL)
		FROM audit_events`).Scan(&compacted, &legacy); err != nil {
		t.Fatal(err)
	}
	if compacted != 600 || legacy != 0 {
		t.Fatalf("resumed backfill compacted=%d legacy=%d, want 600/0", compacted, legacy)
	}
	var legacyPayload []byte
	var encoding int16
	if err := store.Pool().QueryRow(ctx, `
		SELECT payload_compact, payload_encoding FROM audit_events
		WHERE event_id = 'e163b000-0000-4000-8000-000000000001'`).Scan(&legacyPayload, &encoding); err != nil {
		t.Fatal(err)
	}
	decoded, err := postgres.DecodeStoredAuditPayload(encoding, legacyPayload, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != snapshot {
		t.Fatalf("resumed payload = %q, want snapshot %q", decoded, snapshot)
	}
	// Idempotent third run leaves rows untouched.
	if err := postgres.BackfillAuditStorage(ctx, store.Pool()); err != nil {
		t.Fatalf("idempotent BackfillAuditStorage: %v", err)
	}
}

func t163LinkedCAEventsForRange(t *testing.T, store *postgres.Store, count int) []string {
	t.Helper()
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 16, 0, 0, 0, time.UTC)
	events := make([]audit.Event, count)
	for i := range events {
		ev := t163Event(int64(8000+i), at.Add(time.Duration(i)*time.Second))
		ev.Source = "CA"
		events[i] = ev
	}
	if err := store.AppendAuditBatch(ctx, events); err != nil {
		t.Fatalf("seed linked CA events: %v", err)
	}
	t162WaitAuditChainLinked(t, store)
	rows, err := store.Pool().Query(ctx, `SELECT event_id::text FROM audit_events ORDER BY chain_seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(ids) != count {
		t.Fatalf("seeded CA event IDs = %d, want %d", len(ids), count)
	}
	var ranges int
	var start, end int64
	var state string
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*), min(start_seq), max(end_seq), min(state)
		FROM audit_export_ranges`).Scan(&ranges, &start, &end, &state); err != nil {
		t.Fatal(err)
	}
	if ranges != 1 || start != 1 || end != int64(count) || state != "PENDING" {
		t.Fatalf("seeded range = count:%d %d..%d %s, want 1 range 1..%d PENDING",
			ranges, start, end, state, count)
	}
	return ids
}

func t163AssertRangePartition(t *testing.T, store *postgres.Store, wantRows int) {
	t.Helper()
	ctx := context.Background()
	var ranges, covered, uncovered, overlap int
	if err := store.Pool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_export_ranges),
		       (SELECT COALESCE(sum(end_seq - start_seq + 1),0) FROM audit_export_ranges),
		       (SELECT count(*) FROM audit_events e
		        WHERE e.chain_seq > 0 AND NOT EXISTS (
		            SELECT 1 FROM audit_export_ranges r
		            WHERE r.start_seq <= e.chain_seq AND r.end_seq >= e.chain_seq)),
		       (SELECT count(*) FROM audit_events e
		        WHERE e.chain_seq > 0 AND (
		            SELECT count(*) FROM audit_export_ranges r
		            WHERE r.start_seq <= e.chain_seq AND r.end_seq >= e.chain_seq) <> 1)`).
		Scan(&ranges, &covered, &uncovered, &overlap); err != nil {
		t.Fatal(err)
	}
	if covered != wantRows || uncovered != 0 || overlap != 0 {
		t.Fatalf("range partition broken: ranges=%d covered=%d/%d uncovered=%d overlap=%d",
			ranges, covered, wantRows, uncovered, overlap)
	}
	_ = ranges
}

func t163WaitLockWaiter(t *testing.T, store *postgres.Store, queryFragment string) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiters int
		if err := store.Pool().QueryRow(ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database()
			  AND pid <> pg_backend_pid()
			  AND wait_event_type = 'Lock'
			  AND query ILIKE $1`, "%"+queryFragment+"%").Scan(&waiters); err != nil {
			t.Fatal(err)
		}
		if waiters > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no lock waiter matching %q became visible", queryFragment)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestIntegrationT163DirectStoreRangeMutationsAreAtomic(t *testing.T) {
	t.Run("mark cancel rolls back split", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		ids := t163LinkedCAEventsForRange(t, store, 10)
		at := time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)
		tx, err := store.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var locked int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM audit_export_ranges WHERE start_seq = 1 FOR UPDATE`).Scan(&locked); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		opCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			done <- store.MarkAuditExportPublished(opCtx, []string{ids[0]}, at)
		}()
		t163WaitLockWaiter(t, store, "audit_export_ranges")
		cancel()
		select {
		case err := <-done:
			if err == nil || !errors.Is(err, context.Canceled) {
				_ = tx.Rollback(ctx)
				t.Fatalf("direct MarkPublished cancel err = %v, want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			_ = tx.Rollback(ctx)
			t.Fatal("direct MarkPublished did not return promptly after cancellation")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var ranges, start, end int64
		var state string
		if err := store.Pool().QueryRow(ctx, `
			SELECT count(*), min(start_seq), max(end_seq), min(state)
			FROM audit_export_ranges`).Scan(&ranges, &start, &end, &state); err != nil {
			t.Fatal(err)
		}
		if ranges != 1 || start != 1 || end != 10 || state != "PENDING" {
			t.Fatalf("cancelled direct Mark left ranges=%d %d..%d %s, want original 1..10 PENDING",
				ranges, start, end, state)
		}
		t163AssertRangePartition(t, store, 10)
		if err := store.MarkAuditExportPublished(ctx, []string{ids[0]}, at); err != nil {
			t.Fatalf("retry direct MarkPublished: %v", err)
		}
		event, _, err := store.GetAuditEvent(ctx, ids[0])
		if err != nil || event.OutboxState != "PUBLISHED" {
			t.Fatalf("retried direct publish state=%v err=%v", event, err)
		}
		t163AssertRangePartition(t, store, 10)
	})

	t.Run("concurrent direct marks partition consistently", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		ids := t163LinkedCAEventsForRange(t, store, 12)
		at := time.Date(2026, 12, 19, 17, 1, 0, 0, time.UTC)
		next := at.Add(time.Minute)
		publishIDs := []string{ids[0], ids[1], ids[2], ids[6], ids[7], ids[8]}
		failIDs := []string{ids[3], ids[4], ids[5], ids[9], ids[10], ids[11]}
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			errs <- store.MarkAuditExportPublished(ctx, publishIDs, at)
		}()
		go func() {
			defer wg.Done()
			errs <- store.MarkAuditExportFailed(ctx, failIDs, at, next, "concurrent fail")
		}()
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent direct Mark: %v", err)
			}
		}
		t163AssertRangePartition(t, store, 12)
		published := map[string]bool{}
		failed := map[string]bool{}
		for _, id := range publishIDs {
			published[id] = true
		}
		for _, id := range failIDs {
			failed[id] = true
		}
		for _, id := range ids {
			event, _, err := store.GetAuditEvent(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case published[id]:
				if event.OutboxState != "PUBLISHED" || event.PublishedAt == nil {
					t.Fatalf("published row %s = %s/%v", id, event.OutboxState, event.PublishedAt)
				}
			case failed[id]:
				if event.OutboxState != "FAILED" || event.WORMAttempts != 1 ||
					event.NextAttemptAt == nil || event.LastError != "concurrent fail" {
					t.Fatalf("failed row %s = %+v", id, event)
				}
			default:
				t.Fatalf("unexpected row %s", id)
			}
		}
	})

	t.Run("mark insert failure rolls back split", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		ids := t163LinkedCAEventsForRange(t, store, 6)
		at := time.Date(2026, 12, 19, 17, 2, 0, 0, time.UTC)
		if _, err := store.Pool().Exec(ctx, `
			CREATE OR REPLACE FUNCTION t163_mark_fail_fn() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF NEW.state = 'PUBLISHED' THEN
					RAISE EXCEPTION 'injected range publish failure';
				END IF;
				RETURN NEW;
			END $$;
			CREATE TRIGGER t163_mark_fail
				BEFORE INSERT ON audit_export_ranges FOR EACH ROW
				EXECUTE FUNCTION t163_mark_fail_fn();`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = store.Pool().Exec(context.Background(), `
				DROP TRIGGER IF EXISTS t163_mark_fail ON audit_export_ranges;
				DROP FUNCTION IF EXISTS t163_mark_fail_fn();`)
		})
		if err := store.MarkAuditExportPublished(ctx, []string{ids[0]}, at); err == nil {
			t.Fatal("failing direct MarkPublished succeeded despite injected trigger failure")
		}
		var ranges, start, end int64
		var state string
		if err := store.Pool().QueryRow(ctx, `
			SELECT count(*), min(start_seq), max(end_seq), min(state)
			FROM audit_export_ranges`).Scan(&ranges, &start, &end, &state); err != nil {
			t.Fatal(err)
		}
		if ranges != 1 || start != 1 || end != 6 || state != "PENDING" {
			t.Fatalf("failed direct Mark left ranges=%d %d..%d %s, want original 1..6 PENDING",
				ranges, start, end, state)
		}
		t163AssertRangePartition(t, store, 6)
	})

	t.Run("direct claim cancellation rolls back range split", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		ids := t163LinkedCAEventsForRange(t, store, 10)
		_ = ids
		tx, err := store.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var locked int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM audit_events WHERE chain_seq = 3 FOR UPDATE`).Scan(&locked); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 19, 17, 3, 0, 0, time.UTC)
		opCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			_, err := store.ClaimPendingAuditExportAfter(opCtx, now, 8, 0)
			done <- err
		}()
		t163WaitLockWaiter(t, store, "audit_events")
		cancel()
		select {
		case err := <-done:
			if err == nil || !errors.Is(err, context.Canceled) {
				_ = tx.Rollback(ctx)
				t.Fatalf("direct claim cancel err = %v, want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			_ = tx.Rollback(ctx)
			t.Fatal("direct claim did not return promptly after cancellation")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var ranges, start, end int64
		var state string
		if err := store.Pool().QueryRow(ctx, `
			SELECT count(*), min(start_seq), max(end_seq), min(state)
			FROM audit_export_ranges`).Scan(&ranges, &start, &end, &state); err != nil {
			t.Fatal(err)
		}
		if ranges != 1 || start != 1 || end != 10 || state != "PENDING" {
			t.Fatalf("cancelled direct claim left ranges=%d %d..%d %s, want original 1..10 PENDING",
				ranges, start, end, state)
		}
		t163AssertRangePartition(t, store, 10)
		claim, err := store.ClaimPendingAuditExportAfter(ctx, now, 8, 0)
		if err != nil {
			t.Fatalf("retry direct claim: %v", err)
		}
		if claim == nil || len(claim.Events) != 8 {
			t.Fatalf("retry direct claim = %+v, want 8 events", claim)
		}
		var r2, covering int
		if err := store.Pool().QueryRow(ctx, `
			SELECT (SELECT count(*) FROM audit_export_ranges),
			       (SELECT COALESCE(sum(end_seq-start_seq+1),0) FROM audit_export_ranges)`).
			Scan(&r2, &covering); err != nil {
			t.Fatal(err)
		}
		if r2 != 2 || covering != 10 {
			t.Fatalf("post-claim range split count=%d covered=%d, want 2/10", r2, covering)
		}
		t163AssertRangePartition(t, store, 10)
	})
}

// T163 residual MED-1: pre-0026 schema 0019-0024 has deferrable append_seq /
// unlinked rows but no 0026 compact columns, export_tracked flag or range
// table. Startup BackfillAuditChain and the background linker must link legacy
// rows without raw missing-column errors, and claim/mark/export/purge must use
// the legacy fallbacks without hanging.
func TestIntegrationT163Schema0024UnlinkedLinkerBackfillExportPurge(t *testing.T) {
	scratch := t163ScratchBefore0026(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)
	var hasAppendSeq, hasRanges, hasCompact bool
	if err := scratch.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
		               WHERE table_schema = current_schema()
		                 AND table_name = 'audit_events' AND column_name = 'append_seq'),
		       to_regclass('audit_export_ranges') IS NOT NULL,
		       EXISTS (SELECT 1 FROM information_schema.columns
		               WHERE table_schema = current_schema()
		                 AND table_name = 'audit_events' AND column_name = 'payload_compact')`).
		Scan(&hasAppendSeq, &hasRanges, &hasCompact); err != nil {
		t.Fatal(err)
	}
	if !hasAppendSeq || hasRanges || hasCompact {
		t.Fatalf("schema 0024 fixture = append_seq:%v ranges:%v compact:%v, want true/false/false",
			hasAppendSeq, hasRanges, hasCompact)
	}
	insertUnlinked := func(seq int64) audit.Event {
		event := t163Event(seq, at.Add(time.Duration(seq-9100)*time.Second))
		event.Source = "CA"
		if _, err := scratch.pool.Exec(ctx, `
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source,
				 projection_version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,0,'','','PENDING','CA',3)`,
			event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
			event.EventTime, event.RecordedAt, event.Payload); err != nil {
			t.Fatalf("insert unlinked legacy event %d: %v", seq, err)
		}
		return event
	}
	hashFor := func(event audit.Event, prev string) string {
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := audit.RecordHash(projected, prev)
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}

	// 1. BackfillAuditChain on 0019-0024 links a crash-left chain_seq=0 row
	// directly with legacy columns (no 0026 objects).
	e1 := insertUnlinked(9100)
	wantHash1 := hashFor(e1, audit.GenesisHash)
	if err := postgres.BackfillAuditChain(ctx, scratch.pool); err != nil {
		t.Fatalf("BackfillAuditChain on schema 0024 with unlinked row: %v", err)
	}
	var seq1 int64
	var hash1, state1 string
	if err := scratch.pool.QueryRow(ctx, `
		SELECT chain_seq, record_hash, outbox_state FROM audit_events WHERE event_id = $1`,
		e1.EventID).Scan(&seq1, &hash1, &state1); err != nil {
		t.Fatal(err)
	}
	if seq1 != 1 || hash1 != wantHash1 || state1 != "PENDING" {
		t.Fatalf("backfilled schema-0024 row = seq %d hash %s state %s, want 1/%s/PENDING",
			seq1, hash1, state1, wantHash1)
	}
	var headSeq int64
	var headHash string
	if err := scratch.pool.QueryRow(ctx, `
		SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).Scan(&headSeq, &headHash); err != nil {
		t.Fatal(err)
	}
	if headSeq != 1 || headHash != wantHash1 {
		t.Fatalf("chain head after backfill = %d/%s, want 1/%s", headSeq, headHash, wantHash1)
	}

	// 2. Open a Store on schema 0024 with another unlinked row present: the
	// startup/notified background linker must link it on legacy columns and
	// WaitForAuditChainLinked must not hang or surface a raw 42703 error.
	e2 := insertUnlinked(9101)
	wantHash2 := hashFor(e2, wantHash1)
	store := t121ScratchStore(t, scratch.schema)
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := store.WaitForAuditChainLinked(waitCtx); err != nil {
		t.Fatalf("WaitForAuditChainLinked on schema 0024 with unlinked row: %v", err)
	}
	var seq2 int64
	var hash2 string
	if err := scratch.pool.QueryRow(ctx, `
		SELECT chain_seq, record_hash FROM audit_events WHERE event_id = $1`, e2.EventID).
		Scan(&seq2, &hash2); err != nil {
		t.Fatal(err)
	}
	if seq2 != 2 || hash2 != wantHash2 {
		t.Fatalf("background linked schema-0024 row = seq %d hash %s, want 2/%s",
			seq2, hash2, wantHash2)
	}
	var rangesStill int
	if err := scratch.pool.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_name = 'audit_export_ranges'`).
		Scan(&rangesStill); err != nil {
		t.Fatal(err)
	}
	if rangesStill != 0 {
		t.Fatalf("legacy linker unexpectedly created audit_export_ranges")
	}

	// 3. Export/claim/publish and purge work through the pre-0026 fallbacks.
	dir := t.TempDir()
	exportClock := func() time.Time { return at.Add(time.Hour) }
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(exportClock)
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("schema-0024 export: %v", err)
	}
	if result.Exported != 2 || result.Failed != 0 || result.Files != 1 {
		t.Fatalf("schema-0024 export result = %+v, want 2 events in 1 file", result)
	}
	files, err := worm.VerifyDirectory(dir, "")
	if err != nil {
		t.Fatalf("verify schema-0024 export: %v", err)
	}
	if len(files) != 1 || len(files[0].Records) != 2 {
		t.Fatalf("verified schema-0024 files = %d, want 1 file with 2 events", len(files))
	}
	var published int
	if err := scratch.pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_events WHERE outbox_state = 'PUBLISHED' AND published_at IS NOT NULL`).
		Scan(&published); err != nil {
		t.Fatal(err)
	}
	if published != 2 {
		t.Fatalf("schema-0024 published rows = %d, want 2", published)
	}
	purgeCtx, purgeCancel := context.WithTimeout(ctx, 5*time.Second)
	defer purgeCancel()
	removed, err := store.PurgePublishedAuditEvents(purgeCtx, at.Add(2*time.Hour), 100)
	if err != nil {
		t.Fatalf("schema-0024 purge: %v", err)
	}
	if removed != 2 {
		t.Fatalf("schema-0024 purged %d rows, want 2", removed)
	}
	var survivors, tombstones int
	var startSeq int64
	var startHash string
	if err := scratch.pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_events),
		       (SELECT count(*) FROM audit_event_tombstones),
		       start_seq, start_hash FROM audit_chain WHERE id = 1`).
		Scan(&survivors, &tombstones, &startSeq, &startHash); err != nil {
		t.Fatal(err)
	}
	if survivors != 0 || tombstones != 2 || startSeq != 3 || startHash != wantHash2 {
		t.Fatalf("schema-0024 purge end = survivors:%d tombstones:%d anchor:%d/%s, want 0/2/3/%s",
			survivors, tombstones, startSeq, startHash, wantHash2)
	}
}
