package postgres_test

import (
	"context"
	"fmt"
	"os"
	"sort"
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
		if !entry.IsDir() && entry.Name() < "0026" {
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

	// Re-upgrade from the converted legacy rows: auth chain and payload
	// equivalence remain intact.
	if err := postgres.Migrate(ctx, scratch.pool); err != nil {
		t.Fatalf("re-Migrate after legacy conversion: %v", err)
	}
	for _, row := range rows {
		stored, _, err := store.GetAuditEvent(ctx, row.event.EventID)
		if err != nil {
			t.Fatalf("GetAuditEvent after re-upgrade: %v", err)
		}
		if stored.RecordHash != row.hash || len(stored.Payload) == 0 {
			t.Fatalf("seq %d changed after rollback/forward cycle", row.seq)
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
