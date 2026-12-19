package postgres_test

import (
	"context"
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
)

// T57: Postgres append must serialize on audit_chain, so concurrent writers get
// a single contiguous chain instead of forking from the same predecessor.
func TestIntegrationAuditChainAppendAndConcurrentNoFork(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())

	const writers = 24
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			err := store.WithTx(ctx, func(repo domain.Repository) error {
				return repo.AppendAudit(ctx, t57PostgresEvent(n))
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent append: %v", err)
	}

	events := t57ReadEvents(t, store.Pool())
	if len(events) != writers {
		t.Fatalf("events = %d, want %d", len(events), writers)
	}
	for i, event := range events {
		if event.ChainSeq != int64(i+1) {
			t.Fatalf("event %d chain_seq = %d, want %d", i, event.ChainSeq, i+1)
		}
		if i == 0 && event.PrevRecordHash != audit.GenesisHash {
			t.Fatalf("first prev = %s, want genesis", event.PrevRecordHash)
		}
		if i > 0 && event.PrevRecordHash != events[i-1].RecordHash {
			t.Fatalf("event %d prev = %s, want %s", event.ChainSeq, event.PrevRecordHash, events[i-1].RecordHash)
		}
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("postgres chain failed verification: %v", issue)
	}
	head := t57ReadHead(t, store.Pool())
	if head.LastSeq != writers || head.LastHash != events[len(events)-1].RecordHash {
		t.Fatalf("head = %+v, want seq %d hash %s", head, writers, events[len(events)-1].RecordHash)
	}
	if issue := audit.VerifyChainHead(events, audit.GenesisAnchor(), head); issue != nil {
		t.Fatalf("postgres head verification failed: %v", issue)
	}
}

func TestIntegrationAuditChainDetectsTamperAndDeletion(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())
	t.Cleanup(func() { t57ResetChain(t, store.Pool()) })

	for i := 0; i < 3; i++ {
		if err := store.WithTx(ctx, func(repo domain.Repository) error {
			return repo.AppendAudit(ctx, t57PostgresEvent(i))
		}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	events := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("clean chain failed: %v", issue)
	}

	// Tamper with a stored payload; the chain hash must no longer match.
	var (
		tamperLegacy  []byte
		tamperCompact []byte
		tamperEnc     int16
	)
	if err := store.Pool().QueryRow(ctx, `
		SELECT payload, payload_compact, payload_encoding
		FROM audit_events WHERE chain_seq = 1`).
		Scan(&tamperLegacy, &tamperCompact, &tamperEnc); err != nil {
		t.Fatal(err)
	}
	tamperRaw, err := postgres.DecodeStoredAuditPayload(tamperEnc, tamperCompact, tamperLegacy)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(tamperRaw), `"TTL_Seconds":300`, `"TTL_Seconds":301`, 1)
	if tampered == string(tamperRaw) {
		t.Fatalf("payload had no TTL_Seconds field to tamper: %s", tamperRaw)
	}
	tamperCompact, tamperEnc, err = postgres.EncodeStoredAuditPayload([]byte(tampered))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `
		UPDATE audit_events SET payload = NULL, payload_compact = $1, payload_encoding = $2
		WHERE chain_seq = 1`, tamperCompact, tamperEnc); err != nil {
		t.Fatal(err)
	}
	if issue := audit.VerifyChain(t57ReadEvents(t, store.Pool()), audit.GenesisAnchor()); issue == nil || issue.ChainSeq != 1 {
		t.Fatalf("tampered chain break = %+v, want seq 1", issue)
	}

	// Rebuild a clean three-record chain, then delete the middle row: the
	// verifier must report the gap.
	t57ResetChain(t, store.Pool())
	for i := 0; i < 3; i++ {
		if err := store.WithTx(ctx, func(repo domain.Repository) error {
			return repo.AppendAudit(ctx, t57PostgresEvent(i))
		}); err != nil {
			t.Fatalf("re-append %d: %v", i, err)
		}
	}
	t162WaitAuditChainLinked(t, store)
	if _, err := store.Pool().Exec(ctx, `DELETE FROM audit_events WHERE chain_seq = 2`); err != nil {
		t.Fatal(err)
	}
	if issue := audit.VerifyChain(t57ReadEvents(t, store.Pool()), audit.GenesisAnchor()); issue == nil || issue.ChainSeq != 3 {
		t.Fatalf("deleted-middle break = %+v, want seq 3", issue)
	}

	// Deleting the last row is only visible against the anchored head.
	head := t57ReadHead(t, store.Pool())
	if _, err := store.Pool().Exec(ctx, `DELETE FROM audit_events WHERE chain_seq = 3`); err != nil {
		t.Fatal(err)
	}
	if issue := audit.VerifyChainHead(t57ReadEvents(t, store.Pool()), audit.GenesisAnchor(), head); issue == nil || issue.Kind != audit.BreakHead {
		t.Fatalf("deleted-last break = %+v, want head break", issue)
	}
}

// TestIntegrationAuditChainBackfill follows chain_seq order (the order chosen by
// migration 0011), not recorded_at, and updates the anchored head.
func TestIntegrationAuditChainBackfill(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())

	// seq 1 has the *latest* recorded_at and seq 2 the earliest. If backfill
	// re-sorted by recorded_at the resulting chain would differ.
	rows := []struct {
		seq        int64
		eventID    string
		recordedAt time.Time
	}{
		{1, "00000000-0000-4000-8000-000000000101", time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)},
		{2, "00000000-0000-4000-8000-000000000102", time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)},
		{3, "00000000-0000-4000-8000-000000000103", time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC)},
	}
	for _, row := range rows {
		event := t57PostgresEvent(int(row.seq))
		if _, err := store.Pool().Exec(ctx, `
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'','','PENDING')`,
			row.eventID, audit.SchemaVersion, event.RequestID, string(event.EventType),
			row.recordedAt, row.recordedAt, event.Payload, row.seq); err != nil {
			t.Fatalf("seed legacy row %d: %v", row.seq, err)
		}
	}

	if err := postgres.BackfillAuditChain(ctx, store.Pool()); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	events := t57ReadEvents(t, store.Pool())
	if len(events) != len(rows) {
		t.Fatalf("events = %d, want %d", len(events), len(rows))
	}
	for i, event := range events {
		if event.ChainSeq != int64(i+1) {
			t.Fatalf("event %d chain_seq = %d, want %d", i, event.ChainSeq, i+1)
		}
		if event.RecordHash == "" {
			t.Fatalf("event %d was not backfilled", event.ChainSeq)
		}
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("backfilled chain failed: %v", issue)
	}
	head := t57ReadHead(t, store.Pool())
	if head.LastSeq != int64(len(rows)) || head.LastHash != events[len(events)-1].RecordHash {
		t.Fatalf("head after backfill = %+v, want seq %d", head, len(rows))
	}

	// Backfill is idempotent.
	before := t57ReadEvents(t, store.Pool())
	if err := postgres.BackfillAuditChain(ctx, store.Pool()); err != nil {
		t.Fatalf("second backfill: %v", err)
	}
	after := t57ReadEvents(t, store.Pool())
	for i := range before {
		if before[i].RecordHash != after[i].RecordHash || before[i].PrevRecordHash != after[i].PrevRecordHash {
			t.Fatalf("second backfill rewrote chain row %d", i)
		}
	}
}

func TestIntegrationAuditChainSchema(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()

	var nullable, hasDefault bool
	if err := store.Pool().QueryRow(ctx, `
		SELECT is_nullable = 'NO', column_default LIKE 'nextval(%'
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'audit_events' AND column_name = 'chain_seq'`,
	).Scan(&nullable, &hasDefault); err != nil {
		t.Fatalf("chain_seq column: %v", err)
	}
	if !nullable || !hasDefault {
		t.Fatalf("chain_seq nullable=%v default=%v, want NOT NULL with sequence default", nullable, hasDefault)
	}

	var unique bool
	if err := store.Pool().QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_indexes
			WHERE schemaname = current_schema()
			  AND tablename = 'audit_events'
			  AND indexdef LIKE 'CREATE UNIQUE INDEX%chain_seq%'
		)`).Scan(&unique); err != nil {
		t.Fatal(err)
	}
	if !unique {
		t.Fatal("audit_events.chain_seq has no unique index")
	}

	t57ResetChain(t, store.Pool())
	head := t57ReadHead(t, store.Pool())
	if head.LastSeq != 0 || head.LastHash != audit.GenesisHash {
		t.Fatalf("genesis head = %+v, want seq 0 and 64 zeros", head)
	}
}

// TestIntegrationAuditChainMigrationBackfillOrder applies the real 0011 SQL to
// a scratch schema seeded before the migration, proving chain_seq is assigned by
// (recorded_at, event_id) and that hashes follow the final chain_seq order.
func TestIntegrationAuditChainMigrationBackfillOrder(t *testing.T) {
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	store, _ := integrationStore(t)
	ctx := context.Background()

	schema := fmt.Sprintf("t57_backfill_%d", time.Now().UnixNano())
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

	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && entry.Name() < "0011" {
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
			t.Fatalf("apply %s in scratch schema: %v", name, err)
		}
	}

	// Two rows share recorded_at; the event_id tie-breaker must order them.
	rows := []struct {
		eventID    string
		recordedAt time.Time
	}{
		{"00000000-0000-4000-8000-000000000203", time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)},
		{"00000000-0000-4000-8000-000000000201", time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)},
		{"00000000-0000-4000-8000-000000000202", time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC)},
	}
	for _, row := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at, payload)
			VALUES ($1, $2, $3, $4, $5, $5, $6)`,
			row.eventID, audit.SchemaVersion, "11111111-1111-4111-8111-111111111111",
			string(audit.EventTypeRequestReceived), row.recordedAt,
			`{"Subject_UUID":"22222222-2222-4222-8222-222222222222"}`); err != nil {
			t.Fatalf("seed %s: %v", row.eventID, err)
		}
	}

	migration, err := os.ReadFile("migrations/0011_s7_audit_chain.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(migration)); err != nil {
		t.Fatalf("apply 0011: %v", err)
	}
	anchorMigration, err := os.ReadFile("migrations/0013_s7_audit_chain_anchor.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(anchorMigration)); err != nil {
		t.Fatalf("apply 0013: %v", err)
	}
	projectionMigration, err := os.ReadFile("migrations/0015_s10_audit_projection_version.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(projectionMigration)); err != nil {
		t.Fatalf("apply 0015: %v", err)
	}

	rowsResult, err := pool.Query(ctx, `SELECT event_id::text FROM audit_events ORDER BY chain_seq`)
	if err != nil {
		t.Fatal(err)
	}
	var ordered []string
	for rowsResult.Next() {
		var eventID string
		if err := rowsResult.Scan(&eventID); err != nil {
			rowsResult.Close()
			t.Fatal(err)
		}
		ordered = append(ordered, eventID)
	}
	rowsResult.Close()
	wantOrder := []string{
		"00000000-0000-4000-8000-000000000202",
		"00000000-0000-4000-8000-000000000201",
		"00000000-0000-4000-8000-000000000203",
	}
	if strings.Join(ordered, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("chain_seq order = %v, want %v", ordered, wantOrder)
	}

	if err := postgres.BackfillAuditChain(ctx, pool); err != nil {
		t.Fatalf("backfill scratch schema: %v", err)
	}
	events := t57ReadEvents(t, pool)
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("migrated scratch chain failed: %v", issue)
	}
	head := t57ReadHead(t, pool)
	if head.LastSeq != int64(len(rows)) {
		t.Fatalf("head seq = %d, want %d", head.LastSeq, len(rows))
	}
}

func t57PostgresEvent(n int) audit.Event {
	eventTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC).Add(time.Duration(n) * time.Second)
	return audit.Event{
		EventID:       fmt.Sprintf("00000000-0000-4000-8000-%012d", n+1),
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "11111111-1111-4111-8111-111111111111",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     eventTime,
		RecordedAt:    eventTime.Add(time.Millisecond),
		Payload: []byte(`{"Subject_UUID":"22222222-2222-4222-8222-222222222222",` +
			`"Subject_Account":"alice@example.com","Subject_Type":"HUMAN",` +
			`"ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
			`"Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10",` +
			`"Target_UUID":"80000000-0000-4000-8000-000000000001",` +
			`"Target_Hostname":"prod-db","Target_IP":"10.0.0.20",` +
			`"App_Context":"ssh","App_Context_Source":"DECLARED",` +
			`"Principals":["alice"],"TTL_Seconds":300,"Request_Origin":"CLI"}`),
	}
}

func t57ReadEvents(t *testing.T, pool *pgxpool.Pool) []audit.Event {
	t.Helper()
	t162WaitAuditChainLinkedPool(t, pool)
	var hasCompact bool
	if err := pool.QueryRow(context.Background(), `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = 'audit_events'
			  AND column_name = 'payload_compact'
		)`).Scan(&hasCompact); err != nil {
		t.Fatal(err)
	}
	query := `
		SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
		       payload, chain_seq, prev_record_hash, record_hash, projection_version
		FROM audit_events
		ORDER BY chain_seq`
	if hasCompact {
		query = `
		SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
		       payload, payload_compact, payload_encoding, chain_seq, prev_record_hash,
		       record_hash, projection_version
		FROM audit_events
		ORDER BY chain_seq`
	}
	rows, err := pool.Query(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	var out []audit.Event
	for rows.Next() {
		var event audit.Event
		if hasCompact {
			var (
				legacyPayload   []byte
				compactPayload  []byte
				payloadEncoding int16
			)
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &legacyPayload, &compactPayload, &payloadEncoding,
				&event.ChainSeq, &event.PrevRecordHash, &event.RecordHash, &event.ProjectionVersion); err != nil {
				t.Fatal(err)
			}
			decoded, err := postgres.DecodeStoredAuditPayload(payloadEncoding, compactPayload, legacyPayload)
			if err != nil {
				t.Fatal(err)
			}
			event.Payload = decoded
		} else {
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &event.Payload,
				&event.ChainSeq, &event.PrevRecordHash, &event.RecordHash, &event.ProjectionVersion); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func t57ReadHead(t *testing.T, pool *pgxpool.Pool) audit.ChainHead {
	t.Helper()
	t162WaitAuditChainLinkedPool(t, pool)
	var head audit.ChainHead
	if err := pool.QueryRow(context.Background(),
		`SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).
		Scan(&head.LastSeq, &head.LastHash); err != nil {
		t.Fatal(err)
	}
	return head
}

func t57ResetChain(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `TRUNCATE audit_events, audit_export_ranges RESTART IDENTITY`); err != nil {
		t.Fatalf("truncate audit_events: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_chain (id, last_seq, last_hash, start_seq, start_hash)
		VALUES (1, 0, repeat('0', 64), 1, repeat('0', 64))
		ON CONFLICT (id) DO UPDATE SET last_seq = 0, last_hash = repeat('0', 64),
			start_seq = 1, start_hash = repeat('0', 64), updated_at = now()`,
	); err != nil {
		t.Fatalf("reset audit_chain: %v", err)
	}
}
