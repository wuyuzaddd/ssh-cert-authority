package postgres_test

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

// T165 A2 + T161 + T163: exercise the real 0018 -> 0019-0026 forward migration
// path in a scratch schema: existing audit rows get append_seq backfilled from
// chain_seq, the new sequence continues forward, existing pending secondary
// routes are backfilled, the lock-and-get helpers are installed, 0024 replaces
// the trust issuance helper with the shared lock mode, and 0026 adds compact
// storage plus range export state/backfill.
func TestIntegrationT165Migrations0018To0026Backfill(t *testing.T) {
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("t165_mig_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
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
		if !entry.IsDir() && entry.Name() < "0019" {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	apply := func(name string) {
		body, err := os.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(body)); err != nil {
			t.Fatalf("apply migration %s: %v", name, err)
		}
	}
	for _, name := range names {
		apply(name)
	}

	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	const (
		requestID  = "11111111-1111-4111-8111-111111111111"
		primary    = "44444444-4444-4444-8444-444444444444"
		secondary1 = "55555555-5555-4555-8555-555555555555"
		secondary2 = "66666666-6666-4666-8666-666666666666"
	)
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source, projection_version)
		VALUES ('e1650000-0000-4000-8000-000000000001','1.0',$1,'REQUEST_RECEIVED',$2,$2,
		        '{"Subject_UUID":"22222222-2222-4222-8222-222222222222","TTL_Seconds":300}'::jsonb,
		        1,repeat('0',64),repeat('a',64),'PUBLISHED','CA',3)`, requestID, at); err != nil {
		t.Fatalf("seed audit event: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO certificate_requests (
			request_id, status, created_at, updated_at, expires_at,
			requested_ttl_seconds, effective_ttl_seconds, principals, public_key,
			subject_uuid, subject_type, initiator_uuid, target_uuid,
			connection_mode, app_context, app_context_source,
			approver_device_uuid, approver_device_uuids)
		VALUES ($1,'PENDING',$2,$2,$3,300,300,ARRAY['alice'],'ssh-ed25519 AAAA',
		        '22222222-2222-4222-8222-222222222222','HUMAN',
		        '33333333-3333-4333-8333-333333333333',
		        '77777777-7777-4777-8777-777777777777',
		        'DIRECT','ssh','DECLARED',$4,$5::jsonb)`,
		requestID, at, at.Add(time.Hour), primary,
		`["`+primary+`","`+secondary1+`","`+secondary2+`"]`); err != nil {
		t.Fatalf("seed pending request: %v", err)
	}

	var hasAppendSeq bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = 'audit_events'
		   AND column_name = 'append_seq')`).Scan(&hasAppendSeq); err != nil {
		t.Fatal(err)
	}
	if hasAppendSeq {
		t.Fatal("0018 scratch schema unexpectedly has append_seq")
	}

	for _, name := range []string{
		"0019_s13_perf_indexes.sql",
		"0020_s13_request_secondary_routes.sql",
		"0021_s13_drop_hot_insert_indexes.sql",
		"0022_s13_lock_and_get_functions.sql",
		"0023_s13_lock_and_get_issuance.sql",
	} {
		apply(name)
	}
	// Preserve backward compatibility of the published 0023 helper before
	// applying 0024: it still exists exactly once with the exclusive lock.
	var trustFunctionDef string
	if err := pool.QueryRow(ctx, `
		SELECT pg_get_functiondef('sshca_lock_trust_and_get_ca_key(text)'::regprocedure)`).
		Scan(&trustFunctionDef); err != nil {
		t.Fatalf("read 0023 trust lock helper: %v", err)
	}
	if !strings.Contains(trustFunctionDef, "PERFORM pg_advisory_xact_lock(1397966915);") ||
		strings.Contains(trustFunctionDef, "pg_advisory_xact_lock_shared") {
		t.Fatalf("0023 trust lock helper lost its exclusive lock:\n%s", trustFunctionDef)
	}

	apply("0024_s13_shared_trust_lock.sql")

	var appendSeq, chainSeq int64
	if err := pool.QueryRow(ctx, `
		SELECT append_seq, chain_seq FROM audit_events
		WHERE event_id = 'e1650000-0000-4000-8000-000000000001'`).Scan(&appendSeq, &chainSeq); err != nil {
		t.Fatal(err)
	}
	if appendSeq != 1 || chainSeq != 1 {
		t.Fatalf("backfilled append_seq=%d chain_seq=%d, want 1/1", appendSeq, chainSeq)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source, projection_version)
		VALUES ('e1650000-0000-4000-8000-000000000002','1.0',$1,'REQUEST_RECEIVED',$2,$2,
		        '{"Subject_UUID":"22222222-2222-4222-8222-222222222222","TTL_Seconds":300}'::jsonb,
		        2,repeat('a',64),repeat('b',64),'PUBLISHED','CA',3)`, requestID, at); err != nil {
		t.Fatalf("insert post-migration audit event: %v", err)
	}
	if err := pool.QueryRow(ctx, `
		SELECT append_seq FROM audit_events
		WHERE event_id = 'e1650000-0000-4000-8000-000000000002'`).Scan(&appendSeq); err != nil {
		t.Fatal(err)
	}
	if appendSeq != 2 {
		t.Fatalf("new row append_seq = %d, want sequence to continue at 2", appendSeq)
	}

	var routes int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM certificate_request_secondary_routes WHERE request_id = $1`, requestID).Scan(&routes); err != nil {
		t.Fatal(err)
	}
	if routes != 2 {
		t.Fatalf("backfilled secondary routes = %d, want 2 (excluding primary route)", routes)
	}
	var functions int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = current_schema()
		  AND p.proname IN ('sshca_lock_and_get_idempotency','sshca_lock_and_get_audit_batch',
		                    'sshca_lock_trust_and_get_ca_key','sshca_lock_device_and_get_request')`).Scan(&functions); err != nil {
		t.Fatal(err)
	}
	if functions != 4 {
		t.Fatalf("lock-and-get functions = %d, want 4", functions)
	}
	var trustFunctions int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = current_schema()
		  AND p.proname = 'sshca_lock_trust_and_get_ca_key'`).Scan(&trustFunctions); err != nil {
		t.Fatal(err)
	}
	if trustFunctions != 1 {
		t.Fatalf("sshca_lock_trust_and_get_ca_key functions = %d, want exactly 1 after 0024", trustFunctions)
	}
	trustFunctionDef = ""
	if err := pool.QueryRow(ctx, `
		SELECT pg_get_functiondef('sshca_lock_trust_and_get_ca_key(text)'::regprocedure)`).
		Scan(&trustFunctionDef); err != nil {
		t.Fatalf("read 0024 trust lock helper: %v", err)
	}
	if !strings.Contains(trustFunctionDef, "PERFORM pg_advisory_xact_lock_shared(1397966915);") {
		t.Fatalf("0024 trust lock helper is not shared-locked:\n%s", trustFunctionDef)
	}
	if strings.Contains(trustFunctionDef, "PERFORM pg_advisory_xact_lock(1397966915);") {
		t.Fatalf("0024 trust lock helper still takes the exclusive lock:\n%s", trustFunctionDef)
	}
	var expiredIndexes int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema()
		  AND c.relname IN ('certificate_requests_expiry_idx','idempotency_keys_expiry_idx')`).Scan(&expiredIndexes); err != nil {
		t.Fatal(err)
	}
	if expiredIndexes != 0 {
		t.Fatalf("0021 left %d dropped expiry index(es)", expiredIndexes)
	}

	apply("0026_s13_audit_storage_compaction.sql")
	if err := postgres.BackfillAuditStorage(ctx, pool); err != nil {
		t.Fatalf("0026 storage backfill: %v", err)
	}
	var compactColumns, batchIndex int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name IN ('audit_events','idempotency_keys','audit_batches')
		  AND column_name IN ('payload_compact','payload_encoding','export_tracked',
		                      'response_compact','response_encoding',
		                      'canonical_compact','canonical_encoding')`).Scan(&compactColumns); err != nil {
		t.Fatal(err)
	}
	if compactColumns != 7 {
		t.Fatalf("0026 compact storage columns = %d, want 7", compactColumns)
	}
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relname = 'audit_events_batch_idx'`).Scan(&batchIndex); err != nil {
		t.Fatal(err)
	}
	if batchIndex != 0 {
		t.Fatalf("0026 left audit_events_batch_idx (%d)", batchIndex)
	}
	var legacyPayloads, trackedRows, exportRanges int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE payload_encoding = 0 OR payload IS NOT NULL OR payload_compact IS NULL`).Scan(&legacyPayloads); err != nil {
		t.Fatal(err)
	}
	if legacyPayloads != 0 {
		t.Fatalf("0026 backfill left %d legacy audit payload rows", legacyPayloads)
	}
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_events WHERE chain_seq > 0 AND NOT export_tracked`).Scan(&trackedRows); err != nil {
		t.Fatal(err)
	}
	if trackedRows != 0 {
		t.Fatalf("0026 backfill left %d untracked linked audit rows", trackedRows)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_export_ranges`).Scan(&exportRanges); err != nil {
		t.Fatal(err)
	}
	if exportRanges < 1 {
		t.Fatalf("0026 export range backfill = %d, want at least 1", exportRanges)
	}
	var coveredRows int
	if err := pool.QueryRow(ctx, `
		SELECT COALESCE(sum(end_seq - start_seq + 1), 0)
		FROM audit_export_ranges
		WHERE state = 'PUBLISHED'`).Scan(&coveredRows); err != nil {
		t.Fatal(err)
	}
	if coveredRows != 2 {
		t.Fatalf("0026 backfilled PUBLISHED range coverage = %d rows, want 2", coveredRows)
	}
}
