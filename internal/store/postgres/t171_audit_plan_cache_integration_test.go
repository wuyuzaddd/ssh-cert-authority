package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

// T171 regression: FindExistingAuditEvents must not leave a cached named
// prepared statement whose generic Seq Scan plan was chosen while audit_events
// was empty/small and then remains cached as the table grows. With a one
// connection pool the lookup calls and the pg_prepared_statements observer share
// one session; the observer uses the simple protocol so it never prepares
// itself. On the unfixed cache-statement path the target SQL is visible in
// pg_prepared_statements (deterministic fail-before); with per-call custom
// planning it is absent while classification/error semantics are unchanged.
func TestIntegrationT171AuditPlanCacheNoCachedStatement(t *testing.T) {
	store := t171OneConnStore(t)
	t171CleanupAuditTables(t, store)
	ctx := context.Background()
	if got := store.Pool().Config().MaxConns; got != 1 {
		t.Fatalf("pool max_conns = %d, want 1", got)
	}

	freshWarmup := t171UUIDs("1713c000-0000-4000-8000-", 100000, 500)
	for round := 1; round <= 6; round++ {
		hot, tombstoned, err := store.FindExistingAuditEvents(ctx, freshWarmup)
		if err != nil {
			t.Fatalf("warmup round %d FindExistingAuditEvents: %v", round, err)
		}
		if len(hot) != 0 || len(tombstoned) != 0 {
			t.Fatalf("warmup round %d classified fresh IDs as hot=%d tombstones=%d",
				round, len(hot), len(tombstoned))
		}
	}
	count, statements := t171PreparedAuditStatements(t, store)
	if count != 0 {
		t.Fatalf("after 6 empty-table lookups, pg_prepared_statements has %d target statement(s): %s",
			count, statements)
	}

	hotID := "1711a000-0000-4000-8000-000000000001"
	tombstoneID := "1712b000-0000-4000-8000-000000000002"
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at, payload)
		VALUES ($1::uuid, '1.0', '17100000-0000-4000-8000-0000000000aa',
		        'REQUEST_RECEIVED', now(), now(), '{}'::jsonb)`, hotID); err != nil {
		t.Fatalf("seed hot audit row: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_event_tombstones (event_id, content_hash, purged_at)
		VALUES ($1::uuid, repeat('a', 64), now())`, tombstoneID); err != nil {
		t.Fatalf("seed audit tombstone: %v", err)
	}

	// Parameter count must not affect planning or classification, and uppercase
	// UUID spellings must map to the same normalized dedup keys.
	freshOne := t171UUIDs("1713c000-0000-4000-8000-", 200000, 10)
	for _, ids := range [][]string{freshOne[:1], freshOne} {
		hot, tombstoned, err := store.FindExistingAuditEvents(ctx, ids)
		if err != nil {
			t.Fatalf("fresh lookup len=%d: %v", len(ids), err)
		}
		if len(hot) != 0 || len(tombstoned) != 0 {
			t.Fatalf("fresh lookup len=%d classified hot=%d tombstones=%d",
				len(ids), len(hot), len(tombstoned))
		}
	}

	mixed := make([]string, 0, 500)
	mixed = append(mixed, strings.ToUpper(hotID), strings.ToUpper(tombstoneID))
	freshMixed := t171UUIDs("1713c000-0000-4000-8000-", 300000, 498)
	for i := range freshMixed {
		if i%2 == 0 {
			freshMixed[i] = strings.ToUpper(freshMixed[i])
		}
	}
	mixed = append(mixed, freshMixed...)
	for round := 1; round <= 2; round++ {
		hot, tombstoned, err := store.FindExistingAuditEvents(ctx, mixed)
		if err != nil {
			t.Fatalf("mixed round %d FindExistingAuditEvents: %v", round, err)
		}
		if len(hot) != 1 || len(tombstoned) != 1 {
			t.Fatalf("mixed round %d classified hot=%d tombstones=%d, want 1/1",
				round, len(hot), len(tombstoned))
		}
		hotKey := audit.UUIDValueKey(hotID)
		tombstoneKey := audit.UUIDValueKey(tombstoneID)
		if _, ok := hot[hotKey]; !ok {
			t.Fatalf("mixed round %d missing hot key for %s", round, hotID)
		}
		if _, ok := tombstoned[tombstoneKey]; !ok {
			t.Fatalf("mixed round %d missing tombstone key for %s", round, tombstoneID)
		}
		if _, ok := hot[tombstoneKey]; ok {
			t.Fatalf("mixed round %d tombstoned ID classified HOT", round)
		}
		if _, ok := tombstoned[hotKey]; ok {
			t.Fatalf("mixed round %d hot ID classified TOMBSTONE", round)
		}
		for _, id := range freshMixed {
			key := audit.UUIDValueKey(id)
			if _, ok := hot[key]; ok {
				t.Fatalf("mixed round %d fresh ID %s classified HOT", round, id)
			}
			if _, ok := tombstoned[key]; ok {
				t.Fatalf("mixed round %d fresh ID %s classified TOMBSTONE", round, id)
			}
		}
	}
	count, statements = t171PreparedAuditStatements(t, store)
	if count != 0 {
		t.Fatalf("after seeded lookups, pg_prepared_statements has %d target statement(s): %s",
			count, statements)
	}

	if _, _, err := store.FindExistingAuditEvents(ctx, []string{"not-a-uuid"}); err == nil {
		t.Fatal("malformed UUID lookup succeeded, want error")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	hot, tombstoned, err := store.FindExistingAuditEvents(canceled, freshWarmup[:1])
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled lookup error = %v, want context.Canceled", err)
	}
	if hot != nil || tombstoned != nil {
		t.Fatalf("canceled lookup returned maps hot=%v tombstones=%v, want nil", hot, tombstoned)
	}

	t.Logf("T171 max_conns=1 warmup_rounds=6 and seeded mixed/parameter-count lookups left 0 target prepared statements")
}

// T171 compatibility with the default maxConns=64 pool and the service-level
// dedup contract: uppercase/lowercase hot and tombstone IDs classify by UUID
// value, fresh IDs stay fresh, and a batch carrying either identity conflicts
// with ErrAuditEventConflict without writing batch/event rows.
func TestIntegrationT171AuditPlanCacheSemanticsMaxConns64(t *testing.T) {
	store, _ := integrationStore(t)
	t171CleanupAuditTables(t, store)
	ctx := context.Background()
	if got := store.Pool().Config().MaxConns; got != 64 {
		t.Fatalf("pool max_conns = %d, want 64", got)
	}
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("create device: %v", err)
	}

	hotID := "1714a000-0000-4000-8000-000000000001"
	tombstoneID := "1715b000-0000-4000-8000-000000000002"
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at, payload)
		VALUES ($1::uuid, '1.0', '17100000-0000-4000-8000-0000000000bb',
		        'REQUEST_RECEIVED', now(), now(), '{}'::jsonb)`, hotID); err != nil {
		t.Fatalf("seed hot audit row: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_event_tombstones (event_id, content_hash, purged_at)
		VALUES ($1::uuid, repeat('b', 64), now())`, tombstoneID); err != nil {
		t.Fatalf("seed audit tombstone: %v", err)
	}

	lookupIDs := make([]string, 0, 500)
	lookupIDs = append(lookupIDs, strings.ToUpper(hotID), strings.ToUpper(tombstoneID))
	freshIDs := t171UUIDs("1716d000-0000-4000-8000-", 400000, 498)
	lookupIDs = append(lookupIDs, freshIDs...)
	hot, tombstoned, err := store.FindExistingAuditEvents(ctx, lookupIDs)
	if err != nil {
		t.Fatalf("max_conns=64 FindExistingAuditEvents: %v", err)
	}
	hotKey := audit.UUIDValueKey(hotID)
	tombstoneKey := audit.UUIDValueKey(tombstoneID)
	if len(hot) != 1 || len(tombstoned) != 1 {
		t.Fatalf("max_conns=64 classification hot=%d tombstones=%d, want 1/1",
			len(hot), len(tombstoned))
	}
	if _, ok := hot[hotKey]; !ok {
		t.Fatalf("max_conns=64 missing hot key for %s", hotID)
	}
	if _, ok := tombstoned[tombstoneKey]; !ok {
		t.Fatalf("max_conns=64 missing tombstone key for %s", tombstoneID)
	}
	for _, id := range freshIDs {
		key := audit.UUIDValueKey(id)
		if _, ok := hot[key]; ok {
			t.Fatalf("max_conns=64 fresh ID %s classified HOT", id)
		}
		if _, ok := tombstoned[key]; ok {
			t.Fatalf("max_conns=64 fresh ID %s classified TOMBSTONE", id)
		}
	}

	svc := domain.NewAuditService(store)
	hotEvent := t58Event(0, 300)
	hotEvent["EventID"] = strings.ToUpper(hotID)
	hotBatch := t58ParseBatch(t, private, "b1710000-0000-4000-8000-000000000001",
		[]map[string]any{hotEvent})
	if _, err := svc.IngestBatch(ctx, device, hotBatch); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("hot uppercase conflict error = %v, want ErrAuditEventConflict", err)
	}
	tombstoneEvent := t58Event(1, 300)
	tombstoneEvent["EventID"] = tombstoneID
	tombstoneBatch := t58ParseBatch(t, private, "b1710000-0000-4000-8000-000000000002",
		[]map[string]any{tombstoneEvent})
	if _, err := svc.IngestBatch(ctx, device, tombstoneBatch); !errors.Is(err, domain.ErrAuditEventConflict) {
		t.Fatalf("tombstone conflict error = %v, want ErrAuditEventConflict", err)
	}
	var batches, events int
	if err := store.Pool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_batches WHERE batch_id IN ($1::uuid, $2::uuid)),
		       (SELECT count(*) FROM audit_events WHERE batch_id IN ($1::uuid, $2::uuid))`,
		hotBatch.BatchID, tombstoneBatch.BatchID).Scan(&batches, &events); err != nil {
		t.Fatalf("verify conflict rolled back: %v", err)
	}
	if batches != 0 || events != 0 {
		t.Fatalf("conflicting batches wrote audit_batches=%d audit_events=%d", batches, events)
	}

	freshEvent := t58Event(2, 300)
	freshEvent["EventID"] = strings.ToUpper(freshIDs[0])
	freshBatch := t58ParseBatch(t, private, "b1710000-0000-4000-8000-000000000003",
		[]map[string]any{freshEvent})
	result, err := svc.IngestBatch(ctx, device, freshBatch)
	if err != nil {
		t.Fatalf("fresh uppercase batch ingest: %v", err)
	}
	if result.Replayed || result.Receipt.Accepted != 1 || len(result.Receipt.Rejected) != 0 {
		t.Fatalf("fresh uppercase batch receipt = %+v, want accepted=1", result.Receipt)
	}
	t.Logf("T171 max_conns=64 classification/conflict/fresh-ingest semantics unchanged")
}

func t171OneConnStore(t *testing.T) *postgres.Store {
	t.Helper()
	base, _ := integrationStore(t)
	base.Close()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	store, err := postgres.OpenWithMaxConns(context.Background(), dsn, 1)
	if err != nil {
		t.Fatalf("open max_conns=1 store: %v", err)
	}
	t.Cleanup(store.Close)
	// Round starts truncate the hot tables and VACUUM ANALYZE the empty table;
	// reproduce that starting state before repeated lookups.
	if _, err := store.Pool().Exec(context.Background(),
		`VACUUM (ANALYZE) audit_events, audit_event_tombstones`); err != nil {
		t.Fatalf("vacuum analyze empty audit tables: %v", err)
	}
	return store
}

func t171UUIDs(prefix string, base uint64, count int) []string {
	ids := make([]string, count)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s%012x", prefix, base+uint64(i))
	}
	return ids
}

// t171CleanupAuditTables leaves no direct-seeded minimal rows (which are not a
// valid verifiable chain) or unlinked test rows behind for the next migration
// or integration test.
func t171CleanupAuditTables(t *testing.T, store *postgres.Store) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := store.Pool().Exec(ctx, `TRUNCATE audit_events, audit_export_ranges,
			audit_batches, audit_event_tombstones, audit_chain RESTART IDENTITY CASCADE`); err != nil {
			t.Errorf("T171 cleanup truncate audit tables: %v", err)
			return
		}
		if _, err := store.Pool().Exec(ctx, `
			INSERT INTO audit_chain (id, last_seq, last_hash)
			VALUES (1, 0, repeat('0', 64))
			ON CONFLICT (id) DO NOTHING`); err != nil {
			t.Errorf("T171 cleanup reset audit chain: %v", err)
		}
	})
}

func t171PreparedAuditStatements(t *testing.T, store *postgres.Store) (int, string) {
	t.Helper()
	var (
		count      int
		statements string
	)
	if err := store.Pool().QueryRow(context.Background(), `
		SELECT count(*), COALESCE(string_agg(statement, ' | '), '')
		FROM pg_prepared_statements
		WHERE statement LIKE '%FROM audit_events%'
		  AND statement LIKE '%FROM audit_event_tombstones%'
		  AND statement LIKE '%UNION ALL%'`,
		pgx.QueryExecModeSimpleProtocol).Scan(&count, &statements); err != nil {
		t.Fatalf("observe pg_prepared_statements: %v", err)
	}
	return count, statements
}
