package postgres

import (
	"compress/flate"
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func t166OpenSchemaStore(t *testing.T) *Store {
	t.Helper()
	baseDSN := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if baseDSN == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("t166_regression_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, `DROP SCHEMA `+schema+` CASCADE`)
		admin.Close()
	})
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	opts := q.Get("options")
	if opts != "" {
		opts += " "
	}
	q.Set("options", opts+"-c search_path="+schema)
	u.RawQuery = q.Encode()
	store, err := Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic tests drive the linker explicitly; stop the background
	// goroutine that Open starts before migrations run.
	store.linker.close()
	t.Cleanup(store.Close)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_chain (id, last_seq, last_hash, start_seq, start_hash)
		VALUES (1, 0, repeat('0', 64), 1, repeat('0', 64))
		ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	return store
}

func t166SeedPendingRows(t *testing.T, pool *pgxpool.Pool, prefix string, startSeq int64, sharedSeq bool, count int64, batchID any) {
	t.Helper()
	payload := []byte(`{"Subject_UUID":"22222222-2222-4222-8222-222222222222",` +
		`"Subject_Account":"alice@example.com","Subject_Type":"HUMAN",` +
		`"ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
		`"Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10",` +
		`"Target_UUID":"80000000-0000-4000-8000-000000000001",` +
		`"Target_Hostname":"prod-db","Target_IP":"10.0.0.20",` +
		`"App_Context":"ssh","App_Context_Source":"DECLARED",` +
		`"Principals":["alice"],"TTL_Seconds":300,"Request_Origin":"CLI"}`)
	at := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, batch_id,
			 source, projection_version, append_seq, append_pos)
		SELECT format('%s0000-0000-4000-8000-%012s', $1::text, lpad(i::text, 12, '0'))::uuid,
		       '1.0', '11111111-1111-4111-8111-111111111111', 'REQUEST_RECEIVED',
		       $5::timestamptz, $5::timestamptz, $2::text::jsonb, 0, '', '', 'PENDING', $4::uuid,
		       CASE WHEN $4::uuid IS NULL THEN 'CA' ELSE 'DEVICE' END,
		       3,
		       CASE WHEN $7::boolean THEN $3::bigint ELSE $3::bigint + i::bigint - 1 END,
		       CASE WHEN $7::boolean THEN i::int - 1 ELSE 0 END
		FROM generate_series(1, $6::int) AS i`,
		prefix, string(payload), startSeq, batchID, at, count, sharedSeq); err != nil {
		t.Fatalf("seed pending rows: %v", err)
	}
}

// T166 regression: the deferred linker must link a device batch as one
// contiguous chain segment even when the pending set exceeds one bounded
// fetch and a lower-append_seq transaction commits between link passes.
// Splitting the batch makes export fail closed (AUDIT_EXPORT).
func TestIntegrationT166LinkerKeepsBatchContiguousAcrossFetchLimitAndLateCommit(t *testing.T) {
	store := t166OpenSchemaStore(t)
	ctx := context.Background()
	pool := store.Pool()
	batchID := "b1660000-0000-4000-8000-000000000001"
	t166SeedPendingRows(t, pool, "c166", 1, false, 800, nil)
	t166SeedPendingRows(t, pool, "e166", 1000, true, 500, batchID)

	linked, err := store.linkUnlinkedAuditBatch(ctx)
	if err != nil {
		t.Fatalf("first link: %v", err)
	}
	if len(linked) == 0 {
		t.Fatal("first link linked no rows")
	}
	// A transaction that allocated append_seq 900 commits late, after the
	// first bounded link pass linked part of the batch at append_seq 1000.
	late := `{"Subject_UUID":"33333333-3333-4333-8333-333333333333",` +
		`"Subject_Account":"bob@example.com","Subject_Type":"HUMAN",` +
		`"ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
		`"Initiator_Hostname":"cli-bob","Initiator_IP":"10.0.0.11",` +
		`"Target_UUID":"80000000-0000-4000-8000-000000000002",` +
		`"Target_Hostname":"prod-db-2","Target_IP":"10.0.0.21",` +
		`"App_Context":"ssh","App_Context_Source":"DECLARED",` +
		`"Principals":["bob"],"TTL_Seconds":300,"Request_Origin":"CLI"}`
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state,
			 source, projection_version, append_seq, append_pos)
		VALUES ('c1660000-0000-4000-8000-000000000900','1.0',
		        '22222222-2222-4222-8222-222222222222','REQUEST_RECEIVED',
		        $1,$1,$2::text::jsonb,0,'','','PENDING','CA',3,900,0)`, atT166, late); err != nil {
		t.Fatalf("insert late row: %v", err)
	}
	for i := 0; i < 10; i++ {
		more, err := store.linkUnlinkedAuditBatch(ctx)
		if err != nil {
			t.Fatalf("link pass %d: %v", i+2, err)
		}
		if len(more) == 0 {
			break
		}
	}
	var minSeq, maxSeq, count int64
	if err := pool.QueryRow(ctx, `
		SELECT min(chain_seq), max(chain_seq), count(*)
		FROM audit_events WHERE batch_id = $1`, batchID).Scan(&minSeq, &maxSeq, &count); err != nil {
		t.Fatal(err)
	}
	if count != 500 {
		t.Fatalf("batch rows = %d, want 500", count)
	}
	if minSeq <= 0 || maxSeq-minSeq+1 != count {
		t.Fatalf("batch chain_seq range [%d,%d] spans %d positions for %d rows: batch is not contiguous",
			minSeq, maxSeq, maxSeq-minSeq+1, count)
	}
	var total int64
	var headSeq int64
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT last_seq FROM audit_chain WHERE id = 1`).Scan(&headSeq); err != nil {
		t.Fatal(err)
	}
	if headSeq != total {
		t.Fatalf("chain head = %d, want %d linked rows", headSeq, total)
	}
}

var atT166 = time.Date(2026, 12, 20, 1, 5, 0, 0, time.UTC)

// T166 performance regression: compact payload/response/batch encoding is on
// the audit ingest and request hot path. It must use the fast DEFLATE level
// (same encoding 1 compatibility, bounded CPU) rather than DefaultCompression.
func TestT166CompactEncodingUsesFastFlateLevel(t *testing.T) {
	if compactFlateLevel != flate.BestSpeed {
		t.Fatalf("compactFlateLevel = %d, want flate.BestSpeed (%d)", compactFlateLevel, flate.BestSpeed)
	}
}

func TestT166TrimPendingAuditLinkGroupKeepsCompleteGroups(t *testing.T) {
	mk := func(seq int64, pos int32) pendingAuditLink {
		return pendingAuditLink{appendSeq: seq, appendPos: pos}
	}
	rows := []pendingAuditLink{
		mk(1, 0), mk(2, 0), mk(2, 1), mk(2, 2), mk(3, 0),
	}
	// limit=2 would cut append_seq=2 (2,0),(2,1) at index 2; it must keep
	// only the complete earlier append_seq group.
	trimmed, err := trimPendingAuditLinkGroup(rows, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmed) != 1 || trimmed[0].appendSeq != 1 {
		t.Fatalf("trimmed = %+v, want only complete append_seq 1", trimmed)
	}
	// A boundary exactly between groups keeps the limit rows.
	trimmed, err = trimPendingAuditLinkGroup(rows, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmed) != 1 || trimmed[0].appendSeq != 1 {
		t.Fatalf("trimmed = %+v, want complete first group", trimmed)
	}
}

func TestT166LinkerDrainStopsWhenBoundedBatchIsShort(t *testing.T) {
	linker := newAuditChainLinker(nil, 0)
	linker.boundedBatches = true
	linker.sweepInterval = time.Hour
	calls := 0
	linker.linkBatch = func(context.Context) (map[string]struct{}, error) {
		calls++
		linker.morePending.Store(false)
		return map[string]struct{}{"event": {}}, nil
	}
	if err := linker.drain(); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("drain fetched %d times for a short complete batch, want 1 (no redundant empty scan)", calls)
	}
}

func TestT166LinkerHintGroupsStayWhole(t *testing.T) {
	linker := newAuditChainLinker(nil, 0)
	linker.NotifyIDs([]string{"a", "b"})
	linker.NotifyIDs([]string{"c", "d"})
	linker.NotifyIDs([]string{"e"})
	ids, more := linker.takeHintIDs(2)
	if len(ids) != 2 || ids[0] != "a" || ids[1] != "b" || !more {
		t.Fatalf("first takeHintIDs(2) = %v more=%v, want [a b] more=true", ids, more)
	}
	ids, more = linker.takeHintIDs(2)
	if len(ids) != 2 || ids[0] != "c" || ids[1] != "d" || !more {
		t.Fatalf("second takeHintIDs(2) = %v more=%v, want [c d] more=true", ids, more)
	}
	ids, more = linker.takeHintIDs(2)
	if len(ids) != 1 || ids[0] != "e" || more {
		t.Fatalf("third takeHintIDs(2) = %v more=%v, want [e] more=false", ids, more)
	}
	if ids, more = linker.takeHintIDs(2); len(ids) != 0 || more {
		t.Fatalf("empty takeHintIDs = %v more=%v", ids, more)
	}
}
