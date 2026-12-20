package postgres

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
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
// the audit ingest and request hot path. It must produce the fast DEFLATE
// BestSpeed stream (same encoding 1 compatibility) rather than
// DefaultCompression, while continuing to decode DefaultCompression streams
// written by pre-T166 nodes/backfill fixtures.
func TestT166CompactEncodingMatchesBestSpeedAndReadsDefaultStreams(t *testing.T) {
	raw := []byte(`{"SchemaVersion":"1.0","EventType":"REQUEST_RECEIVED",` +
		`"Payload":"` + strings.Repeat("audit-payload-compression-", 80) + `"}`)
	compact, encoding, err := encodeCompactPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if encoding != compactEncodingFlate {
		t.Fatalf("encoding = %d, want compact DEFLATE %d", encoding, compactEncodingFlate)
	}
	var want bytes.Buffer
	writer, err := flate.NewWriter(&want, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(compact, want.Bytes()) {
		t.Fatalf("compact payload bytes (%d) are not the BestSpeed DEFLATE stream (%d); got prefix %x want prefix %x",
			len(compact), want.Len(), compact[:min(16, len(compact))], want.Bytes()[:min(16, want.Len())])
	}
	// Independent standard-library reader must accept the stored stream.
	reader := flate.NewReader(bytes.NewReader(compact))
	independent, err := io.ReadAll(reader)
	if closeErr := reader.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatalf("independent flate decode: %v", err)
	}
	if !bytes.Equal(independent, raw) {
		t.Fatal("independent flate decode mismatch")
	}
	// Store decoder must accept both the new BestSpeed stream and a legacy
	// DefaultCompression stream written before T166.
	decoded, err := decodeCompactPayload(encoding, compact, nil)
	if err != nil {
		t.Fatalf("decode BestSpeed stream: %v", err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatal("decodeCompactPayload BestSpeed mismatch")
	}
	var legacy bytes.Buffer
	legacyWriter, err := flate.NewWriter(&legacy, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyWriter.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := legacyWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(compact, legacy.Bytes()) {
		t.Fatal("BestSpeed stream unexpectedly equals DefaultCompression stream")
	}
	legacyDecoded, err := decodeCompactPayload(compactEncodingFlate, legacy.Bytes(), nil)
	if err != nil {
		t.Fatalf("decode legacy DefaultCompression stream: %v", err)
	}
	if !bytes.Equal(legacyDecoded, raw) {
		t.Fatal("decodeCompactPayload legacy mismatch")
	}
}

func TestT166CompactDeterministicEncodingAndFallbacks(t *testing.T) {
	emptyCompact, emptyEncoding, err := encodeCompactValue(nil)
	if err != nil {
		t.Fatal(err)
	}
	if emptyEncoding != compactEncodingRaw || emptyCompact == nil || len(emptyCompact) != 0 {
		t.Fatalf("empty encode = %x/%d, want non-nil empty raw", emptyCompact, emptyEncoding)
	}
	small := []byte("tiny")
	rawCompact, rawEncoding, err := encodeCompactValue(small)
	if err != nil {
		t.Fatal(err)
	}
	if rawEncoding != compactEncodingRaw || !bytes.Equal(rawCompact, small) {
		t.Fatalf("small encode = %q/%d, want raw %q", rawCompact, rawEncoding, small)
	}
	raw := []byte(`{"EventType":"REQUEST_RECEIVED","Field":"` + strings.Repeat("abcdef0123456789", 64) + `"}`)
	wantCompact, wantEncoding, err := encodeCompactPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if wantEncoding != compactEncodingFlate {
		t.Fatalf("representative encoding = %d, want flate", wantEncoding)
	}
	for i := 0; i < 20; i++ {
		compact, encoding, err := encodeCompactPayload(raw)
		if err != nil {
			t.Fatal(err)
		}
		if encoding != wantEncoding || !bytes.Equal(compact, wantCompact) {
			t.Fatalf("iteration %d changed deterministic encoding: %d/%x vs %d/%x", i, encoding, compact, wantEncoding, wantCompact)
		}
	}
}

func BenchmarkT166CompactPayloadEncode(b *testing.B) {
	raw := []byte(`{"Subject_UUID":"22222222-2222-4222-8222-222222222222",` +
		`"Subject_Account":"alice@example.com","Subject_Type":"HUMAN",` +
		`"ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
		`"Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10",` +
		`"Target_UUID":"80000000-0000-4000-8000-000000000001",` +
		`"Target_Hostname":"prod-db","Target_IP":"10.0.0.20",` +
		`"App_Context":"ssh","App_Context_Source":"DECLARED",` +
		`"Principals":["alice"],"TTL_Seconds":300,"Request_Origin":"CLI"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := encodeCompactPayload(raw); err != nil {
			b.Fatal(err)
		}
	}
}

// T166 linker fetch regression: once linked history exists, a normal write's
// notified linker fetch must use the primary key and touch only the pending
// row rather than scanning the partial unlinked index / heap history.
func TestIntegrationT166LinkerFetchSkipsLinkedHistory(t *testing.T) {
	store := t166OpenSchemaStore(t)
	ctx := context.Background()
	pool := store.Pool()
	// 1,500 linked history rows with a realistic payload, then one pending row
	// carrying the hinted ID under test.
	t166SeedPendingRows(t, pool, "a166", 1, false, 1500, nil)
	if _, err := pool.Exec(ctx, `
		UPDATE audit_events SET chain_seq = append_seq,
		       prev_record_hash = repeat('a', 64), record_hash = repeat('b', 64)
		WHERE chain_seq = 0`); err != nil {
		t.Fatalf("mark linked history: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE audit_chain SET last_seq = 1500, last_hash = repeat('b', 64)
		WHERE id = 1`); err != nil {
		t.Fatalf("advance audit_chain head for linked history: %v", err)
	}
	pendingID := t166EventID("b166", 1)
	t166SeedPendingRows(t, pool, "b166", 5000, false, 1, nil)
	if _, err := pool.Exec(ctx, `ANALYZE audit_events`); err != nil {
		t.Fatalf("analyze audit_events: %v", err)
	}

	query := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + pendingAuditLinkFetchByIDsQuery(true)
	var raw []byte
	if err := pool.QueryRow(ctx, query, []string{pendingID}, 1).Scan(&raw); err != nil {
		t.Fatalf("explain hinted fetch: %v", err)
	}
	var explained []struct {
		Plan struct {
			NodeType         string `json:"Node Type"`
			RelationName     string `json:"Relation Name"`
			IndexName        string `json:"Index Name"`
			ActualRows       int64  `json:"Actual Rows"`
			SharedHitBlocks  int64  `json:"Shared Hit Blocks"`
			SharedReadBlocks int64  `json:"Shared Read Blocks"`
			Plans            []struct {
				NodeType         string `json:"Node Type"`
				RelationName     string `json:"Relation Name"`
				IndexName        string `json:"Index Name"`
				ActualRows       int64  `json:"Actual Rows"`
				SharedHitBlocks  int64  `json:"Shared Hit Blocks"`
				SharedReadBlocks int64  `json:"Shared Read Blocks"`
			} `json:"Plans"`
		} `json:"Plan"`
	}
	if err := json.Unmarshal(raw, &explained); err != nil {
		t.Fatalf("parse explain JSON: %v (%s)", err, raw)
	}
	if len(explained) != 1 {
		t.Fatalf("explain entries = %d, want 1", len(explained))
	}
	plan := explained[0].Plan
	var blocks, rows int64
	usesPK, usedUnlinkedIndex, seqScan := false, false, false
	visit := func(nodeType, relation, index string, hit, read, actual int64) {
		blocks += hit + read
		if actual > rows {
			rows = actual
		}
		if strings.Contains(index, "audit_events_pkey") {
			usesPK = true
		}
		if strings.Contains(index, "audit_events_unlinked_idx") {
			usedUnlinkedIndex = true
		}
		if nodeType == "Seq Scan" && relation == "audit_events" {
			seqScan = true
		}
	}
	visit(plan.NodeType, plan.RelationName, plan.IndexName, plan.SharedHitBlocks, plan.SharedReadBlocks, plan.ActualRows)
	for _, child := range plan.Plans {
		visit(child.NodeType, child.RelationName, child.IndexName, child.SharedHitBlocks, child.SharedReadBlocks, child.ActualRows)
	}
	if !usesPK || usedUnlinkedIndex || seqScan {
		t.Fatalf("hinted fetch plan pkey=%v unlinkedIdx=%v seqScan=%v; want primary-key lookup only: %s", usesPK, usedUnlinkedIndex, seqScan, raw)
	}
	if rows > 1 {
		t.Fatalf("hinted fetch returned %d rows, want <= 1", rows)
	}
	if blocks > 30 {
		t.Fatalf("hinted fetch read %d shared blocks over 1,500 linked rows, want <= 30", blocks)
	}
	// Exercise the real hinted fetch/prefix check/link path too.
	linked, _, conflict, err := store.linkUnlinkedAuditBatchForIDs(ctx, []string{pendingID})
	if err != nil {
		t.Fatalf("hinted link: %v", err)
	}
	if conflict {
		t.Fatal("hinted link unexpectedly reported a prefix conflict")
	}
	if len(linked) != 1 {
		t.Fatalf("hinted link linked %d rows, want 1", len(linked))
	}
	if _, ok := linked[pendingID]; !ok {
		t.Fatalf("hinted link did not link %s: %v", pendingID, linked)
	}
	var linkedCount, pendingCount int64
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE chain_seq > 0), count(*) FILTER (WHERE chain_seq = 0)
		FROM audit_events`).Scan(&linkedCount, &pendingCount); err != nil {
		t.Fatal(err)
	}
	if linkedCount != 1501 || pendingCount != 0 {
		t.Fatalf("post-link linked/pending = %d/%d, want 1501/0", linkedCount, pendingCount)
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

func TestT166LinkerHintGroupsStayWholeAndRequeue(t *testing.T) {
	linker := newAuditChainLinker(nil, 0)
	linker.NotifyIDs([]string{"a", "b"})
	linker.NotifyIDs([]string{"c", "d"})
	linker.NotifyIDs([]string{"e"})
	groups, ids, more := linker.takeHintGroups(2)
	if len(groups) != 1 || len(groups[0]) != 2 || len(ids) != 2 || ids[0] != "a" || ids[1] != "b" || !more {
		t.Fatalf("first takeHintGroups(2) = %v ids=%v more=%v, want [[a b]] more=true", groups, ids, more)
	}
	// Requeue failed groups at the front; subsequent new hints remain behind.
	linker.requeueHintGroups(groups)
	linker.NotifyIDs([]string{"f"})
	groups, ids, more = linker.takeHintGroups(2)
	if len(groups) != 1 || len(ids) != 2 || ids[0] != "a" || ids[1] != "b" || !more {
		t.Fatalf("after requeue takeHintGroups(2) = %v ids=%v more=%v, want [a b] more=true", groups, ids, more)
	}
	linker.requeueHintGroups(groups)
	// Taking with limit 2 must still keep [c d] whole and leave [e], [f].
	groups, ids, more = linker.takeHintGroups(2)
	if len(ids) != 2 || ids[0] != "a" || ids[1] != "b" || !more {
		t.Fatalf("second take = %v more=%v", ids, more)
	}
	groups, ids, more = linker.takeHintGroups(2)
	if len(ids) != 2 || ids[0] != "c" || ids[1] != "d" || !more {
		t.Fatalf("third take = %v more=%v", ids, more)
	}
	groups, ids, more = linker.takeHintGroups(2)
	if len(ids) != 2 || ids[0] != "e" || ids[1] != "f" || more {
		t.Fatalf("fourth take = %v more=%v, want [e f] more=false", ids, more)
	}
	if groups, ids, more = linker.takeHintGroups(2); len(groups) != 0 || len(ids) != 0 || more {
		t.Fatalf("empty takeHintGroups = %v/%v more=%v", groups, ids, more)
	}
}
