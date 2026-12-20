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

// T60: purging the hot audit table removes a prefix of the hash chain. These
// tests prove the persisted anchor (audit_chain.start_seq/start_hash) is
// derived on migration, advanced by purge, and used by the verifier so a
// purged database still starts.

// TestIntegrationAuditChainAnchorMigrationPrePurged applies migrations up to
// 0012, simulates a database that was purged before 0013 existed, then runs the
// real Migrate. Migration 0013 must derive the anchor from min(chain_seq) and
// that row's predecessor so backfill and restart succeed.
func TestIntegrationAuditChainAnchorMigrationPrePurged(t *testing.T) {
	ctx := context.Background()
	pool := t60ScratchBeforeAnchor(t)

	events := t60SeedChain(t, pool, 3, nil)
	if _, err := pool.Exec(ctx, `DELETE FROM audit_events WHERE chain_seq = 1`); err != nil {
		t.Fatalf("simulate pre-0013 purge: %v", err)
	}

	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate pre-purged database: %v", err)
	}

	anchor := t60ReadAnchor(t, pool)
	if anchor.StartSeq != 2 || anchor.StartHash != events[0].RecordHash {
		t.Fatalf("derived anchor = %+v, want seq 2 hash %s", anchor, events[0].RecordHash)
	}
	head := t57ReadHead(t, pool)
	if head.LastSeq != 3 || head.LastHash != events[2].RecordHash {
		t.Fatalf("head after migration = %+v, want seq 3 hash %s", head, events[2].RecordHash)
	}
	surviving := t57ReadEvents(t, pool)
	if issue := audit.VerifyChainHead(surviving, anchor, head); issue != nil {
		t.Fatalf("pre-purged chain failed verification after migration: %v", issue)
	}
	// A restart re-runs Migrate; it must stay a no-op.
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if got := t60ReadAnchor(t, pool); got != anchor {
		t.Fatalf("anchor changed on restart: got %+v want %+v", got, anchor)
	}
}

// TestIntegrationAuditChainAnchorMigrationEmpty derives the empty-table anchor
// from last_seq+1/last_hash instead of resetting the head.
func TestIntegrationAuditChainAnchorMigrationEmpty(t *testing.T) {
	ctx := context.Background()
	pool := t60ScratchBeforeAnchor(t)

	headHash := strings.Repeat("a", 64)
	if _, err := pool.Exec(ctx, `
		UPDATE audit_chain SET last_seq = 7, last_hash = $1 WHERE id = 1`, headHash); err != nil {
		t.Fatalf("seed empty head: %v", err)
	}
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate empty database: %v", err)
	}
	anchor := t60ReadAnchor(t, pool)
	if anchor.StartSeq != 8 || anchor.StartHash != headHash {
		t.Fatalf("empty-table anchor = %+v, want seq 8 hash %s", anchor, headHash)
	}
	if head := t57ReadHead(t, pool); head.LastSeq != 7 || head.LastHash != headHash {
		t.Fatalf("empty-table head = %+v, want seq 7 hash %s", head, headHash)
	}
	if issue := audit.VerifyChainHead(nil, anchor, t57ReadHead(t, pool)); issue != nil {
		t.Fatalf("empty chain failed verification: %v", issue)
	}
}

// TestIntegrationAuditChainPurgePrefixAndRestart purges a contiguous PUBLISHED
// prefix, keeps the tail, and restarts cleanly.
func TestIntegrationAuditChainPurgePrefixAndRestart(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())
	t.Cleanup(func() { t57ResetChain(t, store.Pool()) })

	events := t60Append(t, store, 5)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	t60MarkPublished(t, store, []int64{1, 2, 3}, now.Add(-2*time.Hour))

	removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000)
	if err != nil {
		t.Fatalf("purge prefix: %v", err)
	}
	if removed != 3 {
		t.Fatalf("purged %d rows, want 3", removed)
	}
	surviving := t57ReadEvents(t, store.Pool())
	if len(surviving) != 2 || surviving[0].ChainSeq != 4 {
		t.Fatalf("surviving chain = %+v, want seq 4,5", surviving)
	}
	anchor := t60ReadAnchor(t, store.Pool())
	if anchor.StartSeq != 4 || anchor.StartHash != events[2].RecordHash {
		t.Fatalf("anchor after purge = %+v, want seq 4 hash %s", anchor, events[2].RecordHash)
	}
	head := t57ReadHead(t, store.Pool())
	if head.LastSeq != 5 || head.LastHash != events[4].RecordHash {
		t.Fatalf("head after purge = %+v, want seq 5 hash %s", head, events[4].RecordHash)
	}
	if issue := audit.VerifyChainHead(surviving, anchor, head); issue != nil {
		t.Fatalf("purged chain failed verification: %v", issue)
	}
	if issue := audit.VerifyChain(surviving, audit.GenesisAnchor()); issue == nil {
		t.Fatal("purged chain accidentally verifies from genesis")
	}

	// Restart: Migrate runs BackfillAuditChain against the moved anchor.
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate after purge: %v", err)
	}
	if got := t60ReadAnchor(t, store.Pool()); got != anchor {
		t.Fatalf("anchor changed on restart: got %+v want %+v", got, anchor)
	}

	// Appending after a purge continues from the preserved head, not the anchor.
	appended := t60AppendFrom(t, store, 6)
	if appended.ChainSeq != 6 || appended.PrevRecordHash != events[4].RecordHash {
		t.Fatalf("post-purge append = seq %d prev %s, want seq 6 prev %s",
			appended.ChainSeq, appended.PrevRecordHash, events[4].RecordHash)
	}
	all := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChain(all, anchor); issue != nil {
		t.Fatalf("chain after post-purge append failed: %v", issue)
	}
}

// TestIntegrationAuditChainPurgeAllAndRestart purges every hot row and proves
// the head is preserved while the anchor moves past it.
func TestIntegrationAuditChainPurgeAllAndRestart(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())
	t.Cleanup(func() { t57ResetChain(t, store.Pool()) })

	events := t60Append(t, store, 3)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	t60MarkPublished(t, store, []int64{1, 2, 3}, now.Add(-2*time.Hour))

	removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000)
	if err != nil {
		t.Fatalf("purge all: %v", err)
	}
	if removed != 3 {
		t.Fatalf("purged %d rows, want 3", removed)
	}
	if remaining := t57ReadEvents(t, store.Pool()); len(remaining) != 0 {
		t.Fatalf("surviving rows = %d, want 0", len(remaining))
	}
	head := t57ReadHead(t, store.Pool())
	if head.LastSeq != 3 || head.LastHash != events[2].RecordHash {
		t.Fatalf("head after full purge = %+v, want seq 3 hash %s", head, events[2].RecordHash)
	}
	anchor := t60ReadAnchor(t, store.Pool())
	if anchor.StartSeq != 4 || anchor.StartHash != events[2].RecordHash {
		t.Fatalf("anchor after full purge = %+v, want seq 4 hash %s", anchor, events[2].RecordHash)
	}
	if issue := audit.VerifyChainHead(nil, anchor, head); issue != nil {
		t.Fatalf("fully purged chain failed verification: %v", issue)
	}

	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate after full purge: %v", err)
	}
	if got := t60ReadAnchor(t, store.Pool()); got != anchor {
		t.Fatalf("anchor changed on restart: got %+v want %+v", got, anchor)
	}
	if got := t57ReadHead(t, store.Pool()); got != head {
		t.Fatalf("head changed on restart: got %+v want %+v", got, head)
	}

	appended := t60AppendFrom(t, store, 4)
	if appended.ChainSeq != 4 || appended.PrevRecordHash != events[2].RecordHash {
		t.Fatalf("post-purge append = seq %d prev %s, want seq 4 prev %s",
			appended.ChainSeq, appended.PrevRecordHash, events[2].RecordHash)
	}
	if issue := audit.VerifyChain(t57ReadEvents(t, store.Pool()), anchor); issue != nil {
		t.Fatalf("chain after full purge append failed: %v", issue)
	}
}

// TestIntegrationAuditChainPurgeStopsAtHole proves a FAILED row or a chain_seq
// gap blocks the purge: only the contiguous prefix before the hole is removed.
func TestIntegrationAuditChainPurgeStopsAtHole(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())
	t.Cleanup(func() { t57ResetChain(t, store.Pool()) })

	events := t60Append(t, store, 5)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	t60MarkPublished(t, store, []int64{1, 2, 4, 5}, now.Add(-2*time.Hour))
	var failedEventID string
	if err := store.Pool().QueryRow(ctx, `
		SELECT event_id::text FROM audit_events WHERE chain_seq = 3`).Scan(&failedEventID); err != nil {
		t.Fatalf("read seq 3 event id: %v", err)
	}
	if err := store.MarkAuditExportFailed(ctx, []string{failedEventID}, now, now, "export failed"); err != nil {
		t.Fatalf("mark seq 3 FAILED: %v", err)
	}

	removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000)
	if err != nil {
		t.Fatalf("purge until FAILED hole: %v", err)
	}
	if removed != 2 {
		t.Fatalf("purged %d rows, want 2 (stop before FAILED seq 3)", removed)
	}
	surviving := t57ReadEvents(t, store.Pool())
	if len(surviving) != 3 || surviving[0].ChainSeq != 3 {
		t.Fatalf("surviving chain = %+v, want seq 3,4,5", surviving)
	}
	anchor := t60ReadAnchor(t, store.Pool())
	if anchor.StartSeq != 3 || anchor.StartHash != events[1].RecordHash {
		t.Fatalf("anchor after FAILED hole = %+v, want seq 3 hash %s", anchor, events[1].RecordHash)
	}
	if issue := audit.VerifyChain(surviving, anchor); issue != nil {
		t.Fatalf("chain from FAILED hole failed: %v", issue)
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate with FAILED hole: %v", err)
	}
}

// TestIntegrationAuditChainPurgeStopsAtGap proves the purge never deletes rows
// beyond a missing chain_seq.
func TestIntegrationAuditChainPurgeStopsAtGap(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())
	t.Cleanup(func() { t57ResetChain(t, store.Pool()) })

	events := t60Append(t, store, 5)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	t60MarkPublished(t, store, []int64{1, 2, 4, 5}, now.Add(-2*time.Hour))
	// Simulate a pre-existing hole: remove seq 3 entirely, leaving 1,2,4,5.
	if _, err := store.Pool().Exec(ctx, `DELETE FROM audit_events WHERE chain_seq = 3`); err != nil {
		t.Fatalf("delete seq 3: %v", err)
	}

	removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000)
	if err != nil {
		t.Fatalf("purge until gap: %v", err)
	}
	if removed != 2 {
		t.Fatalf("purged %d rows, want 2 (stop before gap)", removed)
	}
	surviving := t57ReadEvents(t, store.Pool())
	if len(surviving) != 2 || surviving[0].ChainSeq != 4 {
		t.Fatalf("surviving chain = %+v, want seq 4,5", surviving)
	}
	anchor := t60ReadAnchor(t, store.Pool())
	if anchor.StartSeq != 4 || anchor.StartHash != events[2].RecordHash {
		t.Fatalf("anchor after gap = %+v, want seq 4 hash %s", anchor, events[2].RecordHash)
	}
	if issue := audit.VerifyChain(surviving, anchor); issue != nil {
		t.Fatalf("chain after gap failed: %v", issue)
	}
}

// TestIntegrationAuditChainAnchorTamper proves a changed start_hash or
// start_seq is a verification and startup failure.
func TestIntegrationAuditChainAnchorTamper(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())
	t.Cleanup(func() { t57ResetChain(t, store.Pool()) })

	events := t60Append(t, store, 4)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	t60MarkPublished(t, store, []int64{1, 2}, now.Add(-2*time.Hour))
	if _, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000); err != nil {
		t.Fatalf("purge prefix: %v", err)
	}
	anchor := t60ReadAnchor(t, store.Pool())
	if anchor.StartSeq != 3 || anchor.StartHash != events[1].RecordHash {
		t.Fatalf("anchor = %+v, want seq 3 hash %s", anchor, events[1].RecordHash)
	}

	if _, err := store.Pool().Exec(ctx, `
		UPDATE audit_chain SET start_hash = repeat('a', 64) WHERE id = 1`); err != nil {
		t.Fatalf("tamper anchor hash: %v", err)
	}
	tampered := t60ReadAnchor(t, store.Pool())
	issue := audit.VerifyChain(t57ReadEvents(t, store.Pool()), tampered)
	if issue == nil || issue.Kind != audit.BreakPrevHash || issue.ChainSeq != 3 {
		t.Fatalf("tampered anchor hash = %+v, want prev hash break at seq 3", issue)
	}
	if err := postgres.BackfillAuditChain(ctx, store.Pool()); err == nil {
		t.Fatal("backfill accepted a tampered anchor hash")
	}

	if _, err := store.Pool().Exec(ctx, `
		UPDATE audit_chain SET start_hash = $1, start_seq = 2 WHERE id = 1`,
		events[1].RecordHash); err != nil {
		t.Fatalf("tamper anchor seq: %v", err)
	}
	tampered = t60ReadAnchor(t, store.Pool())
	issue = audit.VerifyChain(t57ReadEvents(t, store.Pool()), tampered)
	if issue == nil || issue.Kind != audit.BreakSequence {
		t.Fatalf("tampered anchor seq = %+v, want sequence break", issue)
	}
	if err := postgres.BackfillAuditChain(ctx, store.Pool()); err == nil {
		t.Fatal("backfill accepted a tampered anchor seq")
	}

	// Restore the real anchor: startup works again.
	if _, err := store.Pool().Exec(ctx, `
		UPDATE audit_chain SET start_seq = $1, start_hash = $2 WHERE id = 1`,
		anchor.StartSeq, anchor.StartHash); err != nil {
		t.Fatalf("restore anchor: %v", err)
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate after anchor restore: %v", err)
	}
}

// TestIntegrationAuditChainPurgeSerializesWithAppend proves purge and append
// serialize on the audit_chain row: concurrent appends still form one
// contiguous chain after a prefix purge.
func TestIntegrationAuditChainPurgeSerializesWithAppend(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t57ResetChain(t, store.Pool())
	t.Cleanup(func() { t57ResetChain(t, store.Pool()) })

	t60Append(t, store, 4)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	t60MarkPublished(t, store, []int64{1, 2}, now.Add(-2*time.Hour))

	var wg sync.WaitGroup
	errs := make(chan error, 9)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000)
		errs <- err
	}()
	for i := 5; i <= 12; i++ {
		event := t57PostgresEvent(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- store.WithTx(ctx, func(repo domain.Repository) error {
				return repo.AppendAudit(ctx, event)
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent purge/append: %v", err)
		}
	}

	surviving := t57ReadEvents(t, store.Pool())
	if len(surviving) != 10 || surviving[0].ChainSeq != 3 {
		t.Fatalf("surviving chain = %d rows starting at %d, want 10 rows from seq 3",
			len(surviving), surviving[0].ChainSeq)
	}
	for i := 1; i < len(surviving); i++ {
		if surviving[i].ChainSeq != surviving[i-1].ChainSeq+1 {
			t.Fatalf("chain gap at seq %d", surviving[i].ChainSeq)
		}
	}
	anchor := t60ReadAnchor(t, store.Pool())
	if anchor.StartSeq != 3 {
		t.Fatalf("anchor after concurrent purge = %+v, want seq 3", anchor)
	}
	head := t57ReadHead(t, store.Pool())
	if issue := audit.VerifyChainHead(surviving, anchor, head); issue != nil {
		t.Fatalf("chain after concurrent purge/append failed: %v", issue)
	}
}

func t60Append(t *testing.T, store *postgres.Store, count int) []audit.Event {
	t.Helper()
	out := make([]audit.Event, 0, count)
	for i := 1; i <= count; i++ {
		out = append(out, t60AppendFrom(t, store, i))
	}
	return out
}

func t60AppendFrom(t *testing.T, store *postgres.Store, n int) audit.Event {
	t.Helper()
	event := t57PostgresEvent(n)
	if err := store.WithTx(context.Background(), func(repo domain.Repository) error {
		return repo.AppendAudit(context.Background(), event)
	}); err != nil {
		t.Fatalf("append event %d: %v", n, err)
	}
	events := t57ReadEvents(t, store.Pool())
	for _, got := range events {
		if got.EventID == event.EventID {
			return got
		}
	}
	t.Fatalf("appended event %d not found", n)
	return audit.Event{}
}

func t60MarkPublished(t *testing.T, store *postgres.Store, seqs []int64, at time.Time) {
	t.Helper()
	rows, err := store.Pool().Query(context.Background(), `
		SELECT event_id::text FROM audit_events WHERE chain_seq = ANY($1)`, seqs)
	if err != nil {
		t.Fatalf("read audit rows to publish: %v", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := store.MarkAuditExportPublished(context.Background(), ids, at); err != nil {
		t.Fatalf("mark audit rows published: %v", err)
	}
}

func t60ReadAnchor(t *testing.T, pool *pgxpool.Pool) audit.ChainAnchor {
	t.Helper()
	var anchor audit.ChainAnchor
	if err := pool.QueryRow(context.Background(),
		`SELECT start_seq, start_hash FROM audit_chain WHERE id = 1`).
		Scan(&anchor.StartSeq, &anchor.StartHash); err != nil {
		t.Fatalf("read audit chain anchor: %v", err)
	}
	return anchor
}

// t60ScratchBeforeAnchor builds an isolated schema at migration 0012 so the
// real 0013 can be exercised by postgres.Migrate.
func t60ScratchBeforeAnchor(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	store, _ := integrationStore(t)
	ctx := context.Background()

	schema := fmt.Sprintf("t60_anchor_%d", time.Now().UnixNano())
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
		t.Fatalf("open scratch pool: %v", err)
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
		if !entry.IsDir() && entry.Name() < "0013" {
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
		if _, err := pool.Exec(ctx,
			`INSERT INTO schema_migrations (version) VALUES ($1)`, name); err != nil {
			t.Fatalf("record %s in scratch schema: %v", name, err)
		}
	}
	return pool
}

// t60SeedChain inserts count valid chain rows directly, bypassing the outbox,
// so a scratch schema can represent a legacy/purged database. When publishedAt
// is nil the rows stay PENDING.
func t60SeedChain(t *testing.T, pool *pgxpool.Pool, count int, publishedAt *time.Time) []audit.Event {
	t.Helper()
	ctx := context.Background()
	prev := audit.GenesisHash
	out := make([]audit.Event, 0, count)
	for i := 1; i <= count; i++ {
		event := t57PostgresEvent(i)
		event.ChainSeq = int64(i)
		event.PrevRecordHash = prev
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatalf("project seed event %d: %v", i, err)
		}
		hash, err := audit.RecordHash(projected, prev)
		if err != nil {
			t.Fatalf("hash seed event %d: %v", i, err)
		}
		event.RecordHash = hash
		state := "PENDING"
		if publishedAt != nil {
			state = "PUBLISHED"
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO audit_events
				(event_id, schema_version, request_id, event_type, event_time, recorded_at,
				 payload, chain_seq, prev_record_hash, record_hash, outbox_state, published_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
			event.EventTime, event.RecordedAt, event.Payload, event.ChainSeq,
			event.PrevRecordHash, event.RecordHash, state, publishedAt); err != nil {
			t.Fatalf("seed event %d: %v", i, err)
		}
		prev = hash
		out = append(out, event)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE audit_chain SET last_seq = $1, last_hash = $2 WHERE id = 1`,
		count, prev); err != nil {
		t.Fatalf("seed chain head: %v", err)
	}
	return out
}
