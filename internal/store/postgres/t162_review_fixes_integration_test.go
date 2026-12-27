package postgres_test

import (
	"context"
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
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// T162 review-fix regressions: periodic sweep, maxConns=1/2 waiters without a
// pool/tx deadlock, pre-0019 (schema 0018) wait/claim/purge compatibility, and
// deterministic optimistic head-move retry with two linkers.

func t162OpenFreshMaxConnsStore(t *testing.T, maxConns int) *postgres.Store {
	t.Helper()
	base, _ := integrationStore(t)
	// Stop the default-pool store from participating in the test so only the
	// bounded-pool store and its linker interact with the seeded rows.
	base.Close()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	store, err := postgres.OpenWithMaxConns(context.Background(), dsn, maxConns)
	if err != nil {
		t.Fatalf("open maxConns=%d store: %v", maxConns, err)
	}
	t.Cleanup(store.Close)
	return store
}

func TestIntegrationT162PeriodicSweepLinksUnnotifiedRow(t *testing.T) {
	store, _ := integrationStore(t)
	event := t57PostgresEvent(920)
	event.Source = "CA"
	// Insert directly without any mutation/notify/export/purge/backfill call:
	// only the periodic linker sweep can recover the pending row.
	t162InsertUnlinkedEvent(t, store.Pool(), event)
	t162WaitAuditChainLinked(t, store)
	events := t57ReadEvents(t, store.Pool())
	if len(events) != 1 || events[0].EventID != event.EventID || events[0].ChainSeq != 1 {
		t.Fatalf("events after periodic sweep = %+v, want one linked event", events)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after periodic sweep: %v", issue)
	}
}

func TestIntegrationT162PoolDeadlockMaxConns1And2(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	now := time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)
	for _, maxConns := range []int{1, 2} {
		maxConns := maxConns
		t.Run(fmt.Sprintf("max_conns_%d", maxConns), func(t *testing.T) {
			store := t162OpenFreshMaxConnsStore(t, maxConns)
			admin, err := pgxpool.New(ctx, dsn)
			if err != nil {
				t.Fatalf("open admin pool: %v", err)
			}
			t.Cleanup(admin.Close)

			dir := t.TempDir()
			exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
				WithClock(func() time.Time { return now })

			// Hold the audit_chain head lock from an independent connection so
			// the linker must wait, while export/purge/WaitForAuditChainLinked
			// all wait for the unlinked row.
			lock := t162LockAuditChainPool(t, admin)
			event := t57PostgresEvent(921 + maxConns*10)
			event.Source = "CA"
			t162InsertUnlinkedEvent(t, admin, event)

			runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			exportDone := make(chan error, 1)
			purgeDone := make(chan error, 1)
			waitDone := make(chan error, 1)
			go func() {
				result, err := exporter.ExportPending(runCtx)
				if err == nil && (result.Exported != 1 || result.Files != 1) {
					err = fmt.Errorf("export result = %+v, want 1 event in 1 file", result)
				}
				exportDone <- err
			}()
			go func() {
				removed, err := store.PurgePublishedAuditEvents(runCtx, now, 100)
				if err == nil && removed != 0 {
					err = fmt.Errorf("purged %d rows, want 0 for PENDING row", removed)
				}
				purgeDone <- err
			}()
			go func() {
				waitDone <- store.WaitForAuditChainLinked(runCtx)
			}()

			// The linker reaching the head row lock proves the maxConns pool
			// still leased its connection to the linker while the waiters were
			// active (no transaction is held across the wait).
			t162WaitAuditChainLockWaiters(t, admin, 1)
			lock.release()

			for name, ch := range map[string]chan error{
				"export": exportDone,
				"purge":  purgeDone,
				"wait":   waitDone,
			} {
				select {
				case err := <-ch:
					if err != nil {
						t.Fatalf("%s after unblock: %v", name, err)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("%s did not complete after unblocking the linker", name)
				}
			}
			events := t57ReadEvents(t, store.Pool())
			if len(events) != 1 || events[0].ChainSeq != 1 {
				t.Fatalf("events after maxConns=%d wait = %+v, want one linked event", maxConns, events)
			}
			if files := t162VerifyExportDirectory(t, dir); len(files) != 1 || len(files[0].Records) != 1 {
				t.Fatalf("verified export = %d files, want 1", len(files))
			}

			// A direct non-transaction ClaimPendingAuditExport must also wait
			// without pinning the only pool connection.
			lock = t162LockAuditChainPool(t, admin)
			claimEvent := t57PostgresEvent(923 + maxConns*10)
			claimEvent.Source = "CA"
			t162InsertUnlinkedEvent(t, admin, claimEvent)
			type claimOutcome struct {
				count   int
				eventID string
				err     error
			}
			claimDone := make(chan claimOutcome, 1)
			go func() {
				claim, err := store.ClaimPendingAuditExport(runCtx, now, 100)
				out := claimOutcome{err: err}
				if err == nil && claim != nil {
					out.count = len(claim.Events)
					if len(claim.Events) > 0 {
						out.eventID = claim.Events[0].EventID
					}
				}
				claimDone <- out
			}()
			t162WaitAuditChainLockWaiters(t, admin, 1)
			lock.release()
			select {
			case outcome := <-claimDone:
				if outcome.err != nil || outcome.count != 1 || outcome.eventID != claimEvent.EventID {
					t.Fatalf("direct claim after unblock = %+v, want event %s", outcome, claimEvent.EventID)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("direct ClaimPendingAuditExport did not complete after unblock")
			}

			// Context cancellation must also finish promptly while the lock is
			// held and the unlinked row keeps export/purge waiting.
			lock = t162LockAuditChainPool(t, admin)
			cancelEvent := t57PostgresEvent(922 + maxConns*10)
			cancelEvent.Source = "CA"
			t162InsertUnlinkedEvent(t, admin, cancelEvent)
			cancelCtx, cancelWait := context.WithCancel(ctx)
			cancelExport := make(chan error, 1)
			cancelPurge := make(chan error, 1)
			go func() {
				_, err := exporter.ExportPending(cancelCtx)
				cancelExport <- err
			}()
			go func() {
				_, err := store.PurgePublishedAuditEvents(cancelCtx, now, 100)
				cancelPurge <- err
			}()
			t162WaitAuditChainLockWaiters(t, admin, 1)
			cancelWait()
			for name, ch := range map[string]chan error{
				"export": cancelExport,
				"purge":  cancelPurge,
			} {
				select {
				case err := <-ch:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("%s cancellation err = %v, want context.Canceled", name, err)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("%s did not honor context cancellation", name)
				}
			}
			lock.release()
			t162WaitAuditChainLinked(t, store)
		})
	}
}

func TestIntegrationT162Schema0018WaitClaimPurgeNoAppendSeq(t *testing.T) {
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
	schema := fmt.Sprintf("t162_schema0018_%d", time.Now().UnixNano())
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

	if _, err := pool.Exec(ctx, `
		CREATE TABLE schema_migrations (
			version    text PRIMARY KEY,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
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
	for _, name := range names {
		body, err := os.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(body)); err != nil {
			t.Fatalf("apply migration %s: %v", name, err)
		}
	}
	var hasAppendSeq bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = 'audit_events'
		   AND column_name = 'append_seq')`).Scan(&hasAppendSeq); err != nil {
		t.Fatal(err)
	}
	if hasAppendSeq {
		t.Fatal("schema 0018 fixture unexpectedly has append_seq")
	}

	old := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ev1 := t57PostgresEvent(951)
	ev1.Source = "CA"
	ev2 := t57PostgresEvent(952)
	ev2.Source = "CA"
	projected1, err := audit.ProjectEvent(ev1)
	if err != nil {
		t.Fatal(err)
	}
	hash1, err := audit.RecordHash(projected1, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	projected2, err := audit.ProjectEvent(ev2)
	if err != nil {
		t.Fatal(err)
	}
	hash2, err := audit.RecordHash(projected2, hash1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, published_at,
			 source, projection_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,'PUBLISHED',$10,'CA',3)`,
		ev1.EventID, ev1.SchemaVersion, ev1.RequestID, string(ev1.EventType),
		ev1.EventTime, ev1.RecordedAt, ev1.Payload, audit.GenesisHash, hash1, old.Add(-2*time.Hour)); err != nil {
		t.Fatalf("seed schema-0018 published event: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, published_at,
			 source, projection_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,2,$8,$9,'PENDING',NULL,'CA',3)`,
		ev2.EventID, ev2.SchemaVersion, ev2.RequestID, string(ev2.EventType),
		ev2.EventTime, ev2.RecordedAt, ev2.Payload, hash1, hash2); err != nil {
		t.Fatalf("seed schema-0018 pending event: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE audit_chain
		SET last_seq = 2, last_hash = $1, start_seq = 1, start_hash = $2
		WHERE id = 1`, hash2, audit.GenesisHash); err != nil {
		t.Fatalf("seed schema-0018 chain head: %v", err)
	}

	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	store, err := postgres.Open(ctx, dsn+sep+"search_path="+url.QueryEscape(schema))
	if err != nil {
		t.Fatalf("open schema-0018 store: %v", err)
	}
	t.Cleanup(store.Close)

	if err := store.WaitForAuditChainLinked(ctx); err != nil {
		t.Fatalf("WaitForAuditChainLinked on schema 0018: %v", err)
	}
	claim, err := store.ClaimPendingAuditExport(ctx, old.Add(time.Hour), 100)
	if err != nil {
		t.Fatalf("ClaimPendingAuditExport on schema 0018: %v", err)
	}
	if claim == nil || len(claim.Events) != 1 || claim.Events[0].EventID != ev2.EventID {
		t.Fatalf("claim on schema 0018 = %+v, want unlinked-free row %s", claim, ev2.EventID)
	}
	removed, err := store.PurgePublishedAuditEvents(ctx, old.Add(-time.Hour), 100)
	if err != nil {
		t.Fatalf("PurgePublishedAuditEvents on schema 0018: %v", err)
	}
	if removed != 1 {
		t.Fatalf("purged %d rows on schema 0018, want 1", removed)
	}
	var survivingID string
	var survivingSeq int64
	if err := pool.QueryRow(ctx, `
		SELECT event_id::text, chain_seq FROM audit_events ORDER BY chain_seq`).
		Scan(&survivingID, &survivingSeq); err != nil {
		t.Fatal(err)
	}
	if survivingID != ev2.EventID || survivingSeq != 2 {
		t.Fatalf("surviving row = (%s, %d), want (%s, 2)", survivingID, survivingSeq, ev2.EventID)
	}
	var startSeq, lastSeq int64
	var startHash, lastHash string
	if err := pool.QueryRow(ctx, `
		SELECT start_seq, start_hash, last_seq, last_hash FROM audit_chain WHERE id = 1`).
		Scan(&startSeq, &startHash, &lastSeq, &lastHash); err != nil {
		t.Fatal(err)
	}
	if startSeq != 2 || startHash != hash1 || lastSeq != 2 || lastHash != hash2 {
		t.Fatalf("schema-0018 anchor/head = (%d,%s)/(%d,%s), want (2,%s)/(2,%s)",
			startSeq, startHash, lastSeq, lastHash, hash1, hash2)
	}
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = 'audit_events'
		   AND column_name = 'append_seq')`).Scan(&hasAppendSeq); err != nil {
		t.Fatal(err)
	}
	if hasAppendSeq {
		t.Fatal("schema-0018 claim/purge/backfill unexpectedly added append_seq")
	}
}

func TestIntegrationT162TwoLinkersOptimisticHeadMoveRetry(t *testing.T) {
	storeA, _ := integrationStore(t)
	ctx := context.Background()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	storeB, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open second store: %v", err)
	}
	t.Cleanup(storeB.Close)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	t.Cleanup(admin.Close)

	lock := t162LockAuditChainPool(t, admin)
	event := t57PostgresEvent(960)
	event.Source = "CA"
	t162InsertUnlinkedEvent(t, admin, event)

	errA := make(chan error, 1)
	errB := make(chan error, 1)
	go func() { errA <- storeA.WaitForAuditChainLinked(ctx) }()
	go func() { errB <- storeB.WaitForAuditChainLinked(ctx) }()

	// Both linkers must have read head_seq/last_hash and then queue behind the
	// held audit_chain row lock; releasing the lock makes one link and the
	// other observe the moved head and retry from a fresh snapshot.
	t162WaitAuditChainLockWaiters(t, admin, 2)
	lock.release()
	for name, ch := range map[string]chan error{"storeA": errA, "storeB": errB} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s WaitForAuditChainLinked: %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s WaitForAuditChainLinked did not finish after head unblock", name)
		}
	}

	events := t57ReadEvents(t, storeA.Pool())
	if len(events) != 1 || events[0].EventID != event.EventID || events[0].ChainSeq != 1 ||
		events[0].PrevRecordHash != audit.GenesisHash {
		t.Fatalf("events after dual-linker retry = %+v, want one genesis-linked event", events)
	}
	projected, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	wantHash, err := audit.RecordHash(projected, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	if events[0].RecordHash != wantHash {
		t.Fatalf("record_hash = %s, want %s", events[0].RecordHash, wantHash)
	}
	head := t162ReadChainHead(t, storeA.Pool())
	if head.LastSeq != 1 || head.LastHash != wantHash {
		t.Fatalf("head after dual-linker retry = %+v, want seq 1 hash %s", head, wantHash)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after dual-linker retry: %v", issue)
	}
}
