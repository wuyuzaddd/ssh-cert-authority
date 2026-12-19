package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// T162: the audit-chain linker is a background single writer. A business
// transaction commits its durable outbox row and returns without waiting for
// chain_seq/record_hash assignment; exports and hot purges wait for unlinked
// rows instead of exposing an incomplete chain, and crash/backfill recovery is
// deterministic in append_seq/append_pos order.

type t162ChainLock struct {
	conn *pgxpool.Conn
	tx   pgx.Tx
}

func t162LockAuditChain(t *testing.T, store *postgres.Store) *t162ChainLock {
	t.Helper()
	return t162LockAuditChainPool(t, store.Pool())
}

func t162LockAuditChainPool(t *testing.T, pool *pgxpool.Pool) *t162ChainLock {
	t.Helper()
	ctx := context.Background()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire connection: %v", err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		conn.Release()
		t.Fatalf("begin lock tx: %v", err)
	}
	if _, err := tx.Exec(ctx, `SELECT last_seq, last_hash FROM audit_chain WHERE id = 1 FOR UPDATE`); err != nil {
		_ = tx.Rollback(ctx)
		conn.Release()
		t.Fatalf("lock audit_chain head: %v", err)
	}
	lock := &t162ChainLock{conn: conn, tx: tx}
	t.Cleanup(lock.release)
	return lock
}

func (l *t162ChainLock) release() {
	if l == nil || l.conn == nil {
		return
	}
	ctx := context.Background()
	_ = l.tx.Rollback(ctx)
	l.conn.Release()
	l.conn = nil
	l.tx = nil
}

func t162WaitAuditChainLinked(t *testing.T, store *postgres.Store) {
	t.Helper()
	t162WaitAuditChainLinkedPool(t, store.Pool())
}

func t162WaitAuditChainLinkedPool(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var unlinked int
		if err := pool.QueryRow(context.Background(),
			`SELECT count(*) FROM audit_events WHERE chain_seq = 0`).Scan(&unlinked); err != nil {
			t.Fatalf("count unlinked audit rows: %v", err)
		}
		if unlinked == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit chain still has %d unlinked rows after 5s", unlinked)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func t162WaitEventVisible(t *testing.T, store *postgres.Store, eventID string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var count int
		if err := store.Pool().QueryRow(context.Background(),
			`SELECT count(*) FROM audit_events WHERE event_id = $1`, eventID).Scan(&count); err != nil {
			t.Fatalf("query audit event %s: %v", eventID, err)
		}
		if count == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit event %s was not committed within 3s", eventID)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func t162WaitAuditChainLockWaiters(t *testing.T, pool *pgxpool.Pool, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiters int
		if err := pool.QueryRow(context.Background(), `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database()
			  AND state = 'active'
			  AND wait_event_type = 'Lock'
			  AND query LIKE '%FROM audit_chain WHERE id = 1 FOR UPDATE%'`).Scan(&waiters); err != nil {
			t.Fatalf("count audit_chain lock waiters: %v", err)
		}
		if waiters >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit_chain lock waiters = %d, want at least %d after 10s", waiters, want)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func t162InsertUnlinkedEvent(t *testing.T, pool *pgxpool.Pool, event audit.Event) {
	t.Helper()
	event.ProjectionVersion = audit.ProjectionVersionCurrent
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source,
			 projection_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,0,'','','PENDING','CA',3)`,
		event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
		event.EventTime, event.RecordedAt, event.Payload); err != nil {
		t.Fatalf("insert unlinked audit event %s: %v", event.EventID, err)
	}
}

func t162InsertUnlinkedAt(t *testing.T, pool *pgxpool.Pool, event audit.Event, appendSeq int64, appendPos int) {
	t.Helper()
	event.ProjectionVersion = audit.ProjectionVersionCurrent
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source,
			 projection_version, append_seq, append_pos)
		VALUES ($1,$2,$3,$4,$5,$6,$7,0,'','','PENDING','CA',3,$8,$9)`,
		event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
		event.EventTime, event.RecordedAt, event.Payload, appendSeq, appendPos); err != nil {
		t.Fatalf("insert unlinked audit event %s at %d/%d: %v", event.EventID, appendSeq, appendPos, err)
	}
}

func t162ReadChainHead(t *testing.T, pool *pgxpool.Pool) audit.ChainHead {
	t.Helper()
	var head audit.ChainHead
	if err := pool.QueryRow(context.Background(),
		`SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).Scan(&head.LastSeq, &head.LastHash); err != nil {
		t.Fatalf("read audit chain head: %v", err)
	}
	return head
}

func t162ReadAnchor(t *testing.T, pool *pgxpool.Pool) audit.ChainAnchor {
	t.Helper()
	var anchor audit.ChainAnchor
	if err := pool.QueryRow(context.Background(),
		`SELECT start_seq, start_hash FROM audit_chain WHERE id = 1`).Scan(&anchor.StartSeq, &anchor.StartHash); err != nil {
		t.Fatalf("read audit chain anchor: %v", err)
	}
	return anchor
}

func t162VerifyExportDirectory(t *testing.T, dir string) []*worm.VerifiedFile {
	t.Helper()
	files, err := worm.VerifyDirectory(dir, "")
	if err != nil {
		t.Fatalf("VerifyDirectory(%s): %v", dir, err)
	}
	return files
}

func t162TriggerFailingAuditChainUpdates(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `
		CREATE OR REPLACE FUNCTION t162_fail_audit_chain_update()
		RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 't162 injected audit_chain failure';
		END $$`); err != nil {
		t.Fatalf("create failing audit_chain function: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		CREATE OR REPLACE TRIGGER t162_fail_audit_chain_update
		BEFORE UPDATE ON audit_chain FOR EACH ROW
		EXECUTE FUNCTION t162_fail_audit_chain_update()`); err != nil {
		t.Fatalf("create failing audit_chain trigger: %v", err)
	}
}

func t162DropFailingAuditChainUpdates(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS t162_fail_audit_chain_update ON audit_chain`)
	_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS t162_fail_audit_chain_update()`)
}

func TestIntegrationT162MutationReturnsBeforeBlockedLinker(t *testing.T) {
	store, svc := integrationStore(t)
	ctx := context.Background()

	// Fully synchronous durability settings remain in force.
	var syncCommit, fullPageWrites, fsync string
	if err := store.Pool().QueryRow(ctx, `SHOW synchronous_commit`).Scan(&syncCommit); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SHOW full_page_writes`).Scan(&fullPageWrites); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SHOW fsync`).Scan(&fsync); err != nil {
		t.Fatal(err)
	}
	if syncCommit != "on" || fullPageWrites != "on" || fsync != "on" {
		t.Fatalf("durability settings = synchronous_commit=%s full_page_writes=%s fsync=%s, want on/on/on",
			syncCommit, fullPageWrites, fsync)
	}

	lock := t162LockAuditChain(t, store)
	event := t57PostgresEvent(901)
	event.Source = "CA"
	errCh := make(chan error, 1)
	go func() {
		opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		errCh <- store.WithTx(opCtx, func(repo domain.Repository) error {
			return repo.AppendAudit(opCtx, event)
		})
	}()
	var err error
	select {
	case err = <-errCh:
	case <-time.After(10 * time.Second):
		lock.release()
		t.Fatal("WithTx blocked waiting for the linker while audit_chain was locked")
	}
	if err != nil {
		lock.release()
		t.Fatalf("WithTx returned error %v while linker was blocked; want nil after durable commit", err)
	}
	// The outbox row is already durable in its own committed transaction.
	var chainSeq int64
	var outboxState, recordHash string
	if err := store.Pool().QueryRow(ctx, `
		SELECT chain_seq, outbox_state, record_hash FROM audit_events WHERE event_id = $1`, event.EventID).
		Scan(&chainSeq, &outboxState, &recordHash); err != nil {
		lock.release()
		t.Fatalf("committed audit outbox row missing: %v", err)
	}
	if chainSeq != 0 || outboxState != "PENDING" || recordHash != "" {
		lock.release()
		t.Fatalf("row while linker blocked = chain_seq=%d state=%s hash=%q, want unlinked durable outbox",
			chainSeq, outboxState, recordHash)
	}

	// Releasing the barrier lets the background single writer finish the chain.
	lock.release()
	t162WaitAuditChainLinked(t, store)
	events := t57ReadEvents(t, store.Pool())
	if len(events) != 1 || events[0].ChainSeq != 1 || events[0].RecordHash == "" {
		t.Fatalf("linked events = %+v, want one chained record", events)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
	}
	head := t162ReadChainHead(t, store.Pool())
	if head.LastSeq != 1 || head.LastHash != events[0].RecordHash {
		t.Fatalf("chain head = %+v, want seq 1 hash %s", head, events[0].RecordHash)
	}

	// The mutation itself also returns promptly through the service/HTTP
	// boundary: a request create commits without waiting for the linker.
	lock = t162LockAuditChain(t, store)
	req := integrationRequest()
	opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	created, _, err := svc.CreateRequest(opCtx, req, "t162-barrier-create", "t162-barrier-hash")
	if err != nil {
		lock.release()
		t.Fatalf("CreateRequest error while linker blocked: %v", err)
	}
	if _, err := store.GetRequest(ctx, created.ID); err != nil {
		lock.release()
		t.Fatalf("committed request missing while linker blocked: %v", err)
	}
	var unlinked int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE chain_seq = 0`).Scan(&unlinked); err != nil {
		lock.release()
		t.Fatal(err)
	}
	if unlinked != 1 {
		lock.release()
		t.Fatalf("unlinked audit rows while linker blocked = %d, want 1", unlinked)
	}
	lock.release()
	t162WaitAuditChainLinked(t, store)
	events = t57ReadEvents(t, store.Pool())
	if len(events) != 2 {
		t.Fatalf("events after request mutation = %d, want 2", len(events))
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("chain after request mutation: %v", issue)
	}

	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) })
	exported, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if exported.Exported != 2 || exported.Files != 1 {
		t.Fatalf("export result = %+v, want 2 CA events in 1 file", exported)
	}
	files := t162VerifyExportDirectory(t, dir)
	if len(files) != 1 || len(files[0].Records) != 2 {
		t.Fatalf("verified export = %d files, want 1 file with 2 records", len(files))
	}
}

func TestIntegrationT162AuditBatchIngestReturnsBeforeBlockedLinker(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("create device: %v", err)
	}
	svc := domain.NewAuditService(store)

	const batchSize = 20
	payloads := make([]map[string]any, batchSize)
	for i := range payloads {
		payloads[i] = t58Event(100+i, 300)
	}
	batch := t58ParseBatch(t, private, "b1620000-0000-4000-8000-0000000000b1", payloads)

	lock := t162LockAuditChain(t, store)
	opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	result, err := svc.IngestBatch(opCtx, device, batch)
	if err != nil {
		lock.release()
		t.Fatalf("IngestBatch error while linker blocked: %v", err)
	}
	if result.Receipt.Accepted != batchSize {
		lock.release()
		t.Fatalf("accepted = %d, want %d", result.Receipt.Accepted, batchSize)
	}
	var stored, unlinked int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE chain_seq = 0)
		FROM audit_events WHERE batch_id = $1`, batch.BatchID).Scan(&stored, &unlinked); err != nil {
		lock.release()
		t.Fatal(err)
	}
	if stored != batchSize || unlinked != batchSize {
		lock.release()
		t.Fatalf("durable batch rows = %d (unlinked %d), want %d unlinked", stored, unlinked, batchSize)
	}
	if _, err := store.GetAuditBatch(ctx, batch.BatchID); err != nil {
		lock.release()
		t.Fatalf("stored batch row missing: %v", err)
	}

	lock.release()
	t162WaitAuditChainLinked(t, store)
	events := t57ReadEvents(t, store.Pool())
	if len(events) != batchSize {
		t.Fatalf("events after link = %d, want %d", len(events), batchSize)
	}
	for i := range batch.Events {
		if events[i].ChainSeq != int64(i+1) {
			t.Fatalf("event[%d] chain_seq = %d, want %d", i, events[i].ChainSeq, i+1)
		}
		if events[i].EventID != batch.Events[i].EventID {
			t.Fatalf("event[%d] id = %s, want wire-order id %s", i, events[i].EventID, batch.Events[i].EventID)
		}
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after batch link: %v", issue)
	}
	head := t162ReadChainHead(t, store.Pool())
	if head.LastSeq != batchSize || head.LastHash != events[batchSize-1].RecordHash {
		t.Fatalf("chain head = %+v, want seq %d hash %s", head, batchSize, events[batchSize-1].RecordHash)
	}

	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) })
	exported, err := exporter.ExportPending(ctx)
	if err != nil || exported.Exported != batchSize || exported.Files != 1 {
		t.Fatalf("export result = %+v, %v; want %d events in 1 file", exported, err, batchSize)
	}
	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil || len(files) != 1 || len(files[0].Records) != batchSize {
		t.Fatalf("VerifyDirectory = %d files, %v; want 1 file with %d records", len(files), err, batchSize)
	}
}

func TestIntegrationT162CommitThenContextCancelStillLinksAndVerifies(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()

	lock := t162LockAuditChain(t, store)
	event := t57PostgresEvent(902)
	event.Source = "CA"
	reqCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- store.WithTx(reqCtx, func(repo domain.Repository) error {
			return repo.AppendAudit(reqCtx, event)
		})
	}()
	// Wait until the business transaction is durably committed while the
	// linker is still blocked, then cancel the caller context.
	t162WaitEventVisible(t, store, event.EventID)
	cancel()
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		lock.release()
		t.Fatal("WithTx did not return after context cancellation")
	}
	if err != nil {
		lock.release()
		t.Fatalf("WithTx returned %v after commit+context cancel; commit must not be reported failed", err)
	}
	var chainSeq int64
	if err := store.Pool().QueryRow(ctx,
		`SELECT chain_seq FROM audit_events WHERE event_id = $1`, event.EventID).Scan(&chainSeq); err != nil {
		lock.release()
		t.Fatalf("committed audit event vanished: %v", err)
	}
	if chainSeq != 0 {
		lock.release()
		t.Fatalf("chain_seq = %d while linker blocked, want 0", chainSeq)
	}

	// Request-context cancellation does not cancel the linker; after the
	// barrier is released the committed event is still linked and exportable.
	lock.release()
	t162WaitAuditChainLinked(t, store)
	events := t57ReadEvents(t, store.Pool())
	if len(events) != 1 || events[0].ChainSeq != 1 {
		t.Fatalf("events after cancel+release = %+v, want one linked event", events)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after commit+context cancel: %v", issue)
	}
	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) })
	exported, err := exporter.ExportPending(ctx)
	if err != nil || exported.Exported != 1 || exported.Files != 1 {
		t.Fatalf("export after commit+context cancel = %+v, %v; want 1 event in 1 file", exported, err)
	}
	if files := t162VerifyExportDirectory(t, dir); len(files) != 1 || len(files[0].Records) != 1 {
		t.Fatalf("verified export after cancel = %d files, want 1", len(files))
	}
}

func TestIntegrationT162LinkerFailureRetryAndFailClosedExportPurge(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	t162TriggerFailingAuditChainUpdates(t, store.Pool())
	t.Cleanup(func() { t162DropFailingAuditChainUpdates(t, store.Pool()) })

	event := t57PostgresEvent(903)
	event.Source = "CA"
	if err := store.WithTx(ctx, func(repo domain.Repository) error {
		return repo.AppendAudit(ctx, event)
	}); err != nil {
		t.Fatalf("WithTx must not report a committed outbox row as failed when the background linker fails: %v", err)
	}
	// The row stays durable and unlinked while the linker retries.
	t162WaitEventVisible(t, store, event.EventID)
	var chainSeq int64
	if err := store.Pool().QueryRow(ctx,
		`SELECT chain_seq FROM audit_events WHERE event_id = $1`, event.EventID).Scan(&chainSeq); err != nil {
		t.Fatal(err)
	}
	if chainSeq != 0 {
		t.Fatalf("chain_seq = %d despite failing audit_chain update, want 0", chainSeq)
	}

	// Export and purge must wait/fail closed instead of exporting or deleting
	// around unlinked rows while the linker is failing.
	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) })
	exportCtx, cancel := context.WithTimeout(ctx, time.Second)
	_, err := exporter.ExportPending(exportCtx)
	cancel()
	if err == nil {
		t.Fatal("ExportPending succeeded with an unlinked row while linker failed; want fail-closed error")
	}
	if paths, globErr := filepath.Glob(filepath.Join(dir, "audit-v1-*.jsonl")); globErr != nil || len(paths) != 0 {
		t.Fatalf("failed-closed export left files %v (err=%v), want none", paths, globErr)
	}
	purgeCtx, cancel := context.WithTimeout(ctx, time.Second)
	removed, err := store.PurgePublishedAuditEvents(purgeCtx, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC), 100)
	cancel()
	if err == nil || removed != 0 {
		t.Fatalf("PurgePublishedAuditEvents with unlinked rows = %d, %v; want 0 and fail-closed error", removed, err)
	}

	// Remove the injected failure: the background linker retries and links the
	// durable row without manual backfill.
	t162DropFailingAuditChainUpdates(t, store.Pool())
	t162WaitAuditChainLinked(t, store)
	events := t57ReadEvents(t, store.Pool())
	if len(events) != 1 || events[0].ChainSeq != 1 {
		t.Fatalf("events after linker recovery = %+v, want one linked event", events)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after linker recovery: %v", issue)
	}
	exported, err := exporter.ExportPending(ctx)
	if err != nil || exported.Exported != 1 || exported.Files != 1 {
		t.Fatalf("export after linker recovery = %+v, %v; want 1 event in 1 file", exported, err)
	}
	if files := t162VerifyExportDirectory(t, dir); len(files) != 1 || len(files[0].Records) != 1 {
		t.Fatalf("verified export after recovery = %d files, want 1", len(files))
	}
}

func TestIntegrationT162ExportAndPurgeWaitForUnlinkedRows(t *testing.T) {
	t.Run("export waits for unlinked outbox row", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		event := t57PostgresEvent(904)
		event.Source = "CA"
		t162InsertUnlinkedEvent(t, store.Pool(), event)

		dir := t.TempDir()
		exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
			WithClock(func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) })
		exported, err := exporter.ExportPending(ctx)
		if err != nil {
			t.Fatalf("ExportPending: %v", err)
		}
		if exported.Exported != 1 || exported.Files != 1 {
			t.Fatalf("export result = %+v, want the previously unlinked row exported once", exported)
		}
		if issue := audit.VerifyChain(t57ReadEvents(t, store.Pool()), audit.GenesisAnchor()); issue != nil {
			t.Fatalf("VerifyChain: %v", issue)
		}
		files := t162VerifyExportDirectory(t, dir)
		if len(files) != 1 || len(files[0].Records) != 1 || files[0].Header.StartSeq != 1 {
			t.Fatalf("verified export = %d files, want one file starting at seq 1", len(files))
		}
	})

	t.Run("export waits on blocked linker without exposing partial output", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		lock := t162LockAuditChain(t, store)
		event := t57PostgresEvent(908)
		event.Source = "CA"
		t162InsertUnlinkedEvent(t, store.Pool(), event)

		dir := t.TempDir()
		exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
			WithClock(func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) })
		type exportOutcome struct {
			result worm.Result
			err    error
		}
		done := make(chan exportOutcome, 1)
		go func() {
			exportCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			result, err := exporter.ExportPending(exportCtx)
			done <- exportOutcome{result: result, err: err}
		}()
		// The linker reaching the chain-head row lock proves the export waiter
		// released its pool connections while waiting; the export must still be
		// blocked because the head lock is held.
		t162WaitAuditChainLockWaiters(t, store.Pool(), 1)
		select {
		case outcome := <-done:
			lock.release()
			t.Fatalf("ExportPending returned %+v, %v while unlinked row/linker was blocked; want wait", outcome.result, outcome.err)
		default:
		}
		if paths, err := filepath.Glob(filepath.Join(dir, "audit-v1-*.jsonl")); err != nil || len(paths) != 0 {
			lock.release()
			t.Fatalf("export wrote partial files %v while waiting for linker (err=%v)", paths, err)
		}
		lock.release()
		var outcome exportOutcome
		select {
		case outcome = <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("ExportPending did not complete after linker was unblocked")
		}
		if outcome.err != nil || outcome.result.Exported != 1 || outcome.result.Files != 1 {
			t.Fatalf("export after unblock = %+v, %v; want 1 event in 1 file", outcome.result, outcome.err)
		}
		files := t162VerifyExportDirectory(t, dir)
		if len(files) != 1 || len(files[0].Records) != 1 || files[0].Header.StartSeq != 1 {
			t.Fatalf("verified export after unblock = %d files, want one file starting at seq 1", len(files))
		}
	})

	t.Run("purge waits for unlinked row before advancing anchor", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		first := t57PostgresEvent(905)
		first.Source = "CA"
		if err := store.WithTx(ctx, func(repo domain.Repository) error {
			return repo.AppendAudit(ctx, first)
		}); err != nil {
			t.Fatal(err)
		}
		t162WaitAuditChainLinked(t, store)
		now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		if _, err := store.Pool().Exec(ctx, `
			UPDATE audit_events SET outbox_state='PUBLISHED', published_at=$1
			WHERE event_id=$2`, now.Add(-2*time.Hour), first.EventID); err != nil {
			t.Fatal(err)
		}
		second := t57PostgresEvent(906)
		second.Source = "CA"
		t162InsertUnlinkedEvent(t, store.Pool(), second)

		removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 100)
		if err != nil {
			t.Fatalf("PurgePublishedAuditEvents: %v", err)
		}
		if removed != 1 {
			t.Fatalf("purged %d rows, want 1 (published prefix only)", removed)
		}
		events := t57ReadEvents(t, store.Pool())
		if len(events) != 1 || events[0].EventID != second.EventID || events[0].ChainSeq != 2 {
			t.Fatalf("surviving events = %+v, want unlinked row linked at seq 2 before purge", events)
		}
		anchor := t162ReadAnchor(t, store.Pool())
		head := t162ReadChainHead(t, store.Pool())
		if anchor.StartSeq != 2 || head.LastSeq != 2 || head.LastHash != events[0].RecordHash {
			t.Fatalf("anchor/head after purge = %+v / %+v, want anchor seq 2 and head seq 2", anchor, head)
		}
		if anchor.StartHash == "" || anchor.StartHash == audit.GenesisHash {
			t.Fatalf("anchor start_hash = %q, want predecessor hash of seq 2", anchor.StartHash)
		}
		if issue := audit.VerifyChainHead(events, anchor, head); issue != nil {
			t.Fatalf("VerifyChainHead after purge: %v", issue)
		}
	})
}

func TestIntegrationT162BackfillOrdersByAppendSeqAndPos(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()

	// Seed rows out of insertion order with a shared batch-like append_seq and
	// distinct append_pos. Backfill must link them deterministically by
	// (append_seq, append_pos, event_id).
	evA := t57PostgresEvent(911)
	evB := t57PostgresEvent(912)
	evC := t57PostgresEvent(913)
	t162InsertUnlinkedAt(t, store.Pool(), evA, 300, 1)
	t162InsertUnlinkedAt(t, store.Pool(), evC, 200, 0)
	t162InsertUnlinkedAt(t, store.Pool(), evB, 300, 0)

	if err := postgres.BackfillAuditChain(ctx, store.Pool()); err != nil {
		t.Fatalf("BackfillAuditChain: %v", err)
	}
	events := t57ReadEvents(t, store.Pool())
	if len(events) != 3 {
		t.Fatalf("events after backfill = %d, want 3", len(events))
	}
	wantOrder := []string{evC.EventID, evB.EventID, evA.EventID}
	for i, event := range events {
		if event.EventID != wantOrder[i] || event.ChainSeq != int64(i+1) {
			t.Fatalf("event[%d] = id %s seq %d, want id %s seq %d",
				i, event.EventID, event.ChainSeq, wantOrder[i], i+1)
		}
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after deterministic backfill: %v", issue)
	}
	head := t162ReadChainHead(t, store.Pool())
	if head.LastSeq != 3 || head.LastHash != events[2].RecordHash {
		t.Fatalf("head after backfill = %+v, want seq 3 hash %s", head, events[2].RecordHash)
	}
}

func TestIntegrationT162RestartRecoversUnlinkedRows(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	event := t57PostgresEvent(914)
	event.Source = "CA"
	t162InsertUnlinkedEvent(t, store.Pool(), event)

	// Simulate a new process opening the same database: its startup linker
	// pass must recover the pending row without waiting for a new mutation.
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	restarted, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer restarted.Close()
	t162WaitAuditChainLinked(t, restarted)
	events := t57ReadEvents(t, restarted.Pool())
	if len(events) != 1 || events[0].EventID != event.EventID || events[0].ChainSeq != 1 {
		t.Fatalf("events after restart recovery = %+v, want one linked event", events)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after restart recovery: %v", issue)
	}
}

func TestIntegrationT162CloseInterruptsFailedLinkerAndRestartRecovers(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	t.Cleanup(admin.Close)
	// Install through the admin pool so the trigger can be removed even after
	// the store under test is closed.
	if _, err := admin.Exec(ctx, `
		CREATE OR REPLACE FUNCTION t162_fail_audit_chain_update()
		RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 't162 injected audit_chain failure';
		END $$`); err != nil {
		t.Fatalf("create failing audit_chain function: %v", err)
	}
	if _, err := admin.Exec(ctx, `
		CREATE OR REPLACE TRIGGER t162_fail_audit_chain_update
		BEFORE UPDATE ON audit_chain FOR EACH ROW
		EXECUTE FUNCTION t162_fail_audit_chain_update()`); err != nil {
		t.Fatalf("create failing audit_chain trigger: %v", err)
	}
	t.Cleanup(func() { t162DropFailingAuditChainUpdates(t, admin) })

	event := t57PostgresEvent(907)
	event.Source = "CA"
	if err := store.WithTx(ctx, func(repo domain.Repository) error {
		return repo.AppendAudit(ctx, event)
	}); err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	t162WaitEventVisible(t, store, event.EventID)

	closed := make(chan struct{})
	go func() {
		store.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Store.Close blocked while linker was retrying a failed commit")
	}
	t162DropFailingAuditChainUpdates(t, admin)
	reopened, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(reopened.Close)
	t162WaitAuditChainLinked(t, reopened)
	events := t57ReadEvents(t, reopened.Pool())
	if len(events) != 1 || events[0].EventID != event.EventID || events[0].ChainSeq != 1 {
		t.Fatalf("events after close/restart recovery = %+v, want one linked event", events)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after close/restart: %v", issue)
	}
}

func TestIntegrationT162ConcurrentMutationIngestLinkerExportPurge(t *testing.T) {
	store, requestSvc := integrationStore(t)
	ctx := context.Background()
	device, private := t61IntegrationDevice(t)
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("create device: %v", err)
	}
	auditSvc := domain.NewAuditService(store)
	dir := t.TempDir()
	now := time.Date(2026, 12, 19, 12, 30, 0, 0, time.UTC)
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 50}).
		WithClock(func() time.Time { return now })

	const (
		mutationWorkers = 3
		mutationsEach   = 4
		ingestWorkers   = 2
		batchesEach     = 2
		batchSize       = 25
	)
	totalEvents := mutationWorkers*mutationsEach + ingestWorkers*batchesEach*batchSize

	loopCtx, stopLoops := context.WithCancel(ctx)
	stopLoopsDone := make(chan struct{})
	go func() {
		<-loopCtx.Done()
		close(stopLoopsDone)
	}()
	var loops sync.WaitGroup
	errCh := make(chan error, 64)
	report := func(err error) {
		if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return
		}
		select {
		case errCh <- err:
		default:
		}
	}
	loops.Add(2)
	go func() {
		defer loops.Done()
		for {
			select {
			case <-stopLoopsDone:
				return
			default:
			}
			if _, err := exporter.ExportPending(loopCtx); err != nil {
				if loopCtx.Err() == nil {
					report(fmt.Errorf("export: %w", err))
				}
			}
			time.Sleep(3 * time.Millisecond)
		}
	}()
	go func() {
		defer loops.Done()
		for {
			select {
			case <-stopLoopsDone:
				return
			default:
			}
			if _, err := store.PurgePublishedAuditEvents(loopCtx, now.Add(24*time.Hour), 25); err != nil {
				if loopCtx.Err() == nil {
					report(fmt.Errorf("purge: %w", err))
				}
			}
			time.Sleep(3 * time.Millisecond)
		}
	}()

	batches := make([][]*audit.ParsedBatch, ingestWorkers)
	for w := 0; w < ingestWorkers; w++ {
		batches[w] = make([]*audit.ParsedBatch, batchesEach)
		for b := 0; b < batchesEach; b++ {
			base := 7000 + w*1000 + b*batchSize
			events := make([]map[string]any, batchSize)
			for i := range events {
				events[i] = t58Event(base+i, 300)
			}
			batchID := fmt.Sprintf("b1620000-0000-4000-8000-%012d", 1000+w*10+b)
			batches[w][b] = t58ParseBatch(t, private, batchID, events)
		}
	}
	requests := make([]domain.Request, mutationWorkers*mutationsEach)
	for w := 0; w < mutationWorkers; w++ {
		for i := 0; i < mutationsEach; i++ {
			requests[w*mutationsEach+i] = *integrationRequest()
		}
	}

	var producers sync.WaitGroup
	for w := 0; w < mutationWorkers; w++ {
		w := w
		producers.Add(1)
		go func() {
			defer producers.Done()
			for i := 0; i < mutationsEach; i++ {
				key := fmt.Sprintf("t162-concurrent-%d-%d", w, i)
				request := requests[w*mutationsEach+i]
				if _, _, err := requestSvc.CreateRequest(ctx, &request, key, "hash-"+key); err != nil {
					report(fmt.Errorf("mutation %s: %w", key, err))
					return
				}
			}
		}()
	}
	for w := 0; w < ingestWorkers; w++ {
		w := w
		producers.Add(1)
		go func() {
			defer producers.Done()
			for b := 0; b < batchesEach; b++ {
				batch := batches[w][b]
				if _, err := auditSvc.IngestBatch(ctx, device, batch); err != nil {
					report(fmt.Errorf("ingest %s: %w", batch.BatchID, err))
					return
				}
			}
		}()
	}
	producers.Wait()
	stopLoops()
	loops.Wait()

	select {
	case err := <-errCh:
		t.Fatalf("concurrent mutation/ingest/export/purge error: %v", err)
	default:
	}

	// Finish linking and export whatever remains; the directory must contain
	// every accepted event exactly once in one continuous chain.
	t162WaitAuditChainLinked(t, store)
	for {
		result, err := exporter.ExportPending(ctx)
		if err != nil {
			t.Fatalf("final ExportPending: %v", err)
		}
		if result.Files == 0 && result.Exported == 0 && result.Failed == 0 {
			break
		}
	}
	if _, err := store.PurgePublishedAuditEvents(ctx, now.Add(24*time.Hour), 10000); err != nil {
		t.Fatalf("final PurgePublishedAuditEvents: %v", err)
	}

	files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM)
	if err != nil {
		t.Fatalf("VerifyDirectory: %v", err)
	}
	records := 0
	for _, file := range files {
		records += len(file.Records)
	}
	if records != totalEvents {
		t.Fatalf("WORM exported records = %d, want %d (no lost/duplicate events)", records, totalEvents)
	}
	dbHead := t162ReadChainHead(t, store.Pool())
	last := files[len(files)-1]
	if dbHead.LastSeq != int64(totalEvents) || dbHead.LastHash != last.Header.HeadHash ||
		last.Header.EndSeq != int64(totalEvents) {
		t.Fatalf("exported chain tail = seq %d hash %s, DB head = %+v, want seq %d",
			last.Header.EndSeq, last.Header.HeadHash, dbHead, totalEvents)
	}
	anchor := t162ReadAnchor(t, store.Pool())
	events := t57ReadEvents(t, store.Pool())
	if issue := audit.VerifyChainHead(events, anchor, dbHead); issue != nil {
		t.Fatalf("surviving hot chain verification: %v", issue)
	}
}
