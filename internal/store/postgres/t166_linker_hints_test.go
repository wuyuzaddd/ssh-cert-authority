package postgres

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

func t166EventID(prefix string, index int) string {
	return fmt.Sprintf("%s0000-0000-4000-8000-%012d", prefix, index)
}

func t166FlattenHintGroups(linker *auditChainLinker) [][]string {
	linker.hintMu.Lock()
	defer linker.hintMu.Unlock()
	out := make([][]string, len(linker.hintGroups))
	for i, group := range linker.hintGroups {
		out[i] = append([]string(nil), group...)
	}
	return out
}

func t166AddFailAuditChainTrigger(t *testing.T, store *Store) {
	t.Helper()
	ctx := context.Background()
	if _, err := store.Pool().Exec(ctx, `
		CREATE OR REPLACE FUNCTION t166_fail_audit_chain_update()
		RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 't166 injected audit_chain failure';
		END $$`); err != nil {
		t.Fatalf("create failing function: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		CREATE TRIGGER t166_fail_audit_chain_update
		BEFORE UPDATE ON audit_chain FOR EACH ROW
		EXECUTE FUNCTION t166_fail_audit_chain_update()`); err != nil {
		t.Fatalf("create failing trigger: %v", err)
	}
}

func t166DropFailAuditChainTrigger(t *testing.T, store *Store) {
	t.Helper()
	ctx := context.Background()
	_, _ = store.Pool().Exec(ctx, `DROP TRIGGER IF EXISTS t166_fail_audit_chain_update ON audit_chain`)
	_, _ = store.Pool().Exec(ctx, `DROP FUNCTION IF EXISTS t166_fail_audit_chain_update()`)
}

func t166AssertAppendOrderChained(t *testing.T, store *Store, wantIDs ...string) {
	t.Helper()
	rows, err := store.Pool().Query(context.Background(), `
		SELECT event_id::text, append_seq, chain_seq
		FROM audit_events
		ORDER BY append_seq, append_pos, event_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type row struct {
		id        string
		appendSeq int64
		chainSeq  int64
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.appendSeq, &r.chainSeq); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(wantIDs) {
		t.Fatalf("audit rows = %d, want %d: %+v", len(got), len(wantIDs), got)
	}
	for i, r := range got {
		if r.id != wantIDs[i] {
			t.Fatalf("append-order row %d = %s, want %s", i, r.id, wantIDs[i])
		}
		if r.chainSeq != int64(i+1) {
			t.Fatalf("row %s chain_seq = %d, want %d (deterministic append_seq order)", r.id, r.chainSeq, i+1)
		}
	}
}

// T166 HARD-1: continuous newer notifications must not starve an older
// visible pending row, and hinted linking must not place newer rows ahead of
// that older row in the chain.
func TestIntegrationT166HintLinkerPriorsOlderVisibleRows(t *testing.T) {
	store := t166OpenSchemaStore(t)
	pool := store.Pool()
	linker := newAuditChainLinker(store, 0)
	defer linker.close()

	olderID := t166EventID("a166", 1)
	t166SeedPendingRows(t, pool, "a166", 10, false, 1, nil)
	wantIDs := []string{olderID}
	for i := 0; i < 5; i++ {
		prefix := fmt.Sprintf("b%03d", i+1)
		newerID := t166EventID(prefix, 1)
		t166SeedPendingRows(t, pool, prefix, int64(100+i), false, 1, nil)
		wantIDs = append(wantIDs, newerID)
		linker.NotifyIDs([]string{newerID})
		if err := linker.drain(); err != nil {
			t.Fatalf("drain with newer hint %d: %v", i, err)
		}
		var olderSeq int64
		if err := pool.QueryRow(context.Background(),
			`SELECT chain_seq FROM audit_events WHERE event_id = $1`, olderID).Scan(&olderSeq); err != nil {
			t.Fatal(err)
		}
		if olderSeq == 0 {
			t.Fatalf("older pending row was starved after continuous newer hints (round %d)", i)
		}
	}
	if seqs := t166FlattenHintGroups(linker); len(seqs) != 0 {
		t.Fatalf("stale hint groups left after linking: %v", seqs)
	}
	t166AssertAppendOrderChained(t, store, wantIDs...)
}

// T166 HARD-1: failed hinted attempts must requeue their groups and force the
// full ordered drain; a late-committing lower-append_seq row arriving with new
// hints must still link ahead of already hinted newer rows.
func TestIntegrationT166HintFailureRequeuesAndForcesFullOrder(t *testing.T) {
	store := t166OpenSchemaStore(t)
	pool := store.Pool()
	linker := newAuditChainLinker(store, 0)
	defer linker.close()

	aID := t166EventID("a166", 1)
	bID := t166EventID("b166", 1)
	t166SeedPendingRows(t, pool, "a166", 10, false, 1, nil)
	t166SeedPendingRows(t, pool, "b166", 20, false, 1, nil)
	linker.NotifyIDs([]string{aID, bID})

	t166AddFailAuditChainTrigger(t, store)
	if err := linker.drain(); err == nil {
		t.Fatal("drain succeeded despite injected audit_chain failure; want error")
	}
	requeued := t166FlattenHintGroups(linker)
	if len(requeued) != 1 || !reflect.DeepEqual(requeued[0], []string{aID, bID}) {
		t.Fatalf("hint groups after failure = %v, want [[%s %s]] preserved", requeued, aID, bID)
	}
	if !linker.forceFull.Load() {
		t.Fatal("failure did not force full ordered drain")
	}

	// A lower-append_seq transaction commits late and its new hint arrives
	// after the failed attempt; it must link between seq 10 and 20.
	cID := t166EventID("c166", 1)
	t166SeedPendingRows(t, pool, "c166", 15, false, 1, nil)
	linker.NotifyIDs([]string{cID})
	t166DropFailAuditChainTrigger(t, store)

	if err := linker.drain(); err != nil {
		t.Fatalf("recovery drain: %v", err)
	}
	if seqs := t166FlattenHintGroups(linker); len(seqs) != 0 {
		t.Fatalf("hint groups after recovery drain = %v, want empty", seqs)
	}
	t166AssertAppendOrderChained(t, store, aID, cID, bID)
}

// T166 HARD-1: a transaction preempted after commit but before NotifyIDs must
// not let the newer transaction's hint link first; notification order is also
// normalized to append_seq order, including when several hints are queued.
func TestIntegrationT166HintLinkerConcurrentCommitNotifyOrder(t *testing.T) {
	store := t166OpenSchemaStore(t)
	pool := store.Pool()
	linker := newAuditChainLinker(store, 0)
	defer linker.close()

	aID := t166EventID("a166", 1)
	bID := t166EventID("b166", 1)
	t166SeedPendingRows(t, pool, "a166", 10, false, 1, nil)
	t166SeedPendingRows(t, pool, "b166", 20, false, 1, nil)
	// Both rows are visible, but only the newer row's post-commit notification
	// has run so far (the older transaction was preempted before NotifyIDs).
	linker.NotifyIDs([]string{bID})
	if err := linker.drain(); err != nil {
		t.Fatalf("drain newer-first notification: %v", err)
	}
	// Delayed older notification arrives afterwards; no-op for order.
	linker.NotifyIDs([]string{aID})
	if err := linker.drain(); err != nil {
		t.Fatalf("drain delayed older notification: %v", err)
	}
	t166AssertAppendOrderChained(t, store, aID, bID)

	// Reverse-ordered notifications for two more rows still link by append_seq.
	cID := t166EventID("c166", 1)
	dID := t166EventID("d166", 1)
	t166SeedPendingRows(t, pool, "c166", 30, false, 1, nil)
	t166SeedPendingRows(t, pool, "d166", 40, false, 1, nil)
	linker.NotifyIDs([]string{dID})
	linker.NotifyIDs([]string{cID})
	if err := linker.drain(); err != nil {
		t.Fatalf("drain reverse notifications: %v", err)
	}
	t166AssertAppendOrderChained(t, store, aID, bID, cID, dID)
}

// T166 HARD-1: a hinted batch whose fallback full fetch is bounded by the link
// limit still trims the trailing incomplete append_seq group, so the batch
// links as one contiguous chain segment.
func TestIntegrationT166HintFallbackPreservesWholeBatchGroup(t *testing.T) {
	store := t166OpenSchemaStore(t)
	pool := store.Pool()
	linker := newAuditChainLinker(store, 0)
	defer linker.close()

	t166SeedPendingRows(t, pool, "a166", 1, false, 800, nil)
	batchID := "e1660000-0000-4000-8000-000000000001"
	t166SeedPendingRows(t, pool, "e166", 1000, true, 500, batchID)
	batchIDs := make([]string, 500)
	for i := range batchIDs {
		batchIDs[i] = t166EventID("e166", i+1)
	}
	linker.NotifyIDs(batchIDs)
	if err := linker.drain(); err != nil {
		t.Fatalf("drain with hinted batch behind older rows: %v", err)
	}
	var count, minSeq, maxSeq int64
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*), min(chain_seq), max(chain_seq)
		FROM audit_events WHERE batch_id = $1`, batchID).Scan(&count, &minSeq, &maxSeq); err != nil {
		t.Fatal(err)
	}
	if count != 500 || minSeq <= 0 || maxSeq-minSeq+1 != count {
		t.Fatalf("batch rows=%d chain_seq range [%d,%d] spans %d positions, want contiguous 500",
			count, minSeq, maxSeq, maxSeq-minSeq+1)
	}
	var pending, linked int64
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*) FILTER (WHERE chain_seq = 0), count(*) FILTER (WHERE chain_seq > 0)
		FROM audit_events`).Scan(&pending, &linked); err != nil {
		t.Fatal(err)
	}
	if pending != 0 || linked != 1300 {
		t.Fatalf("post-drain pending/linked = %d/%d, want 0/1300", pending, linked)
	}
	if seqs := t166FlattenHintGroups(linker); len(seqs) != 0 {
		t.Fatalf("hint groups after fallback drain = %v, want empty", seqs)
	}
}
