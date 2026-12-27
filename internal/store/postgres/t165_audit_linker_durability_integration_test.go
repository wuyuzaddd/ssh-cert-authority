package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

// T165 A3 (T162 semantics): a successful append commits its durable outbox row
// synchronously (synchronous_commit=on) and the background linker assigns the
// chain fields without blocking WithTx. A crash before the linker commits
// (chain_seq=0 outbox row) is deterministically recovered by the startup
// BackfillAuditChain without dropping/reordering rows.
func TestIntegrationT165AuditLinkerSynchronousDurabilityAndCrashRecovery(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()

	first := t57PostgresEvent(900)
	if err := store.AppendAudit(ctx, first); err != nil {
		t.Fatalf("AppendAudit first: %v", err)
	}
	var syncCommit string
	if err := store.Pool().QueryRow(ctx, `SHOW synchronous_commit`).Scan(&syncCommit); err != nil {
		t.Fatal(err)
	}
	if syncCommit != "on" {
		t.Fatalf("server synchronous_commit = %q, want on (tests require durable commit)", syncCommit)
	}
	// The outbox row is durable before AppendAudit returns; chain fields may be
	// assigned asynchronously by the background linker.
	var firstState string
	if err := store.Pool().QueryRow(ctx, `
		SELECT outbox_state FROM audit_events WHERE event_id = $1`,
		first.EventID).Scan(&firstState); err != nil {
		t.Fatalf("committed outbox row missing after AppendAudit: %v", err)
	}
	if firstState != "PENDING" {
		t.Fatalf("outbox_state = %q, want PENDING", firstState)
	}
	t162WaitAuditChainLinked(t, store)
	var firstSeq int64
	var firstHash string
	if err := store.Pool().QueryRow(ctx, `
		SELECT chain_seq, record_hash FROM audit_events WHERE event_id = $1`,
		first.EventID).Scan(&firstSeq, &firstHash); err != nil {
		t.Fatal(err)
	}
	if firstSeq != 1 || firstHash == "" {
		t.Fatalf("first linked row = seq %d hash %q, want seq 1 with record hash", firstSeq, firstHash)
	}

	// Simulate a crash/window where the outbox row committed with
	// synchronous_commit=on but the deferred linker had not assigned its chain
	// fields yet.
	recorded := time.Date(2026, 12, 18, 2, 3, 4, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source,
			 projection_version)
		VALUES ('c1650000-0000-4000-8000-000000000002','1.0',
		        '71570000-0000-4000-8000-000000000002','REQUEST_RECEIVED',
		        $1,$1,
		        '{"Subject_UUID":"22222222-2222-4222-8222-222222222222","TTL_Seconds":300}',
		        0,'','','PENDING','CA',3)`, recorded); err != nil {
		t.Fatal(err)
	}
	if err := postgres.BackfillAuditChain(ctx, store.Pool()); err != nil {
		t.Fatalf("BackfillAuditChain: %v", err)
	}
	var unlinked int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE chain_seq = 0`).Scan(&unlinked); err != nil {
		t.Fatal(err)
	}
	if unlinked != 0 {
		t.Fatalf("unlinked rows after crash recovery = %d, want 0", unlinked)
	}
	events := t157ReadEvents(t, store)
	if len(events) != 2 || events[0].ChainSeq != 1 || events[1].ChainSeq != 2 ||
		events[1].PrevRecordHash != events[0].RecordHash {
		t.Fatalf("recovered chain = %+v", events)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain after crash recovery: %v", issue)
	}
	seq, hash := t63ChainHead(t, store, ctx)
	if seq != 2 || hash != events[1].RecordHash {
		t.Fatalf("chain head = (%d,%s), want (2,%s)", seq, hash, events[1].RecordHash)
	}
}
