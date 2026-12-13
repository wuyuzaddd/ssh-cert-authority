package memory_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

func t57MemoryEvent(n int) audit.Event {
	eventTime := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC).Add(time.Duration(n) * time.Second)
	return audit.Event{
		EventID:       fmt.Sprintf("00000000-0000-4000-8000-%012d", n),
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "11111111-1111-4111-8111-111111111111",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     eventTime,
		RecordedAt:    eventTime.Add(time.Millisecond),
		Payload:       []byte(`{"Subject_UUID":"22222222-2222-4222-8222-222222222222","TTL_Seconds":300}`),
	}
}

func TestMemoryAuditChainGenesisSingleAndTwo(t *testing.T) {
	ctx := context.Background()
	store := memory.New()

	if head := store.ChainHead(); head.LastSeq != 0 || head.LastHash != audit.GenesisHash {
		t.Fatalf("genesis head = %+v, want seq 0 and 64 zeros", head)
	}

	first := t57MemoryEvent(1)
	if err := store.AppendAudit(ctx, first); err != nil {
		t.Fatalf("append first: %v", err)
	}
	events := store.Events()
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	if events[0].ChainSeq != 1 || events[0].PrevRecordHash != audit.GenesisHash {
		t.Fatalf("first chain fields = seq %d prev %s", events[0].ChainSeq, events[0].PrevRecordHash)
	}
	if events[0].RecordHash == "" || events[0].RecordHash == audit.GenesisHash {
		t.Fatalf("first record hash was not computed: %q", events[0].RecordHash)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("single-event chain failed: %v", issue)
	}

	second := t57MemoryEvent(2)
	if err := store.AppendAudit(ctx, second); err != nil {
		t.Fatalf("append second: %v", err)
	}
	events = store.Events()
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}
	if events[1].ChainSeq != 2 || events[1].PrevRecordHash != events[0].RecordHash {
		t.Fatalf("second chain fields = seq %d prev %s, want seq 2 prev %s",
			events[1].ChainSeq, events[1].PrevRecordHash, events[0].RecordHash)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("two-event chain failed: %v", issue)
	}
	if head := store.ChainHead(); head.LastSeq != 2 || head.LastHash != events[1].RecordHash {
		t.Fatalf("head = %+v, want seq 2 hash %s", head, events[1].RecordHash)
	}
}

func TestMemoryAuditChainDoesNotMutatePayload(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	event := t57MemoryEvent(1)
	original := append([]byte(nil), event.Payload...)

	if err := store.AppendAudit(ctx, event); err != nil {
		t.Fatalf("append: %v", err)
	}
	stored := store.Events()[0]
	if string(stored.Payload) != string(original) {
		t.Fatalf("stored payload changed:\n got: %s\nwant: %s", stored.Payload, original)
	}
	var payload map[string]any
	if err := json.Unmarshal(stored.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if _, ok := payload["Record_Hash"]; ok {
		t.Fatal("Record_Hash was written back into the payload")
	}
	if _, ok := payload["Prev_Record_Hash"]; ok {
		t.Fatal("Prev_Record_Hash was written back into the payload")
	}
}

// TestMemoryPurgePrefixAdvancesAnchor proves the in-memory store mirrors the
// Postgres purge: only a contiguous PUBLISHED prefix is removed, the head is
// preserved, and the returned anchor verifies the surviving chain.
func TestMemoryPurgePrefixAdvancesAnchor(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	for i := 1; i <= 4; i++ {
		if err := store.AppendAudit(ctx, t57MemoryEvent(i)); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	events := store.Events()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	if err := store.MarkAuditExportPublished(ctx,
		[]string{events[0].EventID, events[1].EventID}, now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("mark published: %v", err)
	}

	removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if removed != 2 {
		t.Fatalf("purged %d rows, want 2", removed)
	}
	surviving := store.Events()
	if len(surviving) != 2 || surviving[0].ChainSeq != 3 {
		t.Fatalf("surviving chain = %+v, want seq 3,4", surviving)
	}
	anchor := store.ChainAnchor()
	if anchor.StartSeq != 3 || anchor.StartHash != events[1].RecordHash {
		t.Fatalf("anchor = %+v, want seq 3 hash %s", anchor, events[1].RecordHash)
	}
	head := store.ChainHead()
	if head.LastSeq != 4 || head.LastHash != events[3].RecordHash {
		t.Fatalf("head = %+v, want seq 4 hash %s", head, events[3].RecordHash)
	}
	if issue := audit.VerifyChainHead(surviving, anchor, head); issue != nil {
		t.Fatalf("purged chain failed verification: %v", issue)
	}

	fifth := t57MemoryEvent(5)
	if err := store.AppendAudit(ctx, fifth); err != nil {
		t.Fatalf("append after purge: %v", err)
	}
	all := store.Events()
	if all[len(all)-1].ChainSeq != 5 || all[len(all)-1].PrevRecordHash != events[3].RecordHash {
		t.Fatalf("post-purge append = %+v, want seq 5 after preserved head", all[len(all)-1])
	}
	if issue := audit.VerifyChain(all, anchor); issue != nil {
		t.Fatalf("chain after post-purge append failed: %v", issue)
	}
}

// TestMemoryPurgeAllPreservesHead proves a full purge leaves an empty but
// anchor-verifiable chain and does not reset the tail.
func TestMemoryPurgeAllPreservesHead(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	for i := 1; i <= 3; i++ {
		if err := store.AppendAudit(ctx, t57MemoryEvent(i)); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	events := store.Events()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ids := []string{events[0].EventID, events[1].EventID, events[2].EventID}
	if err := store.MarkAuditExportPublished(ctx, ids, now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("mark published: %v", err)
	}
	if removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000); err != nil || removed != 3 {
		t.Fatalf("purge = %d, %v; want 3, nil", removed, err)
	}
	if remaining := store.Events(); len(remaining) != 0 {
		t.Fatalf("remaining events = %d, want 0", len(remaining))
	}
	head := store.ChainHead()
	anchor := store.ChainAnchor()
	if head.LastSeq != 3 || head.LastHash != events[2].RecordHash {
		t.Fatalf("head after full purge = %+v", head)
	}
	if anchor.StartSeq != 4 || anchor.StartHash != events[2].RecordHash {
		t.Fatalf("anchor after full purge = %+v, want seq 4 hash %s", anchor, events[2].RecordHash)
	}
	if issue := audit.VerifyChainHead(nil, anchor, head); issue != nil {
		t.Fatalf("fully purged chain failed verification: %v", issue)
	}

	fourth := t57MemoryEvent(4)
	if err := store.AppendAudit(ctx, fourth); err != nil {
		t.Fatalf("append after full purge: %v", err)
	}
	all := store.Events()
	if len(all) != 1 || all[0].ChainSeq != 4 || all[0].PrevRecordHash != events[2].RecordHash {
		t.Fatalf("post-purge append = %+v, want seq 4 prev %s", all, events[2].RecordHash)
	}
	if issue := audit.VerifyChain(all, anchor); issue != nil {
		t.Fatalf("chain after full purge append failed: %v", issue)
	}
}

// TestMemoryPurgeStopsAtFailedHole proves a FAILED row stops the prefix purge.
func TestMemoryPurgeStopsAtFailedHole(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	for i := 1; i <= 5; i++ {
		if err := store.AppendAudit(ctx, t57MemoryEvent(i)); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	events := store.Events()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	if err := store.MarkAuditExportPublished(ctx, []string{
		events[0].EventID, events[1].EventID, events[3].EventID, events[4].EventID,
	}, now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("mark published: %v", err)
	}
	if err := store.MarkAuditExportFailed(ctx, []string{events[2].EventID},
		now, now.Add(time.Minute), "export failed"); err != nil {
		t.Fatalf("mark failed: %v", err)
	}
	removed, err := store.PurgePublishedAuditEvents(ctx, now.Add(-time.Hour), 1000)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if removed != 2 {
		t.Fatalf("purged %d rows, want 2 (stop before FAILED seq 3)", removed)
	}
	surviving := store.Events()
	if len(surviving) != 3 || surviving[0].ChainSeq != 3 {
		t.Fatalf("surviving chain = %+v, want seq 3,4,5", surviving)
	}
	anchor := store.ChainAnchor()
	if anchor.StartSeq != 3 || anchor.StartHash != events[1].RecordHash {
		t.Fatalf("anchor = %+v, want seq 3 hash %s", anchor, events[1].RecordHash)
	}
	if issue := audit.VerifyChain(surviving, anchor); issue != nil {
		t.Fatalf("chain after FAILED hole failed: %v", issue)
	}
}

func TestMemoryAuditChainConcurrentAppendsNoFork(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	const writers = 32

	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			err := store.WithTx(ctx, func(repo domain.Repository) error {
				return repo.AppendAudit(ctx, t57MemoryEvent(n))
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

	events := store.Events()
	if len(events) != writers {
		t.Fatalf("events = %d, want %d", len(events), writers)
	}
	// Every writer must have received a unique, contiguous chain slot.
	for i, event := range events {
		if event.ChainSeq != int64(i+1) {
			t.Fatalf("event %d chain_seq = %d, want %d", i, event.ChainSeq, i+1)
		}
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("concurrent chain failed: %v", issue)
	}
	if head := store.ChainHead(); head.LastSeq != writers || head.LastHash != events[len(events)-1].RecordHash {
		t.Fatalf("head = %+v, want seq %d", head, writers)
	}
}
