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
	if issue := audit.VerifyChain(events); issue != nil {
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
	if issue := audit.VerifyChain(events); issue != nil {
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
	if issue := audit.VerifyChain(events); issue != nil {
		t.Fatalf("concurrent chain failed: %v", issue)
	}
	if head := store.ChainHead(); head.LastSeq != writers || head.LastHash != events[len(events)-1].RecordHash {
		t.Fatalf("head = %+v, want seq %d", head, writers)
	}
}
