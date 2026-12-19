package domain_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// t165CombinedFallbackRepo reproduces the combined idempotency path race: the
// advisory lock/read reports a miss (for example a stale snapshot or older
// writer), while PutIdempotencyAndAppendAudit finds the existing row and
// returns inserted=false.
type t165CombinedFallbackRepo struct {
	domain.Repository
	combinedCalls *atomic.Int64
	appendCalls   *atomic.Int64
}

func (r *t165CombinedFallbackRepo) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	return r.Repository.WithTx(ctx, func(inner domain.Repository) error {
		return fn(&t165CombinedFallbackRepo{
			Repository:    inner,
			combinedCalls: r.combinedCalls,
			appendCalls:   r.appendCalls,
		})
	})
}

func (r *t165CombinedFallbackRepo) LockAndGetIdempotency(context.Context, string, string) (*domain.IdempotencyRecord, error) {
	return nil, domain.ErrNotFound
}

func (r *t165CombinedFallbackRepo) GetIdempotency(ctx context.Context, scope, key string) (*domain.IdempotencyRecord, error) {
	return r.Repository.GetIdempotency(ctx, scope, key)
}

func (r *t165CombinedFallbackRepo) PutIdempotencyAndAppendAudit(context.Context, *domain.IdempotencyRecord, []audit.Event) (bool, error) {
	r.combinedCalls.Add(1)
	return false, nil
}

func (r *t165CombinedFallbackRepo) AppendAudit(ctx context.Context, event audit.Event) error {
	r.appendCalls.Add(1)
	return r.Repository.AppendAudit(ctx, event)
}

func TestT165IdempotencyCombinedFallbackReturnsStoredReplayWithoutAuditAppend(t *testing.T) {
	h := newHarness(t)
	original := h.create(nil)
	ctx := context.Background()
	eventsBefore := len(h.store.Events())
	if eventsBefore == 0 {
		t.Fatal("seed create produced no audit events")
	}

	var combinedCalls, appendCalls atomic.Int64
	repo := &t165CombinedFallbackRepo{
		Repository:    h.store,
		combinedCalls: &combinedCalls,
		appendCalls:   &appendCalls,
	}
	var counter atomic.Int64
	svc := domain.NewService(repo, domain.DefaultConfig()).
		WithClock(func() time.Time { return h.now }).
		WithIDGenerator(func() (string, error) {
			return fmt.Sprintf("00000000-0000-4000-8000-%012d", 100+counter.Add(1)), nil
		})

	replayed, isReplay, err := svc.CreateRequest(ctx, baseRequest(), "key-1", "hash")
	if err != nil {
		t.Fatalf("fallback replay: %v", err)
	}
	if !isReplay {
		t.Fatal("fallback with existing same-hash record did not report replay")
	}
	if replayed.ID != original.ID {
		t.Fatalf("fallback replay ID = %s, want stored %s", replayed.ID, original.ID)
	}
	if combinedCalls.Load() != 1 {
		t.Fatalf("PutIdempotencyAndAppendAudit calls = %d, want 1", combinedCalls.Load())
	}
	if appendCalls.Load() != 0 {
		t.Fatalf("fallback appended %d audit event(s), want 0", appendCalls.Load())
	}
	if got := len(h.store.Events()); got != eventsBefore {
		t.Fatalf("audit events after fallback replay = %d, want unchanged %d", got, eventsBefore)
	}

	// A hash mismatch on the same fallback path must still be an idempotency
	// conflict and must not append audit events.
	combinedCalls.Store(0)
	appendCalls.Store(0)
	_, _, err = svc.CreateRequest(ctx, baseRequest(), "key-1", "different-hash")
	if !errors.Is(err, domain.ErrIdempotencyConflict) {
		t.Fatalf("fallback conflict err = %v, want ErrIdempotencyConflict", err)
	}
	if combinedCalls.Load() != 1 || appendCalls.Load() != 0 {
		t.Fatalf("conflict calls combined=%d append=%d, want 1/0", combinedCalls.Load(), appendCalls.Load())
	}
	if got := len(h.store.Events()); got != eventsBefore {
		t.Fatalf("audit events after fallback conflict = %d, want unchanged %d", got, eventsBefore)
	}
}
