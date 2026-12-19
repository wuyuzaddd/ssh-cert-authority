package domain_test

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// t157KRLRaceRepo simulates a revocation/KRL rebuild committing atomically
// between the fast-path pending-revocation observation and the latest-version
// read: the pending row is gone and the KRL version advanced. The fast path
// must observe the pending list first and the KRL version second so it returns
// the rebuilt version instead of a stale pre-rebuild KRL.
type t157KRLRaceRepo struct {
	domain.Repository
	mu      sync.Mutex
	rebuilt bool
	calls   []string
}

func (r *t157KRLRaceRepo) ListPendingRevocations(_ context.Context, _ int) ([]domain.PendingRevocation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "pending")
	// The rebuild commit happens just before this read observes the pending
	// table empty: the old pending row was cleared and the new KRL is visible.
	r.rebuilt = true
	return nil, nil
}

func (r *t157KRLRaceRepo) GetLatestKRLVersion(_ context.Context) (*domain.KRLVersion, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "latest")
	version := int64(1)
	if r.rebuilt {
		version = 2
	}
	return &domain.KRLVersion{
		Version:     version,
		GeneratedAt: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		ETag:        "\"krl-" + strconv.FormatInt(version, 10) + "\"",
	}, nil
}

func TestT157GetKRLFastPathReadsPendingBeforeLatest(t *testing.T) {
	repo := &t157KRLRaceRepo{Repository: memory.New()}
	svc := domain.NewTrustService(repo, domain.DefaultTrustConfig()).
		WithClock(func() time.Time { return time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC) })

	krl, err := svc.GetKRL(context.Background())
	if err != nil {
		t.Fatalf("GetKRL: %v", err)
	}
	if krl.Version != 2 {
		t.Fatalf("GetKRL version = %d, want rebuilt version 2 (stale fast-path observation)", krl.Version)
	}
	if len(repo.calls) != 2 || repo.calls[0] != "pending" || repo.calls[1] != "latest" {
		t.Fatalf("fast-path repository order = %v, want [pending latest]", repo.calls)
	}
}
