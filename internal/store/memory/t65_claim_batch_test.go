package memory_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T65: the in-memory claim must mirror Postgres and refuse a batch when any row
// is already published/waiting (first row or tail) or when the batch is not
// contiguous. Never return a due subset without a Problem.
func TestT65ClaimBatchRejectsPartialOrNonContiguousBatch(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name          string
		published     int // index into the batch events, -1 for none
		interleaveCA  bool
		wantProblem   string
		wantDueEvents int
	}{
		{name: "first row published", published: 0, wantProblem: "partial batch", wantDueEvents: 2},
		{name: "tail row published", published: 2, wantProblem: "partial batch", wantDueEvents: 2},
		{name: "gap between batch rows", published: -1, interleaveCA: true, wantProblem: "not contiguous", wantDueEvents: 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := memory.New()
			batchID := "b6500000-0000-4000-8000-000000000001"
			if err := store.CreateAuditBatch(ctx, &domain.AuditBatch{BatchID: batchID}); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				event := t57MemoryEvent(i + 1)
				event.BatchID = batchID
				event.Source = "DEVICE"
				if err := store.AppendAudit(ctx, event); err != nil {
					t.Fatalf("append batch event %d: %v", i, err)
				}
				if tc.interleaveCA && i == 0 {
					ca := t57MemoryEvent(100 + i)
					ca.Source = "CA"
					if err := store.AppendAudit(ctx, ca); err != nil {
						t.Fatalf("append CA event: %v", err)
					}
				}
			}
			events := store.Events()
			var batchEvents []string
			for _, event := range events {
				if event.BatchID == batchID {
					batchEvents = append(batchEvents, event.EventID)
				}
			}
			if len(batchEvents) != 3 {
				t.Fatalf("batch rows = %d, want 3", len(batchEvents))
			}
			if tc.published >= 0 {
				if err := store.MarkAuditExportPublished(ctx, []string{batchEvents[tc.published]}, now); err != nil {
					t.Fatal(err)
				}
			}

			claim, err := store.ClaimPendingAuditExport(ctx, now, 100)
			if err != nil {
				t.Fatalf("ClaimPendingAuditExport: %v", err)
			}
			if claim == nil {
				t.Fatal("claim is nil, want the batch unit with a Problem")
			}
			if claim.Problem == "" || !strings.Contains(claim.Problem, tc.wantProblem) {
				t.Fatalf("claim problem = %q, want %q", claim.Problem, tc.wantProblem)
			}
			if len(claim.Events) != tc.wantDueEvents {
				t.Fatalf("claim events = %d, want %d due rows", len(claim.Events), tc.wantDueEvents)
			}
			if claim.Batch == nil || claim.Batch.BatchID != batchID {
				t.Fatalf("claim batch = %+v, want %s", claim.Batch, batchID)
			}
			for _, event := range claim.Events {
				if tc.published >= 0 && event.EventID == batchEvents[tc.published] {
					t.Fatalf("claim contains the already published event %s", event.EventID)
				}
			}
		})
	}
}

// TestT65ClaimBatchCompleteBatchIsExportable is the positive memory control.
func TestT65ClaimBatchCompleteBatchIsExportable(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	batchID := "b6500000-0000-4000-8000-000000000002"
	if err := store.CreateAuditBatch(ctx, &domain.AuditBatch{BatchID: batchID}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		event := t57MemoryEvent(i + 1)
		event.BatchID = batchID
		event.Source = "DEVICE"
		if err := store.AppendAudit(ctx, event); err != nil {
			t.Fatalf("append batch event %d: %v", i, err)
		}
	}
	claim, err := store.ClaimPendingAuditExport(ctx, time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC), 100)
	if err != nil {
		t.Fatal(err)
	}
	if claim == nil || claim.Problem != "" {
		t.Fatalf("claim = %+v, want a complete batch without a Problem", claim)
	}
	if len(claim.Events) != 3 {
		t.Fatalf("claim events = %d, want 3", len(claim.Events))
	}
	for i := 1; i < len(claim.Events); i++ {
		if claim.Events[i].ChainSeq != claim.Events[i-1].ChainSeq+1 {
			t.Fatalf("claim is not contiguous: %d follows %d",
				claim.Events[i].ChainSeq, claim.Events[i-1].ChainSeq)
		}
	}
}
