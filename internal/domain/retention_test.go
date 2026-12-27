package domain_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// TestRetentionPurgesExpiredRequestsInOrder locks the 410 semantics at the
// domain seam: an EXPIRED request stays readable until the retention window
// passes, then it becomes a tombstone and GetRequest reports ErrRequestExpired.
// A request that never existed remains ErrNotFound.
func TestRetentionPurgesExpiredRequestsInOrder(t *testing.T) {
	h := newHarness(t)
	req := h.create(nil)
	h.advance(domain.DefaultConfig().ApprovalWindow + time.Second)
	if n, err := h.svc.ExpireDue(context.Background(), 10); err != nil || n != 1 {
		t.Fatalf("ExpireDue = %d, %v; want 1, nil", n, err)
	}

	// Inside the retention window the expired request is still queryable.
	h.advance(time.Minute)
	n, err := h.svc.PurgeExpired(context.Background(), 10*time.Minute, 10)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("purged %d requests before retention elapsed, want 0", n)
	}
	got, err := h.svc.GetRequest(context.Background(), req.ID)
	if err != nil {
		t.Fatalf("expired request should remain readable before purge: %v", err)
	}
	if got.Status != domain.StatusExpired {
		t.Fatalf("status = %s, want EXPIRED", got.Status)
	}
	if got.PurgedAt != nil {
		t.Fatalf("request purged before retention: %v", got.PurgedAt)
	}

	// After retention the row is purged and querying it is Gone, not NotFound.
	h.advance(10 * time.Minute)
	n, err = h.svc.PurgeExpired(context.Background(), 10*time.Minute, 10)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("purged %d requests, want 1", n)
	}
	if _, err := h.svc.GetRequest(context.Background(), req.ID); !errors.Is(err, domain.ErrRequestExpired) {
		t.Fatalf("purged request error = %v, want ErrRequestExpired", err)
	}

	// Purge is idempotent and an unknown id stays NotFound.
	if n, err := h.svc.PurgeExpired(context.Background(), 10*time.Minute, 10); err != nil || n != 0 {
		t.Fatalf("second PurgeExpired = %d, %v; want 0, nil", n, err)
	}
	if _, err := h.svc.GetRequest(context.Background(), "99999999-9999-4999-8999-999999999999"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown request error = %v, want ErrNotFound", err)
	}
}

// TestPurgeOnlyTargetsExpiredRequests makes sure a terminal-but-not-expired
// request (for example ISSUED) is never turned into a Gone tombstone.
func TestPurgeOnlyTargetsExpiredRequests(t *testing.T) {
	h := newHarness(t)
	seedStandardInitiatorDevice(t, h)
	req := h.create(nil)
	approved, _, err := h.svc.Decide(context.Background(), req.ID, req.Revision, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "approve-1", "hash-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.MarkIssued(context.Background(), req.ID, approved.Revision, []byte(`{"certificate":"x"}`)); err != nil {
		t.Fatal(err)
	}
	h.advance(48 * time.Hour)

	n, err := h.svc.PurgeExpired(context.Background(), time.Minute, 10)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("purged %d non-expired requests, want 0", n)
	}
	if _, err := h.svc.GetRequest(context.Background(), req.ID); err != nil {
		t.Fatalf("issued request should remain readable: %v", err)
	}
}
