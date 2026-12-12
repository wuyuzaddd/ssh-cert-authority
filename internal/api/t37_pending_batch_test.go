package api

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// t37CountingRequests records approval lookups for the pending inbox. The batch
// method makes it satisfy PendingApprovalBatchLoader; embedding RequestService
// keeps the legacy per-request path available for the fallback test.
type t37CountingRequests struct {
	RequestService
	batchCalls    int
	approvalCalls int
}

func (c *t37CountingRequests) ListApprovals(ctx context.Context, requestID string) ([]domain.Approval, error) {
	c.approvalCalls++
	return c.RequestService.ListApprovals(ctx, requestID)
}

func (c *t37CountingRequests) ListApprovalsForRequests(ctx context.Context, requestIDs []string) (map[string][]domain.Approval, error) {
	c.batchCalls++
	return c.RequestService.(PendingApprovalBatchLoader).ListApprovalsForRequests(ctx, requestIDs)
}

// t37LegacyRequests deliberately does not implement the batch interface: it
// pins the compatibility path older request-service doubles still use.
type t37LegacyRequests struct {
	RequestService
	approvalCalls int
}

func (c *t37LegacyRequests) ListApprovals(ctx context.Context, requestID string) ([]domain.Approval, error) {
	c.approvalCalls++
	return c.RequestService.ListApprovals(ctx, requestID)
}

func t37PagedSeeds(base time.Time) []t31Seed {
	return []t31Seed{
		// Ineligible older candidate: no route, fallback closed by policy.
		t31SeedAt(base, t31Unrouted()),
		t31SeedAt(base.Add(1 * time.Second)),
		t31SeedAt(base.Add(2 * time.Second)),
		t31SeedAt(base.Add(3 * time.Second)),
	}
}

// T37: a candidate page must load approval rows in one batch call instead of
// one ListApprovals per candidate, without changing eligibility or pagination.
func TestPendingInboxBatchesApprovalLookups(t *testing.T) {
	var counter *t37CountingRequests
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		counter = &t37CountingRequests{RequestService: opts.Requests}
		opts.Requests = counter
	})
	h.now, _ = time.Parse(time.RFC3339, t31Now)
	base := h.now.Add(-time.Hour)
	requests := t31CreateAll(t, h, t37PagedSeeds(base))
	want := []string{requests[1].ID, requests[2].ID, requests[3].ID}

	first := t31PendingPage(t, h, "?limit=2")
	if got := t31PendingIDs(first); !t31EqualIDs(got, want[:2]) {
		t.Fatalf("first page = %v, want %v", got, want[:2])
	}
	if first.NextCursor == nil {
		t.Fatal("first page must return a next cursor")
	}
	second := t31PendingPage(t, h, "?limit=2&cursor="+url.QueryEscape(*first.NextCursor))
	if got := t31PendingIDs(second); !t31EqualIDs(got, want[2:]) {
		t.Fatalf("second page = %v, want %v", got, want[2:])
	}
	if second.NextCursor != nil {
		t.Fatalf("second page next cursor = %q, want nil after exhaustion", *second.NextCursor)
	}

	if counter.approvalCalls != 0 {
		t.Fatalf("ListApprovals calls = %d, want 0 when the batch loader is available", counter.approvalCalls)
	}
	if counter.batchCalls != 2 {
		t.Fatalf("batch calls = %d, want one per candidate page (2)", counter.batchCalls)
	}
}

// T37: a request service without the optional batch interface keeps the legacy
// per-candidate path and still returns the same page sequence.
func TestPendingInboxFallsBackWithoutBatchLoader(t *testing.T) {
	var counter *t37LegacyRequests
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		counter = &t37LegacyRequests{RequestService: opts.Requests}
		opts.Requests = counter
	})
	h.now, _ = time.Parse(time.RFC3339, t31Now)
	base := h.now.Add(-time.Hour)
	requests := t31CreateAll(t, h, t37PagedSeeds(base))
	want := []string{requests[1].ID, requests[2].ID, requests[3].ID}

	first := t31PendingPage(t, h, "?limit=2")
	if got := t31PendingIDs(first); !t31EqualIDs(got, want[:2]) {
		t.Fatalf("first page = %v, want %v", got, want[:2])
	}
	second := t31PendingPage(t, h, "?limit=2&cursor="+url.QueryEscape(*first.NextCursor))
	if got := t31PendingIDs(second); !t31EqualIDs(got, want[2:]) {
		t.Fatalf("second page = %v, want %v", got, want[2:])
	}

	// Page one scans three raw candidates, page two scans the last one.
	if counter.approvalCalls != 4 {
		t.Fatalf("ListApprovals calls = %d, want one per scanned candidate (4)", counter.approvalCalls)
	}
}
