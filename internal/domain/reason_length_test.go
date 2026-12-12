package domain_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// TestDecideAcceptsReasonAtRuneLimit pins the inclusive contract boundary:
// Decision_Reason maxLength counts Unicode code points, not bytes.
func TestDecideAcceptsReasonAtRuneLimit(t *testing.T) {
	h := newHarness(t)
	req := h.create(nil)
	reason := strings.Repeat("界", 1024)

	approved, _, err := h.svc.Decide(context.Background(), req.ID, req.Revision,
		actor(approver1UUID, "alice"), domain.DecisionApprove, reason, "reason-at-limit", "hash")
	if err != nil {
		t.Fatalf("approve with 1024-rune reason: %v", err)
	}
	if approved.Status != domain.StatusApproved {
		t.Fatalf("status = %s, want APPROVED", approved.Status)
	}
	approvals, err := h.svc.ListApprovals(context.Background(), req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(approvals) != 1 || approvals[0].Reason != reason {
		t.Fatalf("approval reason was not preserved exactly: %+v", approvals)
	}
}

func TestDecideRejectsOverlongReasonBeforeSideEffects(t *testing.T) {
	cases := []struct {
		name       string
		decision   domain.Decision
		validAgain string
	}{
		{name: "approve", decision: domain.DecisionApprove, validAgain: "approved"},
		{name: "deny", decision: domain.DecisionDeny, validAgain: "not approved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			req := h.create(nil)
			eventsBefore := len(h.store.Events())

			_, _, err := h.svc.Decide(context.Background(), req.ID, req.Revision,
				actor(approver1UUID, "alice"), tc.decision, strings.Repeat("界", 1025), "same-key", "overlong-hash")
			if !errors.Is(err, domain.ErrInvalidRequest) {
				t.Fatalf("got %v, want ErrInvalidRequest", err)
			}

			stored, err := h.svc.GetRequest(context.Background(), req.ID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Status != domain.StatusPending || stored.Revision != req.Revision {
				t.Fatalf("request changed to %s/%d, want PENDING/%d", stored.Status, stored.Revision, req.Revision)
			}
			approvals, err := h.svc.ListApprovals(context.Background(), req.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(approvals) != 0 {
				t.Fatalf("approvals = %d, want 0", len(approvals))
			}
			if got := len(h.store.Events()); got != eventsBefore {
				t.Fatalf("audit events = %d, want unchanged at %d", got, eventsBefore)
			}

			// The rejection must happen before idempotency is claimed, so the
			// same key still works for a valid decision.
			if _, _, err := h.svc.Decide(context.Background(), req.ID, req.Revision,
				actor(approver1UUID, "alice"), tc.decision, tc.validAgain, "same-key", "overlong-hash"); err != nil {
				t.Fatalf("valid retry with the same idempotency key: %v", err)
			}
		})
	}
}

func TestDecideAllowsEmptyApproveReason(t *testing.T) {
	h := newHarness(t)
	req := h.create(nil)

	approved, _, err := h.svc.Decide(context.Background(), req.ID, req.Revision,
		actor(approver1UUID, "alice"), domain.DecisionApprove, "", "empty-reason", "hash")
	if err != nil {
		t.Fatalf("approve with empty reason: %v", err)
	}
	if approved.Status != domain.StatusApproved {
		t.Fatalf("status = %s, want APPROVED", approved.Status)
	}
}
