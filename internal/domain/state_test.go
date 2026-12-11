package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func stateRequest(now time.Time) *domain.Request {
	return &domain.Request{
		ID:        "00000000-0000-4000-8000-000000000001",
		Status:    domain.StatusPending,
		Revision:  0,
		CreatedAt: now,
		UpdatedAt: now,
		ExpiresAt: now.Add(2 * time.Minute),
		Audit: domain.AuditContext{
			SubjectUUID:    subjectUUID,
			ConnectionMode: domain.ConnectionModeDirect,
		},
		RequiredApprovals: 1,
	}
}

func TestStateMachineTransitions(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)

	t.Run("approve increments revision and reaches threshold", func(t *testing.T) {
		r := stateRequest(now)
		if err := r.Approve(now, 0, domain.Actor{SubjectUUID: approver1UUID}, nil); err != nil {
			t.Fatal(err)
		}
		if r.Status != domain.StatusApproved || r.Revision != 1 {
			t.Fatalf("got %s/%d", r.Status, r.Revision)
		}
	})

	t.Run("deny is terminal", func(t *testing.T) {
		r := stateRequest(now)
		if err := r.Deny(now, 0, domain.Actor{SubjectUUID: approver1UUID}, "reason"); err != nil {
			t.Fatal(err)
		}
		if r.Status != domain.StatusDenied || r.Revision != 1 {
			t.Fatalf("got %s/%d", r.Status, r.Revision)
		}
		if err := r.Approve(now, 1, domain.Actor{SubjectUUID: approver2UUID}, nil); !errors.Is(err, domain.ErrRequestNotPending) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("cancel increments revision", func(t *testing.T) {
		r := stateRequest(now)
		if err := r.Cancel(now, 0); err != nil {
			t.Fatal(err)
		}
		if r.Status != domain.StatusCancelled || r.Revision != 1 {
			t.Fatalf("got %s/%d", r.Status, r.Revision)
		}
	})

	t.Run("expire requires elapsed deadline", func(t *testing.T) {
		r := stateRequest(now)
		if err := r.Expire(now, 0); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Fatalf("got %v, want ErrInvalidRequest", err)
		}
		if err := r.Expire(now.Add(2*time.Minute), 0); err != nil {
			t.Fatal(err)
		}
		if r.Status != domain.StatusExpired || r.Revision != 1 {
			t.Fatalf("got %s/%d", r.Status, r.Revision)
		}
	})

	t.Run("issue and fail only from approved", func(t *testing.T) {
		r := stateRequest(now)
		if err := r.MarkIssued(now, 0, []byte(`{}`)); !errors.Is(err, domain.ErrRequestNotPending) {
			t.Fatalf("issued from pending: %v", err)
		}
		if err := r.Approve(now, 0, domain.Actor{SubjectUUID: approver1UUID}, nil); err != nil {
			t.Fatal(err)
		}
		if err := r.MarkIssued(now, 2, nil); !errors.Is(err, domain.ErrRevisionConflict) {
			t.Fatalf("wrong revision: %v", err)
		}
		if err := r.MarkIssued(now, 1, []byte(`{"certificate":"x"}`)); err != nil {
			t.Fatal(err)
		}
		if r.Status != domain.StatusIssued || r.Revision != 2 {
			t.Fatalf("got %s/%d", r.Status, r.Revision)
		}
		if err := r.MarkFailed(now, 2, domain.Failure{Code: "x"}); !errors.Is(err, domain.ErrRequestNotPending) {
			t.Fatalf("failed from issued: %v", err)
		}
	})

	t.Run("approved can fail", func(t *testing.T) {
		r := stateRequest(now)
		if err := r.Approve(now, 0, domain.Actor{SubjectUUID: approver1UUID}, nil); err != nil {
			t.Fatal(err)
		}
		if err := r.MarkFailed(now, 1, domain.Failure{Code: "KMS_UNAVAILABLE"}); err != nil {
			t.Fatal(err)
		}
		if r.Status != domain.StatusFailed || r.Revision != 2 {
			t.Fatalf("got %s/%d", r.Status, r.Revision)
		}
	})
}

func TestRevisionMonotonicAcrossPartialApprovals(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	r := stateRequest(now)
	r.RequiredApprovals = 2

	if err := r.Approve(now, 0, domain.Actor{SubjectUUID: approver1UUID}, nil); err != nil {
		t.Fatal(err)
	}
	first := r.Revision
	if err := r.Approve(now, first, domain.Actor{SubjectUUID: approver2UUID}, nil); err != nil {
		t.Fatal(err)
	}
	if r.Revision <= first {
		t.Fatalf("revision did not increase: %d -> %d", first, r.Revision)
	}
}
