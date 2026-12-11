package domain

import "time"

// Approve records one APPROVE decision and advances the request state when the
// required approval threshold is reached.
//
// existing must contain only prior APPROVE records for this request. The caller
// is responsible for persisting the approval row and the updated request in the
// same transaction.
func (r *Request) Approve(now time.Time, expectedRevision int64, actor Actor, existing []Approval) error {
	if err := r.checkMutable(now, expectedRevision); err != nil {
		return err
	}
	if actor.SubjectUUID == "" || !IsUUID(actor.SubjectUUID) {
		return ErrInvalidRequest
	}
	if r.SingleDeviceMode && r.RequiredApprovals != 1 {
		return ErrSingleDeviceMode
	}

	subjects := make(map[string]struct{}, len(existing)+1)
	for _, a := range existing {
		subjects[a.ApproverSubjectUUID] = struct{}{}
	}
	if _, dup := subjects[actor.SubjectUUID]; dup {
		return ErrDuplicateApproval
	}
	subjects[actor.SubjectUUID] = struct{}{}

	if r.RequiredApprovals == 2 && len(existing)+1 == 2 {
		// Two different subjects are guaranteed by the duplicate check above.
		if len(subjects) != 2 {
			return ErrSecondApproverRequired
		}
		allInitiator := true
		for s := range subjects {
			if s != r.Audit.SubjectUUID {
				allInitiator = false
				break
			}
		}
		if allInitiator {
			return ErrNonInitiatorRequired
		}
	}

	r.Revision++
	r.UpdatedAt = now
	if len(existing)+1 >= r.RequiredApprovals {
		r.Status = StatusApproved
		r.Decision = &DecisionSummary{
			Decision:        DecisionApprove,
			DecidedAt:       now,
			ApproverAccount: actor.Account,
		}
	}
	return nil
}

// Deny terminates a PENDING request with a mandatory human reason.
func (r *Request) Deny(now time.Time, expectedRevision int64, actor Actor, reason string) error {
	if err := r.checkMutable(now, expectedRevision); err != nil {
		return err
	}
	if reason == "" {
		return ErrDenyReasonRequired
	}
	r.Status = StatusDenied
	r.Revision++
	r.UpdatedAt = now
	r.Decision = &DecisionSummary{
		Decision:        DecisionDeny,
		DecidedAt:       now,
		ApproverAccount: actor.Account,
		Reason:          reason,
	}
	return nil
}

// Expire moves a PENDING request past its approval deadline to EXPIRED.
// Unlike the human-decision transitions it is legal at the deadline itself.
func (r *Request) Expire(now time.Time, expectedRevision int64) error {
	if r.Status != StatusPending {
		return ErrRequestNotPending
	}
	if r.Revision != expectedRevision {
		return ErrRevisionConflict
	}
	if now.Before(r.ExpiresAt) {
		return ErrInvalidRequest
	}
	r.Status = StatusExpired
	r.Revision++
	r.UpdatedAt = now
	return nil
}

// Cancel moves a PENDING request to CANCELLED.
func (r *Request) Cancel(now time.Time, expectedRevision int64) error {
	if err := r.checkMutable(now, expectedRevision); err != nil {
		return err
	}
	r.Status = StatusCancelled
	r.Revision++
	r.UpdatedAt = now
	return nil
}

// MarkIssued records a successful signing result. Only APPROVED requests may
// transition to ISSUED.
func (r *Request) MarkIssued(now time.Time, expectedRevision int64, certificateJSON []byte) error {
	if r.Status != StatusApproved {
		return ErrRequestNotPending
	}
	if r.Revision != expectedRevision {
		return ErrRevisionConflict
	}
	r.Status = StatusIssued
	r.Certificate = certificateJSON
	r.Revision++
	r.UpdatedAt = now
	return nil
}

// MarkFailed records a terminal signing failure from APPROVED.
func (r *Request) MarkFailed(now time.Time, expectedRevision int64, failure Failure) error {
	if r.Status != StatusApproved {
		return ErrRequestNotPending
	}
	if r.Revision != expectedRevision {
		return ErrRevisionConflict
	}
	r.Status = StatusFailed
	r.Failure = &failure
	r.Revision++
	r.UpdatedAt = now
	return nil
}

func (r *Request) checkMutable(now time.Time, expectedRevision int64) error {
	if r.Status != StatusPending {
		return ErrRequestNotPending
	}
	if !now.Before(r.ExpiresAt) {
		return ErrRequestExpired
	}
	if r.Revision != expectedRevision {
		return ErrRevisionConflict
	}
	return nil
}
