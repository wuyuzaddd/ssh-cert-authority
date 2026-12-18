package domain

import (
	"context"
	"errors"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// persistentIdempotencyExpiry keeps entitlement management idempotency records
// alive beyond any TTL cleanup window. The contract requires create/revoke
// replay to remain valid indefinitely (verified with a far-future clock).
var persistentIdempotencyExpiry = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// runIdempotent executes fn at most once per (scope, key). LockIdempotency
// serializes concurrent callers in the backing store so a replayed request
// cannot create duplicate side effects. It is shared by certificate-request
// and device-enrolment/revocation flows.
func runIdempotent(ctx context.Context, repo Repository, now func() time.Time, ttl time.Duration, scope, key, requestHash string, fn func(Repository) (int, []byte, error)) (int, []byte, bool, error) {
	return runIdempotentWithExpiry(ctx, repo, now, func(at time.Time) time.Time {
		return at.Add(ttl)
	}, scope, key, requestHash, fn)
}

// runPersistentIdempotent stores records with a non-expiring expiry marker so
// BreakGlass entitlement create/revoke replays never age out.
func runPersistentIdempotent(ctx context.Context, repo Repository, now func() time.Time, scope, key, requestHash string, fn func(Repository) (int, []byte, error)) (int, []byte, bool, error) {
	return runIdempotentWithExpiry(ctx, repo, now, func(time.Time) time.Time {
		return persistentIdempotencyExpiry
	}, scope, key, requestHash, fn)
}

func runIdempotentWithExpiry(ctx context.Context, repo Repository, now func() time.Time, expiresAt func(time.Time) time.Time, scope, key, requestHash string, fn func(Repository) (int, []byte, error)) (int, []byte, bool, error) {
	return runIdempotentWithExpiryAndAudit(ctx, repo, now, expiresAt, scope, key, requestHash, fn, nil)
}

// lockAndGetIdempotency acquires the per-key serialization lock and reads any
// stored record in the same transaction.
func lockAndGetIdempotency(ctx context.Context, repo Repository, scope, key string) (*IdempotencyRecord, error) {
	if combined, ok := repo.(interface {
		LockAndGetIdempotency(context.Context, string, string) (*IdempotencyRecord, error)
	}); ok {
		return combined.LockAndGetIdempotency(ctx, scope, key)
	}
	if err := repo.LockIdempotency(ctx, scope, key); err != nil {
		return nil, err
	}
	return repo.GetIdempotency(ctx, scope, key)
}

// readIdempotentReplay resolves an existing idempotency record after a
// write-race or a validation/state error. It mirrors the generic path's replay
// and hash-conflict checks. ErrNotFound means the key is genuinely new.
func readIdempotentReplay(ctx context.Context, repo Repository, scope, key, requestHash string, statusCode *int, body *[]byte, replayed *bool) error {
	existing, err := repo.GetIdempotency(ctx, scope, key)
	if err != nil {
		return err
	}
	if existing.RequestHash != requestHash {
		return ErrIdempotencyConflict
	}
	*statusCode, *body, *replayed = existing.StatusCode, existing.Response, true
	return nil
}

// runIdempotentWithExpiryAndAudit optionally runs audit as the last statement
// in the transaction, after the idempotency row is persisted. That keeps the
// serialized audit_chain row lock critical section to the chain append and
// commit only.
func runIdempotentWithExpiryAndAudit(ctx context.Context, repo Repository, now func() time.Time, expiresAt func(time.Time) time.Time, scope, key, requestHash string, fn func(Repository) (int, []byte, error), auditEvents func() ([]audit.Event, error)) (int, []byte, bool, error) {
	if key == "" || requestHash == "" {
		return 0, nil, false, ErrInvalidRequest
	}
	var status int
	var body []byte
	var replayed bool
	err := repo.WithTx(ctx, func(repo Repository) error {
		existing, err := lockAndGetIdempotency(ctx, repo, scope, key)
		switch {
		case err == nil:
			if existing.RequestHash != requestHash {
				return ErrIdempotencyConflict
			}
			status, body, replayed = existing.StatusCode, existing.Response, true
			return nil
		case errors.Is(err, ErrNotFound):
			// first execution
		default:
			return err
		}

		st, response, err := fn(repo)
		if err != nil {
			return err
		}
		at := now().UTC()
		rec := &IdempotencyRecord{
			Scope:       scope,
			Key:         key,
			RequestHash: requestHash,
			StatusCode:  st,
			Response:    response,
			CreatedAt:   at,
			ExpiresAt:   expiresAt(at),
		}
		var events []audit.Event
		if auditEvents != nil {
			var err error
			events, err = auditEvents()
			if err != nil {
				return err
			}
		}
		if len(events) > 0 {
			if combined, ok := repo.(interface {
				PutIdempotencyAndAppendAudit(context.Context, *IdempotencyRecord, []audit.Event) (bool, error)
			}); ok {
				inserted, err := combined.PutIdempotencyAndAppendAudit(ctx, rec, events)
				if err != nil {
					return err
				}
				if inserted {
					status, body, replayed = st, response, false
					return nil
				}
				// The row already exists despite the caller holding the advisory
				// lock (for example an older writer). Preserve PutIdempotency's
				// conflict detection and append the audit events as before.
				if err := repo.PutIdempotency(ctx, rec); err != nil {
					return err
				}
				for _, event := range events {
					if err := repo.AppendAudit(ctx, event); err != nil {
						return err
					}
				}
				status, body, replayed = st, response, false
				return nil
			}
		}
		if err := repo.PutIdempotency(ctx, rec); err != nil {
			return err
		}
		for _, event := range events {
			if err := repo.AppendAudit(ctx, event); err != nil {
				return err
			}
		}
		status, body, replayed = st, response, false
		return nil
	})
	return status, body, replayed, err
}
