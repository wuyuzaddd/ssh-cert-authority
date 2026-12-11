package domain

import (
	"context"
	"errors"
	"time"
)

// runIdempotent executes fn at most once per (scope, key). LockIdempotency
// serializes concurrent callers in the backing store so a replayed request
// cannot create duplicate side effects. It is shared by certificate-request
// and device-enrolment/revocation flows.
func runIdempotent(ctx context.Context, repo Repository, now func() time.Time, ttl time.Duration, scope, key, requestHash string, fn func(Repository) (int, []byte, error)) (int, []byte, bool, error) {
	if key == "" || requestHash == "" {
		return 0, nil, false, ErrInvalidRequest
	}
	var status int
	var body []byte
	var replayed bool
	err := repo.WithTx(ctx, func(repo Repository) error {
		if err := repo.LockIdempotency(ctx, scope, key); err != nil {
			return err
		}
		existing, err := repo.GetIdempotency(ctx, scope, key)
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
			ExpiresAt:   at.Add(ttl),
		}
		if err := repo.PutIdempotency(ctx, rec); err != nil {
			return err
		}
		status, body, replayed = st, response, false
		return nil
	})
	return status, body, replayed, err
}
