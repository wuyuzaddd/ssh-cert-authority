package memory

import (
	"context"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// LockBreakGlassDevice is a no-op in memory because Store.WithTx holds the
// store's global mutex for the whole transaction, matching the transaction
// lock order used by Postgres.
func (s *Store) LockBreakGlassDevice(context.Context, string) error { return nil }

// LockBreakGlassEntitlement is a no-op in memory for the same reason.
func (s *Store) LockBreakGlassEntitlement(context.Context, string) error { return nil }

func (s *Store) CreateBreakGlassEntitlement(_ context.Context, e *domain.BreakGlassEntitlement) error {
	defer s.lock()()
	if _, ok := s.state.breakGlassEntitlements[e.EntitlementID]; ok {
		return domain.ErrInvalidRequest
	}
	s.state.breakGlassEntitlements[e.EntitlementID] = clone(e)
	return nil
}

func (s *Store) GetBreakGlassEntitlement(_ context.Context, entitlementID string) (*domain.BreakGlassEntitlement, error) {
	defer s.lock()()
	e, ok := s.state.breakGlassEntitlements[entitlementID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return clone(e), nil
}

func (s *Store) MarkBreakGlassEntitlementRevoked(_ context.Context, entitlementID string, revokedAt time.Time, reason string) (bool, error) {
	defer s.lock()()
	e, ok := s.state.breakGlassEntitlements[entitlementID]
	if !ok {
		return false, domain.ErrNotFound
	}
	if e.RevokedAt != nil {
		return false, nil
	}
	at := revokedAt
	revocationReason := reason
	e.RevokedAt = &at
	e.RevocationReason = &revocationReason
	return true, nil
}
