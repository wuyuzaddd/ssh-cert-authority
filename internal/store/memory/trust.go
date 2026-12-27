package memory

import (
	"context"
	"fmt"
	"sort"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func (s *Store) LockTrust(context.Context) error { return nil }

// LockTrustAndGetCAKey mirrors the Postgres shared trust-lock-and-read helper.
// The in-memory Store's WithTx already holds a global mutex for the whole
// transaction, so no additional advisory lock mode is needed.
func (s *Store) LockTrustAndGetCAKey(ctx context.Context, keyID string) (*domain.CAKey, error) {
	return s.GetCAKey(ctx, keyID)
}

func (s *Store) NextBundleVersion(context.Context) (int64, error) {
	defer s.lock()()
	s.state.nextBundleVersion++
	return s.state.nextBundleVersion, nil
}

func (s *Store) NextKRLVersion(context.Context) (int64, error) {
	defer s.lock()()
	s.state.nextKRLVersion++
	return s.state.nextKRLVersion, nil
}

func (s *Store) CreateCAKey(_ context.Context, key *domain.CAKey) error {
	defer s.lock()()
	if _, ok := s.state.caKeys[key.KeyID]; ok {
		return domain.ErrCAKeyExists
	}
	for _, existing := range s.state.caKeys {
		if existing.FingerprintSHA256 == key.FingerprintSHA256 {
			return domain.ErrCAKeyFingerprintExists
		}
	}
	s.state.caKeys[key.KeyID] = clone(key)
	return nil
}

func (s *Store) GetCAKey(_ context.Context, keyID string) (*domain.CAKey, error) {
	defer s.lock()()
	key, ok := s.state.caKeys[keyID]
	if !ok {
		return nil, domain.ErrCAKeyNotFound
	}
	return clone(key), nil
}

func (s *Store) ListCAKeys(context.Context) ([]*domain.CAKey, error) {
	defer s.lock()()
	out := make([]*domain.CAKey, 0, len(s.state.caKeys))
	for _, key := range s.state.caKeys {
		out = append(out, clone(key))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID < out[j].KeyID })
	return out, nil
}

func (s *Store) UpdateCAKey(_ context.Context, key *domain.CAKey) error {
	defer s.lock()()
	if _, ok := s.state.caKeys[key.KeyID]; !ok {
		return domain.ErrCAKeyNotFound
	}
	s.state.caKeys[key.KeyID] = clone(key)
	return nil
}

func (s *Store) CreateTrustEvent(_ context.Context, event *domain.TrustEvent) error {
	defer s.lock()()
	for _, existing := range s.state.trustEvents {
		if existing.EventID == event.EventID {
			return fmt.Errorf("duplicate trust event %s", event.EventID)
		}
	}
	s.state.trustEvents = append(s.state.trustEvents, *clone(event))
	return nil
}

func (s *Store) ListTrustEvents(_ context.Context, limit int) ([]domain.TrustEvent, error) {
	defer s.lock()()
	out := append([]domain.TrustEvent(nil), s.state.trustEvents...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].EventID > out[j].EventID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) CreateBundle(_ context.Context, bundle *domain.Bundle) error {
	defer s.lock()()
	for _, existing := range s.state.bundles {
		if existing.Version == bundle.Version {
			return fmt.Errorf("duplicate bundle version %d", bundle.Version)
		}
	}
	s.state.bundles = append(s.state.bundles, cloneBundle(bundle))
	return nil
}

func (s *Store) GetLatestBundle(context.Context) (*domain.Bundle, error) {
	defer s.lock()()
	if len(s.state.bundles) == 0 {
		return nil, domain.ErrNotFound
	}
	latest := s.state.bundles[0]
	for _, bundle := range s.state.bundles[1:] {
		if bundle.Version > latest.Version {
			latest = bundle
		}
	}
	return cloneBundle(latest), nil
}

func (s *Store) CreateKRLVersion(_ context.Context, krl *domain.KRLVersion) error {
	defer s.lock()()
	for _, existing := range s.state.krlVersions {
		if existing.Version == krl.Version {
			return fmt.Errorf("duplicate KRL version %d", krl.Version)
		}
	}
	s.state.krlVersions = append(s.state.krlVersions, cloneKRL(krl))
	return nil
}

func (s *Store) GetLatestKRLVersion(context.Context) (*domain.KRLVersion, error) {
	defer s.lock()()
	if len(s.state.krlVersions) == 0 {
		return nil, domain.ErrNotFound
	}
	latest := s.state.krlVersions[0]
	for _, krl := range s.state.krlVersions[1:] {
		if krl.Version > latest.Version {
			latest = krl
		}
	}
	return cloneKRL(latest), nil
}

func (s *Store) AssignPendingRevocations(_ context.Context, version int64) (int64, error) {
	defer s.lock()()
	var count int64
	for _, revocation := range s.state.pendingRevocations {
		if revocation.KRLVersion != nil {
			continue
		}
		v := version
		revocation.KRLVersion = &v
		count++
	}
	return count, nil
}

func (s *Store) ListRevocationsUpTo(_ context.Context, version int64) ([]domain.PendingRevocation, error) {
	defer s.lock()()
	var out []domain.PendingRevocation
	for _, revocation := range s.state.pendingRevocations {
		if revocation.KRLVersion == nil || *revocation.KRLVersion > version {
			continue
		}
		out = append(out, *clone(revocation))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CAKeyID == out[j].CAKeyID {
			return out[i].Serial < out[j].Serial
		}
		return out[i].CAKeyID < out[j].CAKeyID
	})
	return out, nil
}

// TrustEvents returns a copy of the internal trust audit stream for assertions.
func (s *Store) TrustEvents() []domain.TrustEvent {
	defer s.lock()()
	out := make([]domain.TrustEvent, len(s.state.trustEvents))
	copy(out, s.state.trustEvents)
	return out
}

// Bundles returns persisted bundle versions for assertions.
func (s *Store) Bundles() []*domain.Bundle {
	defer s.lock()()
	out := make([]*domain.Bundle, 0, len(s.state.bundles))
	for _, bundle := range s.state.bundles {
		out = append(out, cloneBundle(bundle))
	}
	return out
}

// KRLVersions returns persisted KRL versions for assertions.
func (s *Store) KRLVersions() []*domain.KRLVersion {
	defer s.lock()()
	out := make([]*domain.KRLVersion, 0, len(s.state.krlVersions))
	for _, krl := range s.state.krlVersions {
		out = append(out, cloneKRL(krl))
	}
	return out
}

func cloneBundle(in *domain.Bundle) *domain.Bundle {
	if in == nil {
		return nil
	}
	out := *in
	out.Payload = append([]byte(nil), in.Payload...)
	return &out
}

func cloneKRL(in *domain.KRLVersion) *domain.KRLVersion {
	if in == nil {
		return nil
	}
	out := *in
	out.KRL = append([]byte(nil), in.KRL...)
	return &out
}
