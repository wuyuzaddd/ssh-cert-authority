// Package admin implements the S6 management operations behind cmd/ca-admin.
//
// Every mutation is delegated to domain.TrustService so the CLI cannot bypass
// the trust invariants or the trust_events audit stream. The package also has a
// read-only planner used by --dry-run: it applies the same validation rules to
// the current repository state and reports the versions a real command would
// allocate, without writing keys, bundles, KRLs or trust events.
package admin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// ErrPrivateKeyRejected marks any attempt to import private key material as a
// CA key. The CA stores only OpenSSH public keys; private keys stay in the KMS
// or signer backend.
var ErrPrivateKeyRejected = errors.New("private key material is not accepted")

// Check is one human-readable invariant result printed by --dry-run and after a
// successful mutation.
type Check struct {
	Name   string
	Detail string
}

// Change is the result of a trust management operation. In dry-run mode the
// Bundle/KRL pointers are nil and the version fields are predictions.
type Change struct {
	Action             string
	DryRun             bool
	Actor              string
	Reason             string
	Key                *domain.CAKey
	FromStatus         domain.CAKeyStatus
	ToStatus           domain.CAKeyStatus
	BundleVersion      int64
	KRLVersion         int64
	PendingRevocations int
	Checks             []Check
	Bundle             *domain.Bundle
	KRL                *domain.KRLVersion
}

// AddKeyRequest imports the public half of a CA key. No private key is ever
// accepted, generated or persisted.
type AddKeyRequest struct {
	KeyID     string
	PublicKey string
	Algorithm string
	NotBefore time.Time
	NotAfter  *time.Time
	Actor     string
	Reason    string
	DryRun    bool
}

// DeprecateKeyRequest starts the verification-only grace phase of a CA key.
type DeprecateKeyRequest struct {
	KeyID             string
	ReplacedByKeyID   string
	DeprecatedAt      time.Time
	GracePeriodEndsAt time.Time
	Actor             string
	Reason            string
	DryRun            bool
}

// RevokeKeyRequest removes a CA key from the trust bundle. Emergency is the
// explicit override for contracting a DEPRECATED key before its grace end.
type RevokeKeyRequest struct {
	KeyID     string
	RevokedAt time.Time
	Reason    string
	Actor     string
	DryRun    bool
	Emergency bool
}

// GenerateBundleRequest forces a new immutable bundle version.
type GenerateBundleRequest struct {
	Actor  string
	Reason string
	DryRun bool
}

// GenerateKRLRequest materializes pending revocations into a cumulative KRL.
type GenerateKRLRequest struct {
	Actor  string
	Reason string
	DryRun bool
}

// Service owns the management planner and the TrustService write path.
type Service struct {
	repo  domain.Repository
	trust *domain.TrustService
	clock func() time.Time
}

// NewService wires the management service to the repository read path and the
// T55 trust service write path.
func NewService(repo domain.Repository, trust *domain.TrustService) *Service {
	return &Service{repo: repo, trust: trust, clock: trust.Now}
}

// WithClock overrides the planner clock (tests).
func (s *Service) WithClock(clock func() time.Time) *Service {
	s.clock = clock
	return s
}

// AddKey validates and imports an OpenSSH public key.
func (s *Service) AddKey(ctx context.Context, req AddKeyRequest) (*Change, error) {
	now := s.clock().UTC()
	key, checks, bundleVersion, err := s.previewAdd(ctx, req, now)
	if err != nil {
		return nil, err
	}
	change := &Change{
		Action:        "key add",
		DryRun:        req.DryRun,
		Actor:         req.Actor,
		Reason:        req.Reason,
		Key:           key,
		ToStatus:      domain.CAKeyActive,
		BundleVersion: bundleVersion,
		Checks:        checks,
	}
	if req.DryRun {
		return change, nil
	}
	added, err := s.trust.AddCAKey(ctx, domain.AddCAKeyInput{
		KeyID:     req.KeyID,
		Algorithm: req.Algorithm,
		PublicKey: key.PublicKey,
		NotBefore: key.NotBefore,
		NotAfter:  req.NotAfter,
		Actor:     req.Actor,
		Reason:    req.Reason,
	})
	if err != nil {
		return nil, err
	}
	bundle, err := s.trust.GetBundle(ctx)
	if err != nil {
		return nil, err
	}
	change.Key = added
	change.Bundle = bundle
	change.BundleVersion = bundle.Version
	return change, nil
}

func (s *Service) previewAdd(ctx context.Context, req AddKeyRequest, now time.Time) (*domain.CAKey, []Check, int64, error) {
	if hasPrivateKeyMaterial(req.PublicKey) {
		return nil, nil, 0, fmt.Errorf("%w: %w", domain.ErrCAKeyInvalid, ErrPrivateKeyRejected)
	}
	if err := domain.ValidateCAKeyID(req.KeyID); err != nil {
		return nil, nil, 0, err
	}
	algorithm, canonical, fingerprint, err := domain.NormalizeCAPublicKey(req.PublicKey)
	if err != nil {
		return nil, nil, 0, err
	}
	if req.Algorithm != "" && req.Algorithm != algorithm {
		return nil, nil, 0, fmt.Errorf("%w: algorithm %q does not match public key type %q",
			domain.ErrCAKeyInvalid, req.Algorithm, algorithm)
	}
	keys, err := s.repo.ListCAKeys(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	for _, existing := range keys {
		if existing.KeyID == req.KeyID {
			return nil, nil, 0, fmt.Errorf("%w: %q", domain.ErrCAKeyExists, req.KeyID)
		}
		if existing.FingerprintSHA256 == fingerprint {
			return nil, nil, 0, fmt.Errorf("%w: %q", domain.ErrCAKeyFingerprintExists, fingerprint)
		}
	}
	if len(keys) >= 16 {
		return nil, nil, 0, domain.ErrTooManyCAKeys
	}
	notBefore := req.NotBefore.UTC()
	if req.NotBefore.IsZero() {
		notBefore = now
	}
	key := &domain.CAKey{
		KeyID:             req.KeyID,
		Algorithm:         algorithm,
		PublicKey:         canonical,
		FingerprintSHA256: fingerprint,
		Status:            domain.CAKeyActive,
		NotBefore:         notBefore,
		NotAfter:          utcPtr(req.NotAfter),
		CreatedAt:         now,
	}
	bundleVersion, err := s.nextBundleVersion(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	checks := []Check{
		{Name: "no private key material", Detail: "input is an OpenSSH public key"},
		{Name: "public key parses", Detail: algorithm},
		{Name: "algorithm matches key type", Detail: algorithm},
		{Name: "key_id is unique", Detail: req.KeyID},
		{Name: "fingerprint is unique", Detail: fingerprint},
		{Name: "bundle key limit", Detail: fmt.Sprintf("%d/16 keys after add", len(keys)+1)},
		{Name: "at least one ACTIVE key", Detail: fmt.Sprintf("%d ACTIVE after add", countActive(keys)+1)},
	}
	return key, checks, bundleVersion, nil
}

// DeprecateKey validates and applies the ACTIVE -> DEPRECATED transition.
func (s *Service) DeprecateKey(ctx context.Context, req DeprecateKeyRequest) (*Change, error) {
	now := s.clock().UTC()
	key, checks, bundleVersion, err := s.previewDeprecate(ctx, req, now)
	if err != nil {
		return nil, err
	}
	change := &Change{
		Action:        "key deprecate",
		DryRun:        req.DryRun,
		Actor:         req.Actor,
		Reason:        req.Reason,
		Key:           key,
		FromStatus:    domain.CAKeyActive,
		ToStatus:      domain.CAKeyDeprecated,
		BundleVersion: bundleVersion,
		Checks:        checks,
	}
	if req.DryRun {
		return change, nil
	}
	deprecatedAt := time.Time{}
	if key.DeprecatedAt != nil {
		deprecatedAt = *key.DeprecatedAt
	}
	graceAt := time.Time{}
	if key.GracePeriodEndsAt != nil {
		graceAt = *key.GracePeriodEndsAt
	}
	updated, err := s.trust.DeprecateCAKey(ctx, domain.DeprecateCAKeyInput{
		KeyID:             req.KeyID,
		ReplacedByKeyID:   req.ReplacedByKeyID,
		DeprecatedAt:      deprecatedAt,
		GracePeriodEndsAt: graceAt,
		Actor:             req.Actor,
		Reason:            req.Reason,
	})
	if err != nil {
		return nil, err
	}
	bundle, err := s.trust.GetBundle(ctx)
	if err != nil {
		return nil, err
	}
	change.Key = updated
	change.Bundle = bundle
	change.BundleVersion = bundle.Version
	return change, nil
}

func (s *Service) previewDeprecate(ctx context.Context, req DeprecateKeyRequest, now time.Time) (*domain.CAKey, []Check, int64, error) {
	deprecatedAt := req.DeprecatedAt.UTC()
	if req.DeprecatedAt.IsZero() {
		deprecatedAt = now
	}
	if err := domain.ValidateCAKeyID(req.ReplacedByKeyID); err != nil {
		return nil, nil, 0, fmt.Errorf("%w: replaced_by_key_id is required", domain.ErrCAKeyReplacementInvalid)
	}
	if req.ReplacedByKeyID == req.KeyID {
		return nil, nil, 0, fmt.Errorf("%w: a key cannot replace itself", domain.ErrCAKeyReplacementInvalid)
	}
	keys, err := s.repo.ListCAKeys(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	key, err := findKey(keys, req.KeyID)
	if err != nil {
		return nil, nil, 0, err
	}
	if !key.CanTransitionTo(domain.CAKeyDeprecated) {
		return nil, nil, 0, fmt.Errorf("%w: %s -> DEPRECATED", domain.ErrCAKeyStateTransition, key.Status)
	}
	if countActive(keys) <= 1 {
		return nil, nil, 0, fmt.Errorf("%w: cannot deprecate the last ACTIVE key", domain.ErrCAKeyLastActive)
	}
	replacement, err := findKey(keys, req.ReplacedByKeyID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w: replacement %q: %v", domain.ErrCAKeyReplacementInvalid, req.ReplacedByKeyID, err)
	}
	if replacement.Status != domain.CAKeyActive {
		return nil, nil, 0, fmt.Errorf("%w: replacement %q is %s, want ACTIVE",
			domain.ErrCAKeyReplacementInvalid, replacement.KeyID, replacement.Status)
	}
	cfg := s.trust.Config()
	floor := deprecatedAt.Add(cfg.MaxTTL).Add(cfg.ClockSkew)
	grace := req.GracePeriodEndsAt.UTC()
	if req.GracePeriodEndsAt.IsZero() {
		grace = floor
	}
	if grace.Before(floor) {
		return nil, nil, 0, fmt.Errorf("%w: grace_period_ends_at %s is before %s",
			domain.ErrCAKeyGraceTooShort, grace.Format(time.RFC3339), floor.Format(time.RFC3339))
	}
	planned := *key
	planned.Status = domain.CAKeyDeprecated
	planned.DeprecatedAt = &deprecatedAt
	planned.GracePeriodEndsAt = &grace
	planned.ReplacedByKeyID = req.ReplacedByKeyID
	bundleVersion, err := s.nextBundleVersion(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	checks := []Check{
		{Name: "key exists", Detail: key.KeyID},
		{Name: "state transition", Detail: fmt.Sprintf("%s -> DEPRECATED", key.Status)},
		{Name: "at least one ACTIVE key", Detail: fmt.Sprintf("%d ACTIVE after deprecate", countActive(keys)-1)},
		{Name: "replacement is ACTIVE", Detail: replacement.KeyID},
		{Name: "grace floor", Detail: fmt.Sprintf("grace >= %s", floor.Format(time.RFC3339))},
	}
	return &planned, checks, bundleVersion, nil
}

// RevokeKey validates and applies the DEPRECATED|ACTIVE -> REVOKED transition.
func (s *Service) RevokeKey(ctx context.Context, req RevokeKeyRequest) (*Change, error) {
	now := s.clock().UTC()
	key, fromStatus, checks, bundleVersion, err := s.previewRevoke(ctx, req, now)
	if err != nil {
		return nil, err
	}
	change := &Change{
		Action:        "key revoke",
		DryRun:        req.DryRun,
		Actor:         req.Actor,
		Reason:        req.Reason,
		Key:           key,
		FromStatus:    fromStatus,
		ToStatus:      domain.CAKeyRevoked,
		BundleVersion: bundleVersion,
		Checks:        checks,
	}
	if req.DryRun {
		return change, nil
	}
	revokedAt := time.Time{}
	if key.RevokedAt != nil {
		revokedAt = *key.RevokedAt
	}
	updated, err := s.trust.RevokeCAKey(ctx, domain.RevokeCAKeyInput{
		KeyID:     req.KeyID,
		RevokedAt: revokedAt,
		Reason:    req.Reason,
		Actor:     req.Actor,
		Emergency: req.Emergency,
	})
	if err != nil {
		return nil, err
	}
	bundle, err := s.trust.GetBundle(ctx)
	if err != nil {
		return nil, err
	}
	change.Key = updated
	change.Bundle = bundle
	change.BundleVersion = bundle.Version
	return change, nil
}

func (s *Service) previewRevoke(ctx context.Context, req RevokeKeyRequest, now time.Time) (*domain.CAKey, domain.CAKeyStatus, []Check, int64, error) {
	if strings.TrimSpace(req.Reason) == "" {
		return nil, "", nil, 0, fmt.Errorf("%w: revocation reason is required", domain.ErrCAKeyInvalid)
	}
	revokedAt := req.RevokedAt.UTC()
	if req.RevokedAt.IsZero() {
		revokedAt = now
	}
	keys, err := s.repo.ListCAKeys(ctx)
	if err != nil {
		return nil, "", nil, 0, err
	}
	key, err := findKey(keys, req.KeyID)
	if err != nil {
		return nil, "", nil, 0, err
	}
	if !key.CanTransitionTo(domain.CAKeyRevoked) {
		return nil, "", nil, 0, fmt.Errorf("%w: %s -> REVOKED", domain.ErrCAKeyStateTransition, key.Status)
	}
	fromStatus := key.Status
	activeAfter := countActive(keys)
	if key.Status == domain.CAKeyActive {
		activeAfter--
		if activeAfter <= 0 {
			return nil, "", nil, 0, fmt.Errorf("%w: cannot revoke the last ACTIVE key", domain.ErrCAKeyLastActive)
		}
	}
	if key.Status == domain.CAKeyDeprecated && !req.Emergency {
		if key.GracePeriodEndsAt == nil {
			return nil, "", nil, 0, fmt.Errorf("%w: DEPRECATED key has no grace_period_ends_at", domain.ErrCAKeyGraceActive)
		}
		if now.Before(*key.GracePeriodEndsAt) {
			return nil, "", nil, 0, fmt.Errorf("%w: grace_period_ends_at %s", domain.ErrCAKeyGraceActive,
				key.GracePeriodEndsAt.UTC().Format(time.RFC3339))
		}
	}
	planned := *key
	planned.Status = domain.CAKeyRevoked
	planned.RevokedAt = &revokedAt
	planned.RevocationReason = req.Reason
	bundleVersion, err := s.nextBundleVersion(ctx)
	if err != nil {
		return nil, "", nil, 0, err
	}
	graceCheck := Check{Name: "grace period elapsed", Detail: "not applicable to an ACTIVE key"}
	if key.Status == domain.CAKeyDeprecated {
		if req.Emergency {
			graceCheck.Detail = "explicit emergency override"
		} else {
			graceCheck.Detail = fmt.Sprintf("now >= %s", key.GracePeriodEndsAt.UTC().Format(time.RFC3339))
		}
	}
	checks := []Check{
		{Name: "key exists", Detail: key.KeyID},
		{Name: "state transition", Detail: fmt.Sprintf("%s -> REVOKED", key.Status)},
		{Name: "revocation reason present", Detail: req.Reason},
		{Name: "at least one ACTIVE key", Detail: fmt.Sprintf("%d ACTIVE after revoke", activeAfter)},
		graceCheck,
	}
	return &planned, fromStatus, checks, bundleVersion, nil
}

// GenerateBundle forces a new bundle version or plans one in dry-run mode.
func (s *Service) GenerateBundle(ctx context.Context, req GenerateBundleRequest) (*Change, error) {
	keys, err := s.repo.ListCAKeys(ctx)
	if err != nil {
		return nil, err
	}
	if countActive(keys) == 0 {
		return nil, domain.ErrNoActiveCAKey
	}
	if len(keys) > 16 {
		return nil, domain.ErrTooManyCAKeys
	}
	version, err := s.nextBundleVersion(ctx)
	if err != nil {
		return nil, err
	}
	change := &Change{
		Action:        "bundle generate",
		DryRun:        req.DryRun,
		Actor:         req.Actor,
		Reason:        req.Reason,
		BundleVersion: version,
		Checks: []Check{
			{Name: "at least one ACTIVE key", Detail: fmt.Sprintf("%d ACTIVE", countActive(keys))},
			{Name: "bundle key limit", Detail: fmt.Sprintf("%d/16 keys", len(keys))},
		},
	}
	if req.DryRun {
		return change, nil
	}
	bundle, err := s.trust.GenerateBundle(ctx, req.Actor, req.Reason)
	if err != nil {
		return nil, err
	}
	change.Bundle = bundle
	change.BundleVersion = bundle.Version
	return change, nil
}

// GenerateKRL materializes pending revocations or plans the next version.
func (s *Service) GenerateKRL(ctx context.Context, req GenerateKRLRequest) (*Change, error) {
	pending, err := s.repo.ListPendingRevocations(ctx, 1_000_000)
	if err != nil {
		return nil, err
	}
	latest, err := s.repo.GetLatestKRLVersion(ctx)
	haveKRL := err == nil
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	plannedVersion := int64(1)
	if haveKRL {
		plannedVersion = latest.Version
	}
	if len(pending) > 0 || !haveKRL {
		plannedVersion = latestVersion(haveKRL, latest) + 1
	}
	keys, err := s.repo.ListCAKeys(ctx)
	if err != nil {
		return nil, err
	}
	checks, err := krlChecks(pending, keys)
	if err != nil {
		return nil, err
	}
	change := &Change{
		Action:             "krl generate",
		DryRun:             req.DryRun,
		Actor:              req.Actor,
		Reason:             req.Reason,
		KRLVersion:         plannedVersion,
		PendingRevocations: len(pending),
		Checks:             checks,
	}
	if req.DryRun {
		return change, nil
	}
	krl, err := s.trust.GenerateKRL(ctx, req.Actor, req.Reason)
	if err != nil {
		return nil, err
	}
	bundle, err := s.trust.GetBundle(ctx)
	if err != nil {
		return nil, err
	}
	change.KRL = krl
	change.KRLVersion = krl.Version
	change.Bundle = bundle
	change.BundleVersion = bundle.Version
	return change, nil
}

func latestVersion(have bool, krl *domain.KRLVersion) int64 {
	if !have || krl == nil {
		return 0
	}
	return krl.Version
}

func krlChecks(pending []domain.PendingRevocation, keys []*domain.CAKey) ([]Check, error) {
	known := make(map[string]bool, len(keys))
	for _, key := range keys {
		known[key.KeyID] = true
	}
	for _, revocation := range pending {
		if !known[revocation.CAKeyID] {
			return nil, fmt.Errorf("%w: unknown CA key %q", domain.ErrKRLInvalidRevocation, revocation.CAKeyID)
		}
		if _, err := parseSerial(revocation.Serial); err != nil {
			return nil, fmt.Errorf("%w: serial %q for %s: %v",
				domain.ErrKRLInvalidRevocation, revocation.Serial, revocation.CAKeyID, err)
		}
	}
	return []Check{
		{Name: "pending revocations are assignable", Detail: fmt.Sprintf("%d pending", len(pending))},
		{Name: "revocations reference known CA keys", Detail: fmt.Sprintf("%d CA keys", len(keys))},
	}, nil
}

// ExportBundle returns the current bundle and atomically writes its payload to
// path when path is not empty.
func (s *Service) ExportBundle(ctx context.Context, path string) (*domain.Bundle, error) {
	bundle, err := s.trust.GetBundle(ctx)
	if err != nil {
		return nil, err
	}
	if path != "" {
		if err := WriteFileAtomic(path, bundle.Payload, 0o644); err != nil {
			return nil, err
		}
	}
	return bundle, nil
}

// ExportKRL returns the current KRL and atomically writes the binary to path
// when path is not empty.
func (s *Service) ExportKRL(ctx context.Context, path string) (*domain.KRLVersion, error) {
	krl, err := s.trust.GetKRL(ctx)
	if err != nil {
		return nil, err
	}
	if path != "" {
		if err := WriteFileAtomic(path, krl.KRL, 0o600); err != nil {
			return nil, err
		}
	}
	return krl, nil
}

// WriteFileAtomic writes data to a temporary file in the destination directory,
// fsyncs it, and renames it over path so a failed export never leaves a
// truncated bundle or KRL behind.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ca-admin-*")
	if err != nil {
		return fmt.Errorf("create temporary export file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set export file mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write export file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync export file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close export file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install export file: %w", err)
	}
	return nil
}

func hasPrivateKeyMaterial(input string) bool {
	trimmed := strings.TrimSpace(input)
	if !strings.HasPrefix(trimmed, "-----BEGIN ") {
		return false
	}
	return strings.Contains(trimmed, "PRIVATE KEY")
}

func findKey(keys []*domain.CAKey, keyID string) (*domain.CAKey, error) {
	for _, key := range keys {
		if key.KeyID == keyID {
			return key, nil
		}
	}
	return nil, fmt.Errorf("%w: %q", domain.ErrCAKeyNotFound, keyID)
}

func countActive(keys []*domain.CAKey) int {
	count := 0
	for _, key := range keys {
		if key.Status == domain.CAKeyActive {
			count++
		}
	}
	return count
}

func (s *Service) nextBundleVersion(ctx context.Context) (int64, error) {
	bundle, err := s.repo.GetLatestBundle(ctx)
	if err == nil {
		return bundle.Version + 1, nil
	}
	if errors.Is(err, domain.ErrNotFound) {
		return 1, nil
	}
	return 0, err
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

func parseSerial(serial string) (uint64, error) {
	return strconv.ParseUint(serial, 10, 64)
}
