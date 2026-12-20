package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	contract "sshca.local/contract"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/ttl"
)

// CAKeyStatus is the internal lifecycle state of a CA signing key. It mirrors
// the frozen contract's CAKeyStatus enum but stays a domain type so the trust
// service does not depend on HTTP DTOs for validation.
type CAKeyStatus string

const (
	CAKeyActive     CAKeyStatus = "ACTIVE"
	CAKeyDeprecated CAKeyStatus = "DEPRECATED"
	CAKeyRevoked    CAKeyStatus = "REVOKED"
)

// Valid reports whether the status is one of the frozen contract values.
func (s CAKeyStatus) Valid() bool {
	switch s {
	case CAKeyActive, CAKeyDeprecated, CAKeyRevoked:
		return true
	default:
		return false
	}
}

// CAKey is one trusted CA public key and its lifecycle metadata. Private keys
// never enter this table; only the public half needed by clients is stored.
type CAKey struct {
	KeyID             string
	Algorithm         string
	PublicKey         string
	FingerprintSHA256 string
	Status            CAKeyStatus
	NotBefore         time.Time
	NotAfter          *time.Time
	GracePeriodEndsAt *time.Time
	DeprecatedAt      *time.Time
	RevokedAt         *time.Time
	RevocationReason  string
	ReplacedByKeyID   string
	CreatedAt         time.Time
}

// CanTransitionTo enforces the monotonic CA key lifecycle:
// ACTIVE -> DEPRECATED|REVOKED, DEPRECATED -> REVOKED, REVOKED -> terminal.
func (k *CAKey) CanTransitionTo(next CAKeyStatus) bool {
	switch k.Status {
	case CAKeyActive:
		return next == CAKeyDeprecated || next == CAKeyRevoked
	case CAKeyDeprecated:
		return next == CAKeyRevoked
	default:
		return false
	}
}

// TrustEventKind is the internal trust-management audit category. These rows
// are deliberately not contract AuditEvents: the frozen AuditEvent entity is
// bound to a RequestID and has no trust lifecycle event types.
type TrustEventKind string

const (
	TrustEventCAKeyAdded      TrustEventKind = "CA_KEY_ADDED"
	TrustEventCAKeyDeprecated TrustEventKind = "CA_KEY_DEPRECATED"
	TrustEventCAKeyRevoked    TrustEventKind = "CA_KEY_REVOKED"
	TrustEventBundleGenerated TrustEventKind = "BUNDLE_GENERATED"
	TrustEventKRLGenerated    TrustEventKind = "KRL_GENERATED"
)

// TrustEvent is one internal CA trust audit record.
type TrustEvent struct {
	EventID   string
	Kind      TrustEventKind
	Version   int64
	KeyID     string
	Actor     string
	Reason    string
	Details   map[string]any
	CreatedAt time.Time
}

// Bundle is a persisted, immutable CA public-key bundle version. Payload is the
// exact JSON served to clients; ETag is `"bundle-<version>"`.
type Bundle struct {
	Version     int64
	GeneratedAt time.Time
	ETag        string
	Payload     []byte
}

// KRLVersion is a persisted immutable OpenSSH KRL. KRL is the exact binary
// served to clients; ETag is `"krl-<version>"`.
type KRLVersion struct {
	Version     int64
	GeneratedAt time.Time
	ETag        string
	KRL         []byte
}

// TrustConfig holds the knobs that bound CA-key lifecycle and bundle/KRL
// metadata. RefreshAfterSeconds is the client refresh hint; MaxTTL and
// ClockSkew enforce the DEPRECATED grace floor.
type TrustConfig struct {
	MaxTTL              time.Duration
	ClockSkew           time.Duration
	RefreshAfterSeconds int
	BundleSchemaVersion string
}

// DefaultTrustConfig returns the v1 trust defaults: 5-minute/capped TTLs follow
// the request service, 30-second skew, and a 300-second client refresh hint.
func DefaultTrustConfig() TrustConfig {
	return TrustConfig{
		MaxTTL:              ttl.StandardMax,
		ClockSkew:           30 * time.Second,
		RefreshAfterSeconds: 300,
		BundleSchemaVersion: "1.0",
	}
}

func (c TrustConfig) normalize() TrustConfig {
	d := DefaultTrustConfig()
	c.MaxTTL = positiveDuration(c.MaxTTL, d.MaxTTL)
	c.ClockSkew = nonNegativeDuration(c.ClockSkew, d.ClockSkew)
	if c.RefreshAfterSeconds < 30 || c.RefreshAfterSeconds > 3600 {
		c.RefreshAfterSeconds = d.RefreshAfterSeconds
	}
	if c.BundleSchemaVersion == "" {
		c.BundleSchemaVersion = d.BundleSchemaVersion
	}
	return c
}

// TrustService owns CA key lifecycle, monotonic bundles and OpenSSH KRL
// generation. It is intentionally separate from the certificate request service
// so trust operations can hold their own advisory lock and transaction.
type TrustService struct {
	repo  Repository
	cfg   TrustConfig
	clock func() time.Time
	newID func() (string, error)
}

// NewTrustService wires the trust service.
func NewTrustService(repo Repository, cfg TrustConfig) *TrustService {
	return &TrustService{
		repo:  repo,
		cfg:   cfg.normalize(),
		clock: time.Now,
		newID: NewUUIDv4,
	}
}

// WithClock overrides the clock (tests).
func (s *TrustService) WithClock(clock func() time.Time) *TrustService {
	s.clock = clock
	return s
}

// WithIDGenerator overrides event ID generation (tests).
func (s *TrustService) WithIDGenerator(fn func() (string, error)) *TrustService {
	s.newID = fn
	return s
}

// Now returns the trust service clock in UTC. Management dry-run planning uses
// it so predicted lifecycle timestamps match the write path as closely as
// possible.
func (s *TrustService) Now() time.Time { return s.clock().UTC() }

// Config returns the normalized trust configuration.
func (s *TrustService) Config() TrustConfig { return s.cfg }

// AddCAKeyInput is the public-key-only CA key registration input.
type AddCAKeyInput struct {
	KeyID     string
	Algorithm string
	PublicKey string
	NotBefore time.Time
	NotAfter  *time.Time
	Actor     string
	Reason    string
}

// DeprecateCAKeyInput marks a key as verification-only until the grace floor.
type DeprecateCAKeyInput struct {
	KeyID             string
	ReplacedByKeyID   string
	DeprecatedAt      time.Time
	GracePeriodEndsAt time.Time
	Actor             string
	Reason            string
}

// RevokeCAKeyInput removes a key from the trust bundle immediately. Emergency
// is the explicit contract override that allows revoking a DEPRECATED key
// before its grace_period_ends_at; otherwise premature contraction fails closed.
type RevokeCAKeyInput struct {
	KeyID     string
	RevokedAt time.Time
	Reason    string
	Actor     string
	Emergency bool
}

const trustEventDetailsMaxBytes = 8 << 10

var (
	trustKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	trustAlgorithms   = map[string]bool{
		ssh.KeyAlgoED25519:   true,
		ssh.KeyAlgoECDSA256:  true,
		ssh.KeyAlgoSKED25519: true,
	}
)

// ValidateCAKeyID reports whether keyID is a legal CA key identifier. It is
// exported so the management CLI can run the same check in dry-run mode without
// writing to the repository.
func ValidateCAKeyID(keyID string) error {
	if !trustKeyIDPattern.MatchString(keyID) {
		return fmt.Errorf("%w: key_id must be 1-128 characters of [A-Za-z0-9._:-]", ErrCAKeyInvalid)
	}
	return nil
}

// ResolveCAKeyGracePeriod applies the DEPRECATED grace floor
// deprecated_at + max TTL + clock skew and validates an explicit grace end.
// Both TrustService and the admin dry-run planner call this so their grace
// gate cannot drift.
func ResolveCAKeyGracePeriod(cfg TrustConfig, deprecatedAt, requestedGrace time.Time) (time.Time, error) {
	cfg = cfg.normalize()
	deprecatedAt = deprecatedAt.UTC()
	floor := deprecatedAt.Add(cfg.MaxTTL).Add(cfg.ClockSkew)
	grace := requestedGrace.UTC()
	if requestedGrace.IsZero() {
		grace = floor
	}
	if grace.Before(floor) {
		return time.Time{}, fmt.Errorf("%w: grace_period_ends_at %s is before %s",
			ErrCAKeyGraceTooShort, grace.Format(time.RFC3339), floor.Format(time.RFC3339))
	}
	return grace, nil
}

// ValidateCAKeyRevocation enforces the CA-key revocation invariants shared by
// TrustService and the admin dry-run planner: valid transition, at least one
// remaining ACTIVE key, and the DEPRECATED grace gate unless emergency is set.
func ValidateCAKeyRevocation(key *CAKey, keys []*CAKey, now time.Time, emergency bool) error {
	if !key.CanTransitionTo(CAKeyRevoked) {
		return fmt.Errorf("%w: %s -> REVOKED", ErrCAKeyStateTransition, key.Status)
	}
	if key.Status == CAKeyActive && countActive(keys) <= 1 {
		return fmt.Errorf("%w: cannot revoke the last ACTIVE key", ErrCAKeyLastActive)
	}
	if key.Status == CAKeyDeprecated && !emergency {
		if key.GracePeriodEndsAt == nil {
			return fmt.Errorf("%w: DEPRECATED key has no grace_period_ends_at", ErrCAKeyGraceActive)
		}
		if now.Before(*key.GracePeriodEndsAt) {
			return fmt.Errorf("%w: grace_period_ends_at %s", ErrCAKeyGraceActive,
				key.GracePeriodEndsAt.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// NormalizeCAPublicKey validates the public half of a CA key and returns the
// inferred OpenSSH algorithm, the canonical authorized-key line and its SHA256
// fingerprint. It rejects private key material: callers pass an OpenSSH public
// key line, never a private key file. Exported for the management CLI's
// dry-run planner.
func NormalizeCAPublicKey(line string) (algorithm, canonical, fingerprint string, err error) {
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 4096 || strings.ContainsAny(line, "\r\n") {
		return "", "", "", fmt.Errorf("%w: public_key must be a single-line OpenSSH public key of at most 4096 bytes", ErrCAKeyInvalid)
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrCAKeyInvalid, err)
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return "", "", "", fmt.Errorf("%w: public_key must contain exactly one OpenSSH public key", ErrCAKeyInvalid)
	}
	algorithm = pub.Type()
	if !trustAlgorithms[algorithm] {
		return "", "", "", fmt.Errorf("%w: unsupported CA algorithm %q", ErrCAKeyInvalid, algorithm)
	}
	canonical = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	fingerprint = ssh.FingerprintSHA256(pub)
	return algorithm, canonical, fingerprint, nil
}

// AddCAKey validates and stores a public CA key, then regenerates the bundle so
// clients can discover it. The key and bundle/trust audit commit atomically.
func (s *TrustService) AddCAKey(ctx context.Context, in AddCAKeyInput) (*CAKey, error) {
	if err := ValidateCAKeyID(in.KeyID); err != nil {
		return nil, err
	}
	algorithm, canonical, fingerprint, err := NormalizeCAPublicKey(in.PublicKey)
	if err != nil {
		return nil, err
	}
	if in.Algorithm != "" && in.Algorithm != algorithm {
		return nil, fmt.Errorf("%w: algorithm %q does not match public key type %q", ErrCAKeyInvalid, in.Algorithm, algorithm)
	}
	now := s.clock().UTC()
	notBefore := in.NotBefore.UTC()
	if in.NotBefore.IsZero() {
		notBefore = now
	}
	key := &CAKey{
		KeyID:             in.KeyID,
		Algorithm:         algorithm,
		PublicKey:         canonical,
		FingerprintSHA256: fingerprint,
		Status:            CAKeyActive,
		NotBefore:         notBefore,
		NotAfter:          utcPtr(in.NotAfter),
		CreatedAt:         now,
	}

	err = s.repo.WithTx(ctx, func(repo Repository) error {
		if err := repo.LockTrust(ctx); err != nil {
			return err
		}
		keys, err := repo.ListCAKeys(ctx)
		if err != nil {
			return err
		}
		if len(keys) >= 16 {
			return ErrTooManyCAKeys
		}
		if err := repo.CreateCAKey(ctx, key); err != nil {
			return err
		}
		bundle, err := s.generateBundle(ctx, repo, now, in.Actor, "CA key added")
		if err != nil {
			return err
		}
		return s.appendTrustEvent(ctx, repo, TrustEventCAKeyAdded, bundle.Version, key.KeyID, in.Actor, in.Reason, map[string]any{
			"algorithm":          key.Algorithm,
			"fingerprint_sha256": key.FingerprintSHA256,
		})
	})
	if err != nil {
		return nil, err
	}
	return key, nil
}

// DeprecateCAKey marks an ACTIVE key DEPRECATED. It refuses to deprecate the
// last ACTIVE key and enforces the grace floor deprecated_at + max TTL + skew.
func (s *TrustService) DeprecateCAKey(ctx context.Context, in DeprecateCAKeyInput) (*CAKey, error) {
	now := s.clock().UTC()
	deprecatedAt := in.DeprecatedAt.UTC()
	if in.DeprecatedAt.IsZero() {
		deprecatedAt = now
	}
	if !trustKeyIDPattern.MatchString(in.ReplacedByKeyID) {
		return nil, fmt.Errorf("%w: replaced_by_key_id is required", ErrCAKeyReplacementInvalid)
	}
	if in.ReplacedByKeyID == in.KeyID {
		return nil, fmt.Errorf("%w: a key cannot replace itself", ErrCAKeyReplacementInvalid)
	}

	var updated *CAKey
	err := s.repo.WithTx(ctx, func(repo Repository) error {
		if err := repo.LockTrust(ctx); err != nil {
			return err
		}
		keys, err := repo.ListCAKeys(ctx)
		if err != nil {
			return err
		}
		key, err := findCAKey(keys, in.KeyID)
		if err != nil {
			return err
		}
		if !key.CanTransitionTo(CAKeyDeprecated) {
			return fmt.Errorf("%w: %s -> DEPRECATED", ErrCAKeyStateTransition, key.Status)
		}
		if countActive(keys) <= 1 {
			return fmt.Errorf("%w: cannot deprecate the last ACTIVE key", ErrCAKeyLastActive)
		}
		replacement, err := findCAKey(keys, in.ReplacedByKeyID)
		if err != nil {
			return fmt.Errorf("%w: replacement %q: %v", ErrCAKeyReplacementInvalid, in.ReplacedByKeyID, err)
		}
		if replacement.Status != CAKeyActive {
			return fmt.Errorf("%w: replacement %q is %s, want ACTIVE", ErrCAKeyReplacementInvalid, replacement.KeyID, replacement.Status)
		}
		grace, err := ResolveCAKeyGracePeriod(s.cfg, deprecatedAt, in.GracePeriodEndsAt)
		if err != nil {
			return err
		}
		key.Status = CAKeyDeprecated
		key.DeprecatedAt = &deprecatedAt
		key.GracePeriodEndsAt = &grace
		key.ReplacedByKeyID = in.ReplacedByKeyID
		if err := repo.UpdateCAKey(ctx, key); err != nil {
			return err
		}
		bundle, err := s.generateBundle(ctx, repo, now, in.Actor, "CA key deprecated")
		if err != nil {
			return err
		}
		if err := s.appendTrustEvent(ctx, repo, TrustEventCAKeyDeprecated, bundle.Version, key.KeyID, in.Actor, in.Reason, map[string]any{
			"deprecated_at":        key.DeprecatedAt,
			"grace_period_ends_at": key.GracePeriodEndsAt,
			"replaced_by_key_id":   key.ReplacedByKeyID,
		}); err != nil {
			return err
		}
		updated = key
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// RevokeCAKey removes an ACTIVE or DEPRECATED key from trust. It refuses to
// revoke the last ACTIVE key so a bundle can never end up with no usable key,
// and refuses to contract a DEPRECATED key before grace_period_ends_at unless
// the caller explicitly requests an emergency revocation.
func (s *TrustService) RevokeCAKey(ctx context.Context, in RevokeCAKeyInput) (*CAKey, error) {
	if strings.TrimSpace(in.Reason) == "" {
		return nil, fmt.Errorf("%w: revocation reason is required", ErrCAKeyInvalid)
	}
	now := s.clock().UTC()
	revokedAt := in.RevokedAt.UTC()
	if in.RevokedAt.IsZero() {
		revokedAt = now
	}
	var updated *CAKey
	err := s.repo.WithTx(ctx, func(repo Repository) error {
		if err := repo.LockTrust(ctx); err != nil {
			return err
		}
		keys, err := repo.ListCAKeys(ctx)
		if err != nil {
			return err
		}
		key, err := findCAKey(keys, in.KeyID)
		if err != nil {
			return err
		}
		if err := ValidateCAKeyRevocation(key, keys, now, in.Emergency); err != nil {
			return err
		}
		// Record only an emergency override that actually bypassed an active
		// DEPRECATED grace period; a flag passed for an ACTIVE key is not an
		// emergency revocation.
		emergencyOverride := in.Emergency && key.Status == CAKeyDeprecated &&
			(key.GracePeriodEndsAt == nil || now.Before(*key.GracePeriodEndsAt))
		key.Status = CAKeyRevoked
		key.RevokedAt = &revokedAt
		key.RevocationReason = in.Reason
		if err := repo.UpdateCAKey(ctx, key); err != nil {
			return err
		}
		bundle, err := s.generateBundle(ctx, repo, now, in.Actor, "CA key revoked")
		if err != nil {
			return err
		}
		if err := s.appendTrustEvent(ctx, repo, TrustEventCAKeyRevoked, bundle.Version, key.KeyID, in.Actor, in.Reason, map[string]any{
			"emergency": emergencyOverride,
		}); err != nil {
			return err
		}
		updated = key
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// ListCAKeys returns all known CA keys ordered by key id.
func (s *TrustService) ListCAKeys(ctx context.Context) ([]*CAKey, error) {
	return s.repo.ListCAKeys(ctx)
}

// ListTrustEvents returns the most recent internal trust audit events.
func (s *TrustService) ListTrustEvents(ctx context.Context, limit int) ([]TrustEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.repo.ListTrustEvents(ctx, limit)
}

// GenerateBundle forces a new immutable bundle version. GET never regenerates
// an existing bundle, so the management CLI uses this explicit mutation when an
// operator asks for a fresh bundle. CA key and bundle/trust audit rows commit
// atomically under the trust advisory lock.
func (s *TrustService) GenerateBundle(ctx context.Context, actor, reason string) (*Bundle, error) {
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	if strings.TrimSpace(reason) == "" {
		reason = "bundle generated"
	}
	var out *Bundle
	err := s.repo.WithTx(ctx, func(repo Repository) error {
		if err := repo.LockTrust(ctx); err != nil {
			return err
		}
		bundle, err := s.generateBundle(ctx, repo, s.clock().UTC(), actor, reason)
		if err != nil {
			return err
		}
		out = bundle
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetBundle returns the current bundle. If no bundle exists yet it is created
// lazily; an already-current bundle is never regenerated by a GET.
func (s *TrustService) GetBundle(ctx context.Context) (*Bundle, error) {
	bundle, err := s.repo.GetLatestBundle(ctx)
	if err == nil {
		return bundle, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	var created *Bundle
	err = s.repo.WithTx(ctx, func(repo Repository) error {
		if err := repo.LockTrust(ctx); err != nil {
			return err
		}
		// Another request may have generated it while we waited for the lock.
		if existing, err := repo.GetLatestBundle(ctx); err == nil {
			created = existing
			return nil
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		var err error
		created, err = s.generateBundle(ctx, repo, s.clock().UTC(), "system", "initial bundle")
		return err
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func (s *TrustService) generateBundle(ctx context.Context, repo Repository, now time.Time, actor, reason string) (*Bundle, error) {
	krl, err := s.ensureKRL(ctx, repo, now, actor, reason)
	if err != nil {
		return nil, err
	}
	keys, err := repo.ListCAKeys(ctx)
	if err != nil {
		return nil, err
	}
	if countActive(keys) == 0 {
		return nil, ErrNoActiveCAKey
	}
	if len(keys) > 16 {
		return nil, ErrTooManyCAKeys
	}
	version, err := repo.NextBundleVersion(ctx)
	if err != nil {
		return nil, err
	}
	payload, err := buildBundlePayload(version, now, keys, krl, s.cfg)
	if err != nil {
		return nil, err
	}
	bundle := &Bundle{
		Version:     version,
		GeneratedAt: now,
		ETag:        fmt.Sprintf("\"bundle-%d\"", version),
		Payload:     payload,
	}
	if err := repo.CreateBundle(ctx, bundle); err != nil {
		return nil, err
	}
	if err := s.appendTrustEvent(ctx, repo, TrustEventBundleGenerated, version, "", actor, reason, nil); err != nil {
		return nil, err
	}
	return bundle, nil
}

// GenerateKRL materializes a cumulative OpenSSH KRL with the CLI's actor and
// reason recorded in the internal trust audit. It behaves like GetKRL: a new
// version is allocated only when unassigned pending revocations exist.
func (s *TrustService) GenerateKRL(ctx context.Context, actor, reason string) (*KRLVersion, error) {
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	if strings.TrimSpace(reason) == "" {
		reason = "KRL generated"
	}
	return s.getKRL(ctx, actor, reason)
}

// GetKRL returns the current OpenSSH KRL. If unassigned revocations exist it
// allocates the next KRL version, stamps every pending row in the same
// transaction, and rebuilds the cumulative KRL. With no pending rows it returns
// the latest persisted KRL without bumping the version.
func (s *TrustService) GetKRL(ctx context.Context) (*KRLVersion, error) {
	return s.getKRL(ctx, "system", "pending revocations assigned")
}

func (s *TrustService) getKRL(ctx context.Context, actor, reason string) (*KRLVersion, error) {
	now := s.clock().UTC()
	// Fast path for the steady state (a persisted KRL and no unassigned
	// revocations): both reads are immutable observations, so GET does not
	// need a transaction or the trust advisory lock. Read pending revocations
	// before the latest version: a revocation and its KRL rebuild commit
	// atomically (clearing pending), so observing no pending first and then the
	// latest version cannot miss a committed rebuild. If a pending row is
	// observed, enter the locked rebuild path.
	pending, pendingErr := s.repo.ListPendingRevocations(ctx, 1)
	if pendingErr != nil {
		return nil, pendingErr
	}
	if len(pending) == 0 {
		latest, getErr := s.repo.GetLatestKRLVersion(ctx)
		if getErr == nil {
			return latest, nil
		}
		if !errors.Is(getErr, ErrNotFound) {
			return nil, getErr
		}
	}
	var out *KRLVersion
	err := s.repo.WithTx(ctx, func(repo Repository) error {
		if err := repo.LockTrust(ctx); err != nil {
			return err
		}
		latest, latestErr := repo.GetLatestKRLVersion(ctx)
		if latestErr != nil && !errors.Is(latestErr, ErrNotFound) {
			return latestErr
		}
		pending, err := repo.ListPendingRevocations(ctx, 1)
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			if latestErr == nil {
				out = latest
				return nil
			}
			empty, err := s.ensureKRL(ctx, repo, now, actor, "initial KRL")
			if err != nil {
				return err
			}
			// If a bundle already exists it must pick up the newly created KRL.
			if _, err := repo.GetLatestBundle(ctx); err == nil {
				if _, err := s.generateBundle(ctx, repo, now, actor, "initial KRL"); err != nil {
					return err
				}
			} else if !errors.Is(err, ErrNotFound) {
				return err
			}
			out = empty
			return nil
		}

		version, err := repo.NextKRLVersion(ctx)
		if err != nil {
			return err
		}
		if _, err := repo.AssignPendingRevocations(ctx, version); err != nil {
			return err
		}
		revocations, err := repo.ListRevocationsUpTo(ctx, version)
		if err != nil {
			return err
		}
		keys, err := repo.ListCAKeys(ctx)
		if err != nil {
			return err
		}
		data, err := buildKRLData(version, now, revocations, keys)
		if err != nil {
			return err
		}
		out = &KRLVersion{
			Version:     version,
			GeneratedAt: now,
			ETag:        fmt.Sprintf("\"krl-%d\"", version),
			KRL:         data,
		}
		if err := repo.CreateKRLVersion(ctx, out); err != nil {
			return err
		}
		if err := s.appendTrustEvent(ctx, repo, TrustEventKRLGenerated, version, "", actor, reason, map[string]any{
			"revocations": len(revocations),
		}); err != nil {
			return err
		}
		// The bundle carries the current KRL version, so a new KRL bumps it.
		_, err = s.generateBundle(ctx, repo, now, actor, "KRL generated")
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func buildKRLData(version int64, now time.Time, revocations []PendingRevocation, keys []*CAKey) ([]byte, error) {
	serialsByKey := make(map[string][]uint64)
	for _, revocation := range revocations {
		serial, err := strconv.ParseUint(revocation.Serial, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: serial %q for %s: %v", ErrKRLInvalidRevocation, revocation.Serial, revocation.CAKeyID, err)
		}
		serialsByKey[revocation.CAKeyID] = append(serialsByKey[revocation.CAKeyID], serial)
	}
	sections := make([]KRLCAKey, 0, len(serialsByKey))
	for _, key := range keys {
		serials, ok := serialsByKey[key.KeyID]
		if !ok {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("%w: CA key %s public key: %v", ErrKRLInvalidRevocation, key.KeyID, err)
		}
		sections = append(sections, KRLCAKey{PublicKey: pub, Serials: serials})
		delete(serialsByKey, key.KeyID)
	}
	if len(serialsByKey) != 0 {
		for keyID := range serialsByKey {
			return nil, fmt.Errorf("%w: unknown CA key %q", ErrKRLInvalidRevocation, keyID)
		}
	}
	return EncodeKRL(version, now, "sshca trust KRL", sections)
}

func (s *TrustService) ensureKRL(ctx context.Context, repo Repository, now time.Time, actor, reason string) (*KRLVersion, error) {
	krl, err := repo.GetLatestKRLVersion(ctx)
	if err == nil {
		return krl, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	version, err := repo.NextKRLVersion(ctx)
	if err != nil {
		return nil, err
	}
	data, err := EncodeKRL(version, now, "sshca trust KRL", nil)
	if err != nil {
		return nil, err
	}
	krl = &KRLVersion{
		Version:     version,
		GeneratedAt: now,
		ETag:        fmt.Sprintf("\"krl-%d\"", version),
		KRL:         data,
	}
	if err := repo.CreateKRLVersion(ctx, krl); err != nil {
		return nil, err
	}
	if err := s.appendTrustEvent(ctx, repo, TrustEventKRLGenerated, version, "", actor, reason, map[string]any{"revocations": 0}); err != nil {
		return nil, err
	}
	return krl, nil
}

func buildBundlePayload(version int64, now time.Time, keys []*CAKey, krl *KRLVersion, cfg TrustConfig) ([]byte, error) {
	ordered := append([]*CAKey(nil), keys...)
	slices.SortFunc(ordered, func(a, b *CAKey) int { return strings.Compare(a.KeyID, b.KeyID) })
	out := contract.CAPublicKeyBundle{
		SchemaVersion:       cfg.BundleSchemaVersion,
		BundleVersion:       int(version),
		GeneratedAt:         now.UTC(),
		RefreshAfterSeconds: cfg.RefreshAfterSeconds,
		Keys:                make([]contract.CAPublicKey, 0, len(ordered)),
	}
	for _, key := range ordered {
		out.Keys = append(out.Keys, contract.CAPublicKey{
			KeyID:             key.KeyID,
			Algorithm:         key.Algorithm,
			PublicKey:         key.PublicKey,
			FingerprintSHA256: key.FingerprintSHA256,
			Status:            contract.CAKeyStatus(key.Status),
			NotBefore:         key.NotBefore.UTC(),
			NotAfter:          utcPtr(key.NotAfter),
			GracePeriodEndsAt: utcPtr(key.GracePeriodEndsAt),
			DeprecatedAt:      utcPtr(key.DeprecatedAt),
			RevokedAt:         utcPtr(key.RevokedAt),
			RevocationReason:  key.RevocationReason,
			ReplacedByKeyID:   key.ReplacedByKeyID,
		})
	}
	if krl != nil {
		out.Revocation = &contract.RevocationInfo{
			KRLAvailable:           true,
			KRLURL:                 "/v1/revocations/krl",
			KRLVersion:             int(krl.Version),
			KRLGeneratedAt:         krl.GeneratedAt.UTC(),
			KRLRefreshAfterSeconds: cfg.RefreshAfterSeconds,
		}
	}
	return json.Marshal(out)
}

func (s *TrustService) appendTrustEvent(ctx context.Context, repo Repository, kind TrustEventKind, version int64, keyID, actor, reason string, details map[string]any) error {
	id, err := s.newID()
	if err != nil {
		return err
	}
	if details == nil {
		details = map[string]any{}
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	if len(encoded) > trustEventDetailsMaxBytes {
		return fmt.Errorf("%w: trust event details are too large", ErrCAKeyInvalid)
	}
	return repo.CreateTrustEvent(ctx, &TrustEvent{
		EventID:   id,
		Kind:      kind,
		Version:   version,
		KeyID:     keyID,
		Actor:     actor,
		Reason:    reason,
		Details:   details,
		CreatedAt: s.clock().UTC(),
	})
}

func findCAKey(keys []*CAKey, keyID string) (*CAKey, error) {
	for _, key := range keys {
		if key.KeyID == keyID {
			return key, nil
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrCAKeyNotFound, keyID)
}

func countActive(keys []*CAKey) int {
	count := 0
	for _, key := range keys {
		if key.Status == CAKeyActive {
			count++
		}
	}
	return count
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}
