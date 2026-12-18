// Package trustguard enforces the CA signing-key lifecycle boundary at the
// signer edge: a configured signing key must be registered ACTIVE in ca_keys
// with matching public key material. Issuance holds the same trust advisory
// lock used by domain.TrustService across the check and the sign call, so a
// concurrent CA-key deprecation/revocation cannot commit between them.
package trustguard

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
)

// Guard fails closed unless the configured signing key is registered in the
// CA trust table as ACTIVE and its public key matches the signer.
type Guard struct {
	repo   domain.Repository
	signer signer.Signer
	keyID  string
}

// New wires a signing-key guard for keyID against repo and signer.
func New(repo domain.Repository, s signer.Signer, keyID string) *Guard {
	return &Guard{repo: repo, signer: s, keyID: keyID}
}

// Check performs a point-in-time readiness check. It does not lock because it
// never signs; issuance uses the locked path below.
func (g *Guard) Check(ctx context.Context) error {
	if g == nil || g.repo == nil || g.signer == nil {
		return &signer.Error{Code: signer.CodeSigningFailed, Retryable: false, Err: errors.New("signing key guard is not configured")}
	}
	return g.checkRepository(ctx, g.repo)
}

func (g *Guard) checkRepository(ctx context.Context, repo domain.Repository) error {
	key, err := repo.GetCAKey(ctx, g.keyID)
	if err != nil {
		return g.keyLookupError(err)
	}
	return g.checkKey(ctx, key)
}

func (g *Guard) keyLookupError(err error) error {
	if errors.Is(err, domain.ErrStorageUnavailable) {
		return &signer.Error{Code: signer.CodeKMSUnavailable, Retryable: true, Err: err}
	}
	return &signer.Error{Code: signer.CodeSigningFailed, Retryable: false,
		Err: fmt.Errorf("configured signer key %q is not registered: %w", g.keyID, err)}
}

// checkKey validates the fetched CA key row against the configured signer.
func (g *Guard) checkKey(ctx context.Context, key *domain.CAKey) error {
	if key.Status != domain.CAKeyActive {
		return &signer.Error{Code: signer.CodeSigningFailed, Retryable: false,
			Err: fmt.Errorf("configured signer key %q is %s, not ACTIVE", g.keyID, key.Status)}
	}
	pub, err := g.signer.PublicKey(ctx)
	if err != nil {
		return &signer.Error{Code: signer.CodeKMSUnavailable, Retryable: true, Err: fmt.Errorf("read signer public key: %w", err)}
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return &signer.Error{Code: signer.CodeSigningFailed, Retryable: false, Err: fmt.Errorf("convert signer public key: %w", err)}
	}
	if fingerprint := ssh.FingerprintSHA256(sshPub); fingerprint != key.FingerprintSHA256 {
		return &signer.Error{Code: signer.CodeSigningFailed, Retryable: false,
			Err: fmt.Errorf("configured signer key %q public key fingerprint does not match ca_keys", g.keyID)}
	}
	return nil
}

// Issuer wraps a signer.Issuer with the key guard. The guard check and the
// signer call run inside one transaction holding LockTrust, the same advisory
// lock namespace as TrustService CA-key mutations. Deprecate/revoke therefore
// either commits first (and the next check fails closed) or waits for the
// in-flight sign to finish before committing. This transaction takes only the
// trust lock; issuance device/entitlement locks are taken later in MarkIssued,
// so the lock ordering is trust-lock-alone and cannot deadlock with revocation.
type Issuer struct {
	inner *signer.Issuer
	guard *Guard
}

// NewIssuer wraps inner with guard.
func NewIssuer(inner *signer.Issuer, guard *Guard) *Issuer {
	return &Issuer{inner: inner, guard: guard}
}

// Issue checks the guard and signs under the trust lock.
func (g *Issuer) Issue(ctx context.Context, req signer.IssueRequest) (*signer.IssuedCertificate, error) {
	if g == nil || g.inner == nil || g.guard == nil || g.guard.repo == nil || g.guard.signer == nil {
		return nil, &signer.Error{Code: signer.CodeSigningFailed, Retryable: false, Err: errors.New("signing key guard is not configured")}
	}
	var issued *signer.IssuedCertificate
	type lockAndGetCAKeyRepository interface {
		LockTrustAndGetCAKey(context.Context, string) (*domain.CAKey, error)
	}
	err := g.guard.repo.WithTx(ctx, func(repo domain.Repository) error {
		var (
			key *domain.CAKey
			err error
		)
		if combined, ok := repo.(lockAndGetCAKeyRepository); ok {
			key, err = combined.LockTrustAndGetCAKey(ctx, g.guard.keyID)
			if err != nil {
				return g.guard.keyLookupError(err)
			}
		} else {
			if err := repo.LockTrust(ctx); err != nil {
				return &signer.Error{Code: signer.CodeInternal, Retryable: true,
					Err: fmt.Errorf("lock trust for signing: %w", err)}
			}
			key, err = repo.GetCAKey(ctx, g.guard.keyID)
			if err != nil {
				return g.guard.keyLookupError(err)
			}
		}
		if err := g.guard.checkKey(ctx, key); err != nil {
			return err
		}
		var issueErr error
		issued, issueErr = g.inner.Issue(ctx, req)
		return issueErr
	})
	if err != nil {
		var coded *signer.Error
		if errors.As(err, &coded) {
			return nil, err
		}
		if errors.Is(err, domain.ErrStorageUnavailable) {
			return nil, &signer.Error{Code: signer.CodeKMSUnavailable, Retryable: true, Err: err}
		}
		return nil, &signer.Error{Code: signer.CodeInternal, Retryable: true,
			Err: fmt.Errorf("guarded signing transaction failed: %w", err)}
	}
	return issued, nil
}
