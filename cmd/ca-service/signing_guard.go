package main

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
)

// signerKeyGuard fails closed unless the configured signing key is registered
// in the CA trust table as ACTIVE and its public key matches the signer. This
// prevents new issuance with a DEPRECATED/REVOKED signer after a rotation or
// with a key_id/key-material mismatch after reconfiguration.
type signerKeyGuard struct {
	repo   domain.Repository
	signer signer.Signer
	keyID  string
}

func (g *signerKeyGuard) check(ctx context.Context) error {
	if g == nil || g.repo == nil || g.signer == nil {
		return &signer.Error{Code: signer.CodeSigningFailed, Retryable: false, Err: errors.New("signing key guard is not configured")}
	}
	key, err := g.repo.GetCAKey(ctx, g.keyID)
	if err != nil {
		if errors.Is(err, domain.ErrStorageUnavailable) {
			return &signer.Error{Code: signer.CodeKMSUnavailable, Retryable: true, Err: err}
		}
		return &signer.Error{Code: signer.CodeSigningFailed, Retryable: false,
			Err: fmt.Errorf("configured signer key %q is not registered: %w", g.keyID, err)}
	}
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

// guardedIssuer rejects signing before delegating to the real issuer when the
// configured CA key is not ACTIVE or does not match the signed key material.
type guardedIssuer struct {
	inner *signer.Issuer
	guard *signerKeyGuard
}

func (g *guardedIssuer) Issue(ctx context.Context, req signer.IssueRequest) (*signer.IssuedCertificate, error) {
	if err := g.guard.check(ctx); err != nil {
		return nil, err
	}
	return g.inner.Issue(ctx, req)
}
