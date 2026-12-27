package signer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// ProbeSigning verifies that s can currently produce a valid signature for a
// fresh random challenge. It performs a real signing operation so an
// unavailable, revoked or misconfigured KMS/signer fails closed at /readyz.
// Error text is for internal diagnostics only; HTTP probes must not echo it.
func ProbeSigning(ctx context.Context, s Signer) error {
	if s == nil {
		return errors.New("signer is not configured")
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return fmt.Errorf("generate readiness challenge: %w", err)
	}
	blob, err := s.Sign(ctx, challenge)
	if err != nil {
		return fmt.Errorf("signer readiness signature failed: %w", err)
	}
	if len(blob) == 0 {
		return errors.New("signer returned an empty readiness signature")
	}
	pub, err := s.PublicKey(ctx)
	if err != nil {
		return fmt.Errorf("signer readiness public key failed: %w", err)
	}
	sshPub, err := toSSHPublicKey(pub)
	if err != nil {
		return fmt.Errorf("signer readiness public key invalid: %w", err)
	}
	if err := sshPub.Verify(challenge, &ssh.Signature{Format: s.Algorithm(), Blob: blob}); err != nil {
		return fmt.Errorf("signer readiness signature did not verify: %w", err)
	}
	return nil
}
