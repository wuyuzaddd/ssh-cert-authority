package signer

import (
	"fmt"

	legacySigner "github.com/cloudtools/ssh-cert-authority/signer"
	"golang.org/x/crypto/ssh"
)

// newGCPKMSSigner retains the upstream GCP KMS implementation. It is wrapped in
// the same SSH signature adapter as the other backends so certificate assembly
// does not depend on a particular KMS SDK.
func newGCPKMSSigner(cfg Config) (Signer, error) {
	kmsSigner, err := legacySigner.NewGcpKmsSigner(cfg.GCPKeyName)
	if err != nil {
		return nil, wrap(CodeKMSUnavailable, true, fmt.Errorf("initialise gcp kms signer: %w", err))
	}
	sshSigner, err := ssh.NewSignerFromKey(kmsSigner)
	if err != nil {
		return nil, wrap(CodeInternal, false, fmt.Errorf("wrap gcp kms signer: %w", err))
	}
	return newSSHSigner(cfg.KeyID, sshSigner, true, nil)
}
