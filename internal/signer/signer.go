// Package signer defines the S1 boundary for CA signing. S4 implements the
// file/ssh-agent and OpenBao Transit backends and OpenSSH certificate encoding;
// S1 only freezes the interface so the state machine can call a fake signer.
package signer

import (
	"context"
	"crypto"
)

// Signer is the CA signing abstraction. Private key material never leaves the
// backend.
type Signer interface {
	// KeyID is the stable CA key identifier reported as ca_key_id / CA_Key_ID.
	// It is not the certificate KeyID (that is sshca:<RequestID>).
	KeyID() string
	// Algorithm is the OpenSSH algorithm name (for example ssh-ed25519).
	Algorithm() string
	// PublicKey returns the CA public key for bundle publication (S6).
	PublicKey(ctx context.Context) (crypto.PublicKey, error)
	// Sign signs data and returns the SSH signature blob (ssh.Signature.Blob),
	// already encoded in the wire format required by Algorithm. Implementations
	// hash data as OpenSSH expects: Ed25519 signs the message directly; ECDSA
	// signs SHA-256(data). Certificate assembly wraps the blob in
	// ssh.Signature{Format: Algorithm(), Blob: ...}.
	Sign(ctx context.Context, data []byte) ([]byte, error)
}
