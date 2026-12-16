package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

type guardTestSigner struct {
	keyID string
	pub   ed25519.PublicKey
}

func (s guardTestSigner) KeyID() string                                       { return s.keyID }
func (s guardTestSigner) Algorithm() string                                   { return ssh.KeyAlgoED25519 }
func (s guardTestSigner) PublicKey(context.Context) (crypto.PublicKey, error) { return s.pub, nil }
func (s guardTestSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}

func guardTestKey(t *testing.T, keyID string, status domain.CAKeyStatus) (guardTestSigner, *memory.Store) {
	t.Helper()
	store := memory.New()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	key := &domain.CAKey{
		KeyID: keyID, Algorithm: ssh.KeyAlgoED25519,
		PublicKey:         string(ssh.MarshalAuthorizedKey(sshPub)),
		FingerprintSHA256: ssh.FingerprintSHA256(sshPub),
		Status:            status, NotBefore: now, CreatedAt: now,
	}
	if err := store.CreateCAKey(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	return guardTestSigner{keyID: keyID, pub: pub}, store
}

func TestSignerKeyGuardRequiresActiveMatchingRegisteredKey(t *testing.T) {
	ctx := context.Background()
	s, store := guardTestKey(t, "ca-active", domain.CAKeyActive)
	guard := &signerKeyGuard{repo: store, signer: s, keyID: "ca-active"}
	if err := guard.check(ctx); err != nil {
		t.Fatalf("ACTIVE matching guard failed: %v", err)
	}

	for _, status := range []domain.CAKeyStatus{domain.CAKeyDeprecated, domain.CAKeyRevoked} {
		s, store := guardTestKey(t, "ca-not-active", status)
		guard := &signerKeyGuard{repo: store, signer: s, keyID: "ca-not-active"}
		err := guard.check(ctx)
		if err == nil || signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
			t.Fatalf("status %s: err=%v code=%s retryable=%v", status, err, signer.CodeOf(err), signer.IsRetryable(err))
		}
	}

	// Key ID registered but configured signer material is different.
	_, store = guardTestKey(t, "ca-mismatch", domain.CAKeyActive)
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	guard = &signerKeyGuard{repo: store, signer: guardTestSigner{keyID: "ca-mismatch", pub: otherPub}, keyID: "ca-mismatch"}
	if err := guard.check(ctx); err == nil || signer.CodeOf(err) != signer.CodeSigningFailed {
		t.Fatalf("fingerprint mismatch err=%v code=%s", err, signer.CodeOf(err))
	}

	guard = &signerKeyGuard{repo: store, signer: guardTestSigner{keyID: "missing", pub: otherPub}, keyID: "missing"}
	if err := guard.check(ctx); err == nil || signer.CodeOf(err) != signer.CodeSigningFailed {
		t.Fatalf("unknown key err=%v code=%s", err, signer.CodeOf(err))
	}
}
