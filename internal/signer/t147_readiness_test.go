package signer

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

type probeSigner struct {
	pub     crypto.PublicKey
	pubErr  error
	signErr error
	blob    []byte
}

func (p probeSigner) KeyID() string     { return "ca-probe" }
func (p probeSigner) Algorithm() string { return ssh.KeyAlgoED25519 }
func (p probeSigner) PublicKey(context.Context) (crypto.PublicKey, error) {
	return p.pub, p.pubErr
}
func (p probeSigner) Sign(context.Context, []byte) ([]byte, error) {
	return p.blob, p.signErr
}

func TestProbeSigningSuccessWithFileSigner(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca_key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(context.Background(), Config{
		Backend: BackendFile, KeyID: testCAKeyID, DevMode: true, FilePath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ProbeSigning(context.Background(), s); err != nil {
		t.Fatalf("probe healthy signer: %v", err)
	}
}

func TestProbeSigningFailsClosed(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		signer Signer
	}{
		{name: "nil signer", signer: nil},
		{name: "sign error", signer: probeSigner{pub: pub, signErr: errors.New("kms unavailable")}},
		{name: "empty signature", signer: probeSigner{pub: pub, blob: nil}},
		{name: "invalid signature", signer: probeSigner{pub: pub, blob: []byte("not-a-signature")}},
		{name: "public key error", signer: probeSigner{pubErr: errors.New("public key unavailable")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ProbeSigning(context.Background(), tc.signer); err == nil {
				t.Fatal("ProbeSigning returned nil for an unavailable signer")
			}
		})
	}
}
