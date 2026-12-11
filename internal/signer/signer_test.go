package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestOpenRejectsDevelopmentBackendsOutsideDevMode(t *testing.T) {
	cases := []Config{
		{Backend: BackendFile, KeyID: testCAKeyID, FilePath: "/tmp/does-not-matter"},
		{Backend: BackendSSHAgent, KeyID: testCAKeyID, AgentSocket: "/tmp/does-not-matter"},
	}
	for _, cfg := range cases {
		if _, err := Open(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "development-only") {
			t.Fatalf("backend %s: got %v, want production guard error", cfg.Backend, err)
		}
	}
}

func TestOpenFileSignerEd25519AndECDSA(t *testing.T) {
	t.Run("ed25519", func(t *testing.T) {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		testFileSigner(t, key)
	})
	t.Run("ecdsa-p256", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		testFileSigner(t, key)
	})
}

func testFileSigner(t *testing.T, key crypto.Signer) {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca_key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(context.Background(), Config{
		Backend:  BackendFile,
		KeyID:    testCAKeyID,
		DevMode:  true,
		FilePath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertSignerRoundTrip(t, s)
}

func TestSSHAgentSelectionAndSigning(t *testing.T) {
	keyring := agent.NewKeyring()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if err := keyring.Add(agent.AddedKey{PrivateKey: key, Comment: "ca-dev"}); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.List()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := selectAgentKey(keys, "ca-dev")
	if err != nil {
		t.Fatal(err)
	}
	if selected.Comment != "ca-dev" {
		t.Fatalf("selected %q", selected.Comment)
	}
	if _, err := selectAgentKey(keys, "missing"); err == nil {
		t.Fatal("expected missing key error")
	}

	s, err := newSSHSigner(testCAKeyID, &agentKeySigner{agent: keyring, key: selected}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertSignerRoundTrip(t, s)
}

func TestOpenBaoSignerMisconfiguration(t *testing.T) {
	_, err := Open(context.Background(), Config{
		Backend: BackendOpenBaoTransit, KeyID: testCAKeyID,
		OpenBaoAddress: "https://openbao.example", OpenBaoToken: "token",
	})
	if err == nil || !strings.Contains(err.Error(), "key name") {
		t.Fatalf("got %v, want missing key name", err)
	}
}

func TestUnimplementedBackendIsNotSelectable(t *testing.T) {
	// PKCS#11 is deliberately not exposed as a Backend constant until a real
	// implementation exists. An operator typo must fail closed, whether it is
	// lower case, upper case or a half-configured HSM path.
	for _, backend := range []Backend{"pkcs11", "PKCS11", "pkcs11-hsm", "p11-kit"} {
		_, err := Open(context.Background(), Config{Backend: backend, KeyID: testCAKeyID})
		if err == nil || !strings.Contains(err.Error(), "unknown signer backend") {
			t.Fatalf("backend %q: got %v, want unknown backend rejection", backend, err)
		}
	}
}

func assertSignerRoundTrip(t *testing.T, s Signer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pub, err := s.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := toSSHPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("certificate bytes")
	blob, err := s.Sign(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshPub.Verify(data, &ssh.Signature{Format: s.Algorithm(), Blob: blob}); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}
