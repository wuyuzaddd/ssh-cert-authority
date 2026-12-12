package signer

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestOpenBaoTransitIntegration is an opt-in test against a real OpenBao (or
// Vault) Transit key. CI does not set these variables, so the test skips by
// default; the httptest protocol tests in openbao_test.go always run. To run it
// locally:
//
//	SSHCA_TEST_OPENBAO_ADDR='https://openbao.example:8200' \
//	SSHCA_TEST_OPENBAO_TOKEN='...' \
//	SSHCA_TEST_OPENBAO_KEY='ca' \
//	  go test ./internal/signer -run TestOpenBaoTransitIntegration -v
//
// SSHCA_TEST_OPENBAO_KEY maps to Config.OpenBaoKeyName. The live test signs and
// verifies with an ed25519 Transit key; ECDSA live coverage stays pending while
// the Transit request shape is revisited (see TODO.md).
func TestOpenBaoTransitIntegration(t *testing.T) {
	address := strings.TrimSpace(os.Getenv("SSHCA_TEST_OPENBAO_ADDR"))
	token := strings.TrimSpace(os.Getenv("SSHCA_TEST_OPENBAO_TOKEN"))
	keyName := strings.TrimSpace(os.Getenv("SSHCA_TEST_OPENBAO_KEY"))
	if address == "" || token == "" || keyName == "" {
		t.Skip("set SSHCA_TEST_OPENBAO_ADDR, SSHCA_TEST_OPENBAO_TOKEN and SSHCA_TEST_OPENBAO_KEY to run against real OpenBao Transit")
	}

	s, err := Open(context.Background(), Config{
		Backend:        BackendOpenBaoTransit,
		KeyID:          testCAKeyID,
		OpenBaoAddress: address,
		OpenBaoToken:   token,
		OpenBaoKeyName: keyName,
		Timeout:        10 * time.Second,
	})
	if err != nil {
		t.Fatalf("open openbao transit signer with key %q: %v", keyName, err)
	}
	if got := s.(*openBaoTransitSigner).keyName; got != keyName {
		t.Fatalf("signer key name = %q, want SSHCA_TEST_OPENBAO_KEY %q", got, keyName)
	}
	if s.Algorithm() != ssh.KeyAlgoED25519 {
		t.Skipf("live test currently signs with ed25519; Transit key %q is %s", keyName, s.Algorithm())
	}
	assertSignerRoundTrip(t, s)
}
