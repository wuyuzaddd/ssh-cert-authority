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
// verifies with either an ed25519 or ECDSA P-256 Transit key.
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
	transit, ok := s.(*openBaoTransitSigner)
	if !ok {
		t.Fatalf("openbao signer has type %T, want *openBaoTransitSigner", s)
	}
	if got := transit.keyName; got != keyName {
		t.Fatalf("signer key name = %q, want SSHCA_TEST_OPENBAO_KEY %q", got, keyName)
	}
	switch s.Algorithm() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256:
	default:
		t.Fatalf("unsupported live Transit key algorithm %q", s.Algorithm())
	}
	assertSignerRoundTrip(t, s)
}
