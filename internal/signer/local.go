package signer

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// sshSigner adapts an OpenSSH signer to the CA Signer interface. Sign returns
// the SSH signature blob (the value of ssh.Signature.Blob), already encoded in
// the wire format required for the key algorithm; certificate assembly wraps it
// in ssh.Signature{Format: Algorithm(), Blob: ...}.
type sshSigner struct {
	keyID     string
	algorithm string
	signer    ssh.Signer
	remote    bool
	closer    io.Closer
}

func (s *sshSigner) KeyID() string     { return s.keyID }
func (s *sshSigner) Algorithm() string { return s.algorithm }

func (s *sshSigner) PublicKey(context.Context) (crypto.PublicKey, error) {
	return s.signer.PublicKey(), nil
}

func (s *sshSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	sig, err := s.signer.Sign(rand.Reader, data)
	if err != nil {
		if s.remote {
			return nil, mapTransportError(err)
		}
		return nil, wrap(CodeInternal, false, err)
	}
	return sig.Blob, nil
}

// Close releases the underlying transport (ssh-agent socket). Callers can use a
// type assertion to io.Closer; the frozen Signer interface does not expose it.
func (s *sshSigner) Close() error {
	if s.closer != nil {
		return s.closer.Close()
	}
	return nil
}

func newSSHSigner(keyID string, signer ssh.Signer, remote bool, closer io.Closer) (*sshSigner, error) {
	if signer == nil {
		return nil, errors.New("signer is nil")
	}
	algorithm := signer.PublicKey().Type()
	switch algorithm {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256:
		// Supported CA algorithms for v1.
	default:
		return nil, fmt.Errorf("unsupported CA key algorithm %q (want %s or %s)",
			algorithm, ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256)
	}
	return &sshSigner{
		keyID:     keyID,
		algorithm: algorithm,
		signer:    signer,
		remote:    remote,
		closer:    closer,
	}, nil
}

func newFileSigner(cfg Config) (Signer, error) {
	keyBytes, err := os.ReadFile(cfg.FilePath)
	if err != nil {
		return nil, fmt.Errorf("read CA private key: %w", err)
	}
	key, err := ssh.ParseRawPrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA private key: %w", err)
	}
	sshSigner, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, fmt.Errorf("create CA signer: %w", err)
	}
	return newSSHSigner(cfg.KeyID, sshSigner, false, nil)
}

func newAgentSigner(cfg Config) (Signer, error) {
	conn, err := net.Dial("unix", cfg.AgentSocket)
	if err != nil {
		return nil, fmt.Errorf("connect to ssh-agent: %w", err)
	}
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("list ssh-agent keys: %w", err)
	}
	key, err := selectAgentKey(keys, cfg.AgentKey)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return newSSHSigner(cfg.KeyID, &agentKeySigner{agent: client, key: key}, false, conn)
}

func selectAgentKey(keys []*agent.Key, wanted string) (*agent.Key, error) {
	if len(keys) == 0 {
		return nil, errors.New("ssh-agent has no keys")
	}
	wanted = strings.TrimSpace(wanted)
	if wanted == "" {
		if len(keys) == 1 {
			return keys[0], nil
		}
		return nil, errors.New("ssh-agent exposes multiple keys; AgentKey is required")
	}
	for _, key := range keys {
		if ssh.FingerprintSHA256(key) == wanted || key.Comment == wanted {
			return key, nil
		}
	}
	return nil, fmt.Errorf("ssh-agent key %q not found", wanted)
}

type agentKeySigner struct {
	agent agent.Agent
	key   *agent.Key
}

func (a *agentKeySigner) PublicKey() ssh.PublicKey { return a.key }

func (a *agentKeySigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return a.agent.Sign(a.key, data)
}
