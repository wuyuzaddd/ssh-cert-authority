package signer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// openBaoTransitSigner signs through OpenBao/Vault Transit. The CA private key
// never leaves the KMS; only the public key is fetched and cached at startup.
type openBaoTransitSigner struct {
	keyID     string
	algorithm string
	publicKey crypto.PublicKey
	version   int

	address   string
	mount     string
	keyName   string
	token     string
	namespace string
	timeout   time.Duration
	client    *http.Client
}

func (s *openBaoTransitSigner) KeyID() string     { return s.keyID }
func (s *openBaoTransitSigner) Algorithm() string { return s.algorithm }

func (s *openBaoTransitSigner) PublicKey(context.Context) (crypto.PublicKey, error) {
	return s.publicKey, nil
}

func newOpenBaoTransitSigner(ctx context.Context, cfg Config) (Signer, error) {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	s := &openBaoTransitSigner{
		keyID:     cfg.KeyID,
		address:   strings.TrimRight(cfg.OpenBaoAddress, "/"),
		mount:     cfg.OpenBaoMount,
		keyName:   cfg.OpenBaoKeyName,
		token:     cfg.OpenBaoToken,
		namespace: cfg.OpenBaoNamespace,
		timeout:   cfg.Timeout,
		client:    client,
	}

	reqCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	if err := s.loadKey(reqCtx); err != nil {
		return nil, err
	}
	return s, nil
}

type openBaoKeyResponse struct {
	Data struct {
		Type          string `json:"type"`
		LatestVersion int    `json:"latest_version"`
		Keys          map[string]struct {
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	} `json:"data"`
}

func (s *openBaoTransitSigner) loadKey(ctx context.Context) error {
	u := fmt.Sprintf("%s/v1/%s/keys/%s", s.address, url.PathEscape(s.mount), url.PathEscape(s.keyName))
	status, body, err := s.do(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return openBaoStatusError(status, body)
	}
	var resp openBaoKeyResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return wrap(CodeInternal, false, fmt.Errorf("decode openbao key metadata: %w", err))
	}
	version := resp.Data.LatestVersion
	if version <= 0 || resp.Data.Keys[fmt.Sprintf("%d", version)].PublicKey == "" {
		version = highestOpenBaoVersion(resp.Data.Keys)
	}
	if version <= 0 {
		return wrap(CodeInternal, false, fmt.Errorf("openbao key %q has no public key versions", s.keyName))
	}
	pub, algorithm, err := parseOpenBaoPublicKey(resp.Data.Type, resp.Data.Keys[fmt.Sprintf("%d", version)].PublicKey)
	if err != nil {
		return err
	}
	s.publicKey = pub
	s.algorithm = algorithm
	s.version = version
	return nil
}

func highestOpenBaoVersion(keys map[string]struct {
	PublicKey string `json:"public_key"`
}) int {
	highest := 0
	for raw := range keys {
		var n int
		if _, err := fmt.Sscanf(raw, "%d", &n); err == nil && n > highest {
			highest = n
		}
	}
	return highest
}

func parseOpenBaoPublicKey(keyType, encoded string) (crypto.PublicKey, string, error) {
	switch strings.ToLower(keyType) {
	case "ed25519":
		pub, err := parseEd25519PublicKey(encoded)
		if err != nil {
			return nil, "", err
		}
		return pub, ssh.KeyAlgoED25519, nil
	case "ecdsa-p256":
		pub, err := parseECDSAP256PublicKey(encoded)
		if err != nil {
			return nil, "", err
		}
		return pub, ssh.KeyAlgoECDSA256, nil
	default:
		return nil, "", wrap(CodeInternal, false, fmt.Errorf("unsupported openbao key type %q", keyType))
	}
}

func parseEd25519PublicKey(encoded string) (crypto.PublicKey, error) {
	if block, _ := pem.Decode([]byte(encoded)); block != nil {
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, wrap(CodeInternal, false, fmt.Errorf("parse ed25519 public key: %w", err))
		}
		if pub, ok := key.(ed25519.PublicKey); ok {
			return pub, nil
		}
		return nil, wrap(CodeInternal, false, fmt.Errorf("openbao key is not ed25519"))
	}
	raw, err := decodeBase64(encoded)
	if err != nil {
		return nil, wrap(CodeInternal, false, fmt.Errorf("decode ed25519 public key: %w", err))
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, wrap(CodeInternal, false, fmt.Errorf("ed25519 public key has length %d", len(raw)))
	}
	return ed25519.PublicKey(raw), nil
}

func parseECDSAP256PublicKey(encoded string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil {
		return nil, wrap(CodeInternal, false, fmt.Errorf("openbao ecdsa public key is not PEM"))
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, wrap(CodeInternal, false, fmt.Errorf("parse ecdsa public key: %w", err))
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, wrap(CodeInternal, false, fmt.Errorf("openbao key is not ecdsa P-256"))
	}
	return pub, nil
}

type openBaoSignRequest struct {
	Input         string `json:"input"`
	HashAlgorithm string `json:"hash_algorithm,omitempty"`
	Prehashed     bool   `json:"prehashed,omitempty"`
	KeyVersion    int    `json:"key_version,omitempty"`
}

type openBaoSignResponse struct {
	Data struct {
		Signature string `json:"signature"`
	} `json:"data"`
}

func (s *openBaoTransitSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	req := openBaoSignRequest{KeyVersion: s.version}
	switch s.algorithm {
	case ssh.KeyAlgoED25519:
		// Ed25519 signs the message directly; Transit must not pre-hash it.
		req.Input = base64.StdEncoding.EncodeToString(data)
		req.HashAlgorithm = "none"
	case ssh.KeyAlgoECDSA256:
		// Transit hashes the raw input with SHA-256 before signing ECDSA. SSH
		// verifies ECDSA over SHA-256(data), so send the message, not a digest.
		req.Input = base64.StdEncoding.EncodeToString(data)
		req.HashAlgorithm = "sha2-256"
	default:
		return nil, wrap(CodeInternal, false, fmt.Errorf("unsupported signing algorithm %q", s.algorithm))
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, wrap(CodeInternal, false, err)
	}
	u := fmt.Sprintf("%s/v1/%s/sign/%s", s.address, url.PathEscape(s.mount), url.PathEscape(s.keyName))
	status, body, err := s.do(ctx, http.MethodPost, u, payload)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, openBaoStatusError(status, body)
	}
	var resp openBaoSignResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, wrap(CodeInternal, false, fmt.Errorf("decode openbao sign response: %w", err))
	}
	raw, err := decodeOpenBaoSignature(resp.Data.Signature)
	if err != nil {
		return nil, wrap(CodeInternal, false, err)
	}
	blob, err := toSSHSignatureBlob(s.algorithm, raw)
	if err != nil {
		return nil, wrap(CodeInternal, false, err)
	}
	return blob, nil
}

func (s *openBaoTransitSigner) do(ctx context.Context, method, u string, body []byte) (int, []byte, error) {
	if s.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return 0, nil, wrap(CodeInternal, false, err)
	}
	req.Header.Set("X-Vault-Token", s.token)
	if s.namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, mapTransportError(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, mapTransportError(err)
	}
	return resp.StatusCode, data, nil
}

func openBaoStatusError(status int, body []byte) error {
	message := strings.TrimSpace(string(body))
	if len(message) > 512 {
		message = message[:512]
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusBadRequest:
		return &Error{Code: CodeKMSPolicyDenied, Retryable: false,
			Err: fmt.Errorf("openbao rejected signing request: status %d: %s", status, message)}
	case status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500:
		return &Error{Code: CodeKMSUnavailable, Retryable: true,
			Err: fmt.Errorf("openbao unavailable: status %d: %s", status, message)}
	default:
		return &Error{Code: CodeInternal, Retryable: false,
			Err: fmt.Errorf("openbao request failed: status %d: %s", status, message)}
	}
}

func decodeOpenBaoSignature(signature string) ([]byte, error) {
	signature = strings.TrimSpace(signature)
	if i := strings.LastIndex(signature, ":"); i >= 0 && strings.HasPrefix(signature, "vault:v") {
		signature = signature[i+1:]
	}
	if signature == "" {
		return nil, fmt.Errorf("openbao returned an empty signature")
	}
	return decodeBase64(signature)
}

func decodeBase64(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if raw, err := base64.StdEncoding.DecodeString(value); err == nil {
		return raw, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}

// toSSHSignatureBlob converts backend signature bytes to the SSH wire encoding
// used by ssh.Signature.Blob. ECDSA signatures from KMS implementations are
// normally ASN.1 DER; some return a raw 64-byte r||s pair, which is accepted too.
func toSSHSignatureBlob(algorithm string, signature []byte) ([]byte, error) {
	switch algorithm {
	case ssh.KeyAlgoED25519:
		if len(signature) != ed25519.SignatureSize {
			return nil, fmt.Errorf("ed25519 signature has length %d", len(signature))
		}
		return signature, nil
	case ssh.KeyAlgoECDSA256:
		return ecdsaSignatureToSSH(signature)
	default:
		return nil, fmt.Errorf("unsupported signature algorithm %q", algorithm)
	}
}

func ecdsaSignatureToSSH(signature []byte) ([]byte, error) {
	type asn1Signature struct {
		R, S *big.Int
	}
	var parsed asn1Signature
	if rest, err := asn1.Unmarshal(signature, &parsed); err == nil && len(rest) == 0 &&
		parsed.R != nil && parsed.S != nil {
		return ssh.Marshal(parsed), nil
	}
	if len(signature) == 64 {
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		if r.Sign() > 0 && s.Sign() > 0 {
			return ssh.Marshal(asn1Signature{R: r, S: s}), nil
		}
	}
	return nil, fmt.Errorf("cannot decode ecdsa signature")
}
