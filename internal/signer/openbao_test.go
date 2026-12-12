package signer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func openBaoKeyMetadata(t *testing.T, keyType, publicKey string) map[string]any {
	t.Helper()
	return map[string]any{
		"data": map[string]any{
			"type":           keyType,
			"latest_version": 1,
			"keys": map[string]any{
				"1": map[string]any{"public_key": publicKey},
			},
		},
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("encode response: %v", err)
	}
}

func TestOpenBaoTransitEd25519(t *testing.T) {
	_, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	publicKey := base64.StdEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey))
	var sawToken bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") == "test-token" {
			sawToken = true
		}
		switch r.URL.Path {
		case "/v1/transit/keys/ca":
			writeJSON(t, w, http.StatusOK, openBaoKeyMetadata(t, "ed25519", publicKey))
		case "/v1/transit/sign/ca":
			var req openBaoSignRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode sign request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.HashAlgorithm != "none" || req.Prehashed {
				t.Errorf("unexpected ed25519 sign options: %+v", req)
			}
			input, err := base64.StdEncoding.DecodeString(req.Input)
			if err != nil {
				t.Errorf("decode input: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sig := ed25519.Sign(privateKey, input)
			writeJSON(t, w, http.StatusOK, map[string]any{
				"data": map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig)},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	s, err := Open(context.Background(), Config{
		Backend:        BackendOpenBaoTransit,
		KeyID:          testCAKeyID,
		OpenBaoAddress: server.URL,
		OpenBaoToken:   "test-token",
		OpenBaoKeyName: "ca",
		Timeout:        2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.Algorithm() != ssh.KeyAlgoED25519 {
		t.Fatalf("algorithm = %q", s.Algorithm())
	}
	assertSignerRoundTrip(t, s)
	if !sawToken {
		t.Fatal("openbao token header was not sent")
	}
}

func TestOpenBaoTransitECDSAP256(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/transit/keys/ca":
			writeJSON(t, w, http.StatusOK, openBaoKeyMetadata(t, "ecdsa-p256", publicKey))
		case "/v1/transit/sign/ca":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read sign request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if bytes.Contains(raw, []byte(`"prehashed"`)) {
				t.Errorf("ecdsa sign request must omit prehashed: %s", raw)
			}
			var req openBaoSignRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Errorf("decode sign request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.HashAlgorithm != "sha2-256" || req.Prehashed {
				t.Errorf("unexpected ecdsa sign options: %+v", req)
			}
			input, err := base64.StdEncoding.DecodeString(req.Input)
			if err != nil {
				t.Errorf("decode input: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if string(input) != "certificate bytes" {
				t.Errorf("ecdsa input = %q, want raw certificate bytes", input)
			}
			digest := sha256.Sum256(input)
			sig, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
			if err != nil {
				t.Errorf("sign: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			writeJSON(t, w, http.StatusOK, map[string]any{
				"data": map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig)},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	s, err := Open(context.Background(), Config{
		Backend:        BackendOpenBaoTransit,
		KeyID:          testCAKeyID,
		OpenBaoAddress: server.URL,
		OpenBaoToken:   "test-token",
		OpenBaoKeyName: "ca",
		Timeout:        2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.Algorithm() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("algorithm = %q", s.Algorithm())
	}
	assertSignerRoundTrip(t, s)
}

func TestOpenBaoErrorClassification(t *testing.T) {
	_, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	publicKey := base64.StdEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey))

	newServer := func(status int, delay time.Duration) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/transit/keys/ca":
				writeJSON(t, w, http.StatusOK, openBaoKeyMetadata(t, "ed25519", publicKey))
			default:
				if delay > 0 {
					time.Sleep(delay)
				}
				writeJSON(t, w, status, map[string]any{"errors": []string{"denied"}})
			}
		}))
	}

	cases := []struct {
		name      string
		status    int
		delay     time.Duration
		timeout   time.Duration
		wantCode  ErrorCode
		retryable bool
	}{
		{name: "policy denied", status: http.StatusForbidden, timeout: time.Second, wantCode: CodeKMSPolicyDenied},
		{name: "unavailable", status: http.StatusServiceUnavailable, timeout: time.Second, wantCode: CodeKMSUnavailable, retryable: true},
		{name: "timeout", status: http.StatusOK, delay: 200 * time.Millisecond, timeout: 20 * time.Millisecond, wantCode: CodeSigningTimeout, retryable: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newServer(tc.status, tc.delay)
			defer server.Close()
			s, err := Open(context.Background(), Config{
				Backend:        BackendOpenBaoTransit,
				KeyID:          testCAKeyID,
				OpenBaoAddress: server.URL,
				OpenBaoToken:   "test-token",
				OpenBaoKeyName: "ca",
				Timeout:        tc.timeout,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.Sign(context.Background(), []byte("data"))
			if CodeOf(err) != tc.wantCode {
				t.Fatalf("code = %s (err %v), want %s", CodeOf(err), err, tc.wantCode)
			}
			if IsRetryable(err) != tc.retryable {
				t.Fatalf("retryable = %v, want %v", IsRetryable(err), tc.retryable)
			}
		})
	}
}

func TestOpenBaoSignatureEncodingHelpers(t *testing.T) {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := ecdsa.SignASN1(rand.Reader, privateKey, []byte("01234567890123456789012345678901"))
	if _, err := toSSHSignatureBlob(ssh.KeyAlgoECDSA256, der); err != nil {
		t.Fatalf("DER signature: %v", err)
	}
	raw := make([]byte, 64)
	raw[31] = 1
	raw[63] = 1
	if _, err := toSSHSignatureBlob(ssh.KeyAlgoECDSA256, raw); err != nil {
		t.Fatalf("raw signature: %v", err)
	}
	if _, err := toSSHSignatureBlob(ssh.KeyAlgoED25519, []byte("short")); err == nil {
		t.Fatal("expected short ed25519 signature to fail")
	}
}
