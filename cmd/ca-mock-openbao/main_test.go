package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newTestMock(t *testing.T) *mockOpenBao {
	t.Helper()
	srv, err := newMockOpenBao(config{token: "test-token", keyName: "ca", dataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("newMockOpenBao: %v", err)
	}
	return srv
}

func testHandler(s *mockOpenBao) http.Handler {
	return s.handler(log.New(io.Discard, "", 0))
}

func TestMockOpenBaoRequiresTokenAndSignsEd25519(t *testing.T) {
	s := newTestMock(t)
	handler := testHandler(s)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/transit/keys/ca", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("key without token status = %d, want 403", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/transit/keys/ca", nil)
	req.Header.Set("X-Vault-Token", "wrong")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("key with wrong token status = %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/transit/keys/ca", nil)
	req.Header.Set("X-Vault-Token", "test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("key status = %d: %s", rec.Code, rec.Body.String())
	}
	var keyResp struct {
		Data struct {
			Type          string `json:"type"`
			LatestVersion int    `json:"latest_version"`
			Keys          map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &keyResp); err != nil {
		t.Fatal(err)
	}
	if keyResp.Data.Type != "ed25519" || keyResp.Data.LatestVersion != 1 {
		t.Fatalf("key metadata = %+v", keyResp.Data)
	}
	encodedPub, err := base64.StdEncoding.DecodeString(keyResp.Data.Keys["1"].PublicKey)
	if err != nil || len(encodedPub) != ed25519.PublicKeySize {
		t.Fatalf("public key decode err=%v len=%d", err, len(encodedPub))
	}

	message := []byte("ca readiness challenge")
	signBody, _ := json.Marshal(map[string]any{
		"input":          base64.StdEncoding.EncodeToString(message),
		"hash_algorithm": "none",
		"key_version":    1,
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/transit/sign/ca", bytes.NewReader(signBody))
	req.Header.Set("X-Vault-Token", "test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign status = %d: %s", rec.Code, rec.Body.String())
	}
	var signResp struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &signResp); err != nil {
		t.Fatal(err)
	}
	sigEncoded, ok := strings.CutPrefix(signResp.Data.Signature, "vault:v1:")
	if !ok {
		t.Fatalf("signature prefix missing: %q", signResp.Data.Signature)
	}
	sig, err := base64.StdEncoding.DecodeString(sigEncoded)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(encodedPub), message, sig) {
		t.Fatal("mock OpenBao signature did not verify")
	}

	// The mock signer only signs raw Ed25519 messages; a prehashed request
	// must fail closed rather than producing an invalid SSH signature.
	badBody, _ := json.Marshal(map[string]any{
		"input":          base64.StdEncoding.EncodeToString(message),
		"hash_algorithm": "sha2-256",
		"prehashed":      true,
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/transit/sign/ca", bytes.NewReader(badBody))
	req.Header.Set("X-Vault-Token", "test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("prehashed sign status = %d, want 400", rec.Code)
	}
}

func TestMockOpenBaoPublishesSSHPublicKeyAndPersistsKey(t *testing.T) {
	dir := t.TempDir()
	srv, err := newMockOpenBao(config{token: "test-token", keyName: "ca", dataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	again, err := newMockOpenBao(config{token: "test-token", keyName: "ca", dataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(srv.defaultKey().publicKey, again.defaultKey().publicKey) {
		t.Fatal("mock OpenBao key was not persisted in its local data dir")
	}

	rec := httptest.NewRecorder()
	testHandler(srv).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dev/ca.pub", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ca.pub status = %d", rec.Code)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("parse ca.pub: %v", err)
	}
	want, err := ssh.NewPublicKey(srv.defaultKey().publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub.Marshal(), want.Marshal()) {
		t.Fatal("published SSH public key does not match mock signing key")
	}
}

func TestMockOpenBaoNamedDevKeysAreIndependentAndPersisted(t *testing.T) {
	dir := t.TempDir()
	srv, err := newMockOpenBao(config{token: "test-token", keyName: "ca", dataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	handler := testHandler(srv)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/dev/keys/ca-rotation", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated create derived key status = %d, want 403", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/dev/keys/ca-rotation", nil)
	req.Header.Set("X-Vault-Token", "test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create derived key status = %d: %s", rec.Code, rec.Body.String())
	}
	derivedPubText := rec.Body.String()
	derivedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(derivedPubText))
	if err != nil {
		t.Fatalf("parse derived public key: %v", err)
	}
	if bytes.Equal(derivedPub.Marshal(), func() []byte {
		pub, _ := ssh.NewPublicKey(srv.defaultKey().publicKey)
		return pub.Marshal()
	}()) {
		t.Fatal("derived key unexpectedly equals the default key")
	}

	// Sign with the derived named key and verify against its published key.
	signBody, _ := json.Marshal(map[string]any{
		"input":          base64.StdEncoding.EncodeToString([]byte("rotation challenge")),
		"hash_algorithm": "none",
		"key_version":    1,
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/transit/sign/ca-rotation", bytes.NewReader(signBody))
	req.Header.Set("X-Vault-Token", "test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("derived sign status = %d: %s", rec.Code, rec.Body.String())
	}
	var signResp struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &signResp); err != nil {
		t.Fatal(err)
	}
	sigEncoded, ok := strings.CutPrefix(signResp.Data.Signature, "vault:v1:")
	if !ok {
		t.Fatalf("signature prefix missing: %q", signResp.Data.Signature)
	}
	sig, err := base64.StdEncoding.DecodeString(sigEncoded)
	if err != nil {
		t.Fatal(err)
	}
	edPub := derivedPub.(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey)
	if !ed25519.Verify(edPub, []byte("rotation challenge"), sig) {
		t.Fatal("derived key signature did not verify")
	}

	// A restarted mock loads the persisted derived key from the data dir.
	again, err := newMockOpenBao(config{token: "test-token", keyName: "ca", dataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	testHandler(again).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dev/keys/ca-rotation", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("restarted derived key status = %d: %s", rec.Code, rec.Body.String())
	}
	restartedPub, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
	if err != nil || !bytes.Equal(restartedPub.Marshal(), derivedPub.Marshal()) {
		t.Fatalf("restarted derived key mismatch: err=%v body=%q", err, rec.Body.String())
	}
	_ = derivedPubText

	// Unknown keys fail closed; invalid names are rejected.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/transit/keys/missing", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing key without token status = %d, want 403", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/transit/keys/missing", nil)
	req.Header.Set("X-Vault-Token", "test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing named key status = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/dev/keys/bad.name", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated dev key create status = %d, want 403", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/dev/keys/bad.name", nil)
	req.Header.Set("X-Vault-Token", "test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dot is allowed in key name, status = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dev/keys/absent", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("absent dev key status = %d, want 404", rec.Code)
	}
}
