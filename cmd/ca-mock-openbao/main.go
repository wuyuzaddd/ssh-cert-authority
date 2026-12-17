// Command ca-mock-openbao is a development-only mock of the minimal OpenBao
// Transit API used by the CA signer backend (and the dev-only compose stack).
//
// It is NOT a production KMS: it keeps development Ed25519 keys in a local
// container volume and exposes the public key(s) for the compose bootstrap and
// Target sshd. Named dev keys are created through POST /dev/keys/{name} so the
// trust-lifecycle rotation drill can sign with a real second development key;
// that state-mutating dev endpoint requires the existing mock OpenBao token
// (X-Vault-Token) to avoid unauthenticated key creation on the dev port.
// The real CA signing boundary (openbao-transit HTTP, token auth, signature
// encoding and /readyz signing probe) is exercised unchanged.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/devhttp"
)

var devKeyNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type config struct {
	listenAddr string
	token      string
	keyName    string
	dataDir    string
}

type mockKey struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
}

type mockOpenBao struct {
	token   string
	keyName string
	dataDir string

	mu   sync.RWMutex
	keys map[string]*mockKey
}

func main() {
	logger := log.New(os.Stdout, "ca-mock-openbao ", log.LstdFlags)
	cfg, err := loadConfig()
	if err != nil {
		logger.Fatal(err)
	}
	srv, err := newMockOpenBao(cfg)
	if err != nil {
		logger.Fatal(err)
	}
	httpServer := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           srv.handler(logger),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	logger.Printf("listening on %s (mock Transit key %q; development only)", cfg.listenAddr, cfg.keyName)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatal(err)
	}
}

func loadConfig() (config, error) {
	cfg := config{
		listenAddr: devhttp.EnvOr("MOCK_OPENBAO_LISTEN_ADDR", "0.0.0.0:8200"),
		keyName:    devhttp.EnvOr("MOCK_OPENBAO_KEY_NAME", "ca"),
		dataDir:    devhttp.EnvOr("MOCK_OPENBAO_DATA_DIR", "/data"),
	}
	token, err := devhttp.LoadToken("MOCK_OPENBAO_TOKEN", "MOCK_OPENBAO_TOKEN_FILE")
	if err != nil {
		return cfg, err
	}
	cfg.token = token
	return cfg, nil
}

func newMockOpenBao(cfg config) (*mockOpenBao, error) {
	if !devKeyNamePattern.MatchString(cfg.keyName) {
		return nil, fmt.Errorf("invalid MOCK_OPENBAO_KEY_NAME %q", cfg.keyName)
	}
	s := &mockOpenBao{
		token:   cfg.token,
		keyName: cfg.keyName,
		dataDir: cfg.dataDir,
		keys:    make(map[string]*mockKey),
	}
	if _, _, err := s.ensureKey(cfg.keyName); err != nil {
		return nil, err
	}
	return s, nil
}

func keySeedPath(dataDir, name string) string {
	if name == "ca" {
		return filepath.Join(dataDir, "ed25519.key")
	}
	return filepath.Join(dataDir, "keys", name+".seed")
}

// ensureKey loads an existing named dev key or creates and persists a new
// Ed25519 seed. The created bool is false when the key already existed.
func (s *mockOpenBao) ensureKey(name string) (*mockKey, bool, error) {
	if !devKeyNamePattern.MatchString(name) {
		return nil, false, fmt.Errorf("invalid key name %q", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if key, ok := s.keys[name]; ok {
		return key, false, nil
	}
	path := keySeedPath(s.dataDir, name)
	privateKey, err := loadOrCreateKey(path)
	if err != nil {
		return nil, false, err
	}
	key := &mockKey{
		privateKey: privateKey,
		publicKey:  privateKey.Public().(ed25519.PublicKey),
	}
	s.keys[name] = key
	return key, true, nil
}

// lookupKey finds a named key in memory or on disk without creating one.
func (s *mockOpenBao) lookupKey(name string) (*mockKey, bool) {
	if !devKeyNamePattern.MatchString(name) {
		return nil, false
	}
	s.mu.RLock()
	key, ok := s.keys[name]
	s.mu.RUnlock()
	if ok {
		return key, true
	}
	// A named key created before a container restart is persisted in its own
	// seed file; load it lazily (without creating new material).
	path := keySeedPath(s.dataDir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if len(data) != ed25519.SeedSize {
		return nil, false
	}
	loaded := &mockKey{privateKey: ed25519.NewKeyFromSeed(data)}
	loaded.publicKey = loaded.privateKey.Public().(ed25519.PublicKey)
	s.mu.Lock()
	if existing, ok := s.keys[name]; ok {
		s.mu.Unlock()
		return existing, true
	}
	s.keys[name] = loaded
	s.mu.Unlock()
	return loaded, true
}

func (s *mockOpenBao) defaultKey() *mockKey {
	key, _ := s.lookupKey(s.keyName)
	return key
}

// loadOrCreateKey persists a 32-byte Ed25519 seed in the mock's local volume so
// a container restart keeps the same development CA key.
func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if data, err := os.ReadFile(path); err == nil {
		if len(data) != ed25519.SeedSize {
			return nil, fmt.Errorf("mock OpenBao key %s has length %d, want %d", path, len(data), ed25519.SeedSize)
		}
		return ed25519.NewKeyFromSeed(data), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read mock OpenBao key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create mock OpenBao data dir: %w", err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate mock OpenBao key: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, seed, 0o600); err != nil {
		return nil, fmt.Errorf("write mock OpenBao key: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("install mock OpenBao key: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func (s *mockOpenBao) handler(logger *log.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /dev/ca.pub", s.handleSSHPublicKey(s.keyName))
	mux.HandleFunc("GET /dev/keys/{name}", func(w http.ResponseWriter, r *http.Request) {
		s.handleNamedSSHPublicKey(w, r.PathValue("name"))
	})
	mux.HandleFunc("POST /dev/keys/{name}", s.requireToken(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !devKeyNamePattern.MatchString(name) {
			devhttp.WriteJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid dev key name"}})
			return
		}
		key, created, err := s.ensureKey(name)
		if err != nil {
			devhttp.WriteJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"dev key unavailable"}})
			return
		}
		logger.Printf("dev key %q ready (created=%t; development only)", name, created)
		writeSSHPublicKey(w, key.publicKey, name+"-dev-ca")
	}))
	mux.HandleFunc("GET /v1/transit/keys/{name}", s.requireToken(s.handleKey))
	mux.HandleFunc("POST /v1/transit/sign/{name}", s.requireToken(s.handleSign))
	return devhttp.LogRequests(mux, logger)
}

func (s *mockOpenBao) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Vault-Token")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			devhttp.WriteJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}})
			return
		}
		next(w, r)
	}
}

func (s *mockOpenBao) handleKey(w http.ResponseWriter, r *http.Request) {
	key, ok := s.lookupKey(r.PathValue("name"))
	if !ok {
		devhttp.WriteJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"key not found"}})
		return
	}
	publicKey := base64.StdEncoding.EncodeToString(key.publicKey)
	devhttp.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"type":           "ed25519",
			"latest_version": 1,
			"keys": map[string]any{
				"1": map[string]any{"public_key": publicKey},
			},
		},
	})
}

type signRequest struct {
	Input         string `json:"input"`
	HashAlgorithm string `json:"hash_algorithm"`
	Prehashed     bool   `json:"prehashed"`
	KeyVersion    int    `json:"key_version"`
}

func (s *mockOpenBao) handleSign(w http.ResponseWriter, r *http.Request) {
	key, ok := s.lookupKey(r.PathValue("name"))
	if !ok {
		devhttp.WriteJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"key not found"}})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req signRequest
	if err := decoder.Decode(&req); err != nil {
		devhttp.WriteJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid sign request"}})
		return
	}
	if req.HashAlgorithm != "none" || req.Prehashed {
		devhttp.WriteJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"ed25519 transit signing requires hash_algorithm=none and prehashed=false"}})
		return
	}
	if req.KeyVersion != 0 && req.KeyVersion != 1 {
		devhttp.WriteJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"unknown key version"}})
		return
	}
	input, err := base64.StdEncoding.DecodeString(req.Input)
	if err != nil {
		devhttp.WriteJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"input is not base64"}})
		return
	}
	signature := ed25519.Sign(key.privateKey, input)
	devhttp.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(signature),
		},
	})
}

func (s *mockOpenBao) handleSSHPublicKey(defaultName string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.handleNamedSSHPublicKey(w, defaultName)
	}
}

func (s *mockOpenBao) handleNamedSSHPublicKey(w http.ResponseWriter, name string) {
	key, ok := s.lookupKey(name)
	if !ok {
		devhttp.WriteJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"key not found"}})
		return
	}
	writeSSHPublicKey(w, key.publicKey, "mock-openbao-dev-ca")
}

func writeSSHPublicKey(w http.ResponseWriter, publicKey ed25519.PublicKey, comment string) {
	sshKey, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		devhttp.WriteJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"public key unavailable"}})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintf(w, "%s %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshKey))), comment)
}
