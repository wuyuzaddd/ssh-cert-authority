// Command ca-mock-openbao is a development-only mock of the minimal OpenBao
// Transit API used by the CA signer backend (and the dev-only compose stack).
//
// It is NOT a production KMS: it keeps a development Ed25519 key in a local
// container volume and exposes the public key for the compose bootstrap and
// Target sshd. The real CA signing boundary (openbao-transit HTTP, token auth,
// signature encoding and /readyz signing probe) is exercised unchanged.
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
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

type config struct {
	listenAddr string
	token      string
	keyName    string
	dataDir    string
}

type mockOpenBao struct {
	token      string
	keyName    string
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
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
		listenAddr: envOr("MOCK_OPENBAO_LISTEN_ADDR", "0.0.0.0:8200"),
		keyName:    envOr("MOCK_OPENBAO_KEY_NAME", "ca"),
		dataDir:    envOr("MOCK_OPENBAO_DATA_DIR", "/data"),
	}
	cfg.token = strings.TrimSpace(os.Getenv("MOCK_OPENBAO_TOKEN"))
	if path := strings.TrimSpace(os.Getenv("MOCK_OPENBAO_TOKEN_FILE")); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read MOCK_OPENBAO_TOKEN_FILE: %w", err)
		}
		cfg.token = strings.TrimSpace(string(data))
	}
	if cfg.token == "" {
		return cfg, errors.New("MOCK_OPENBAO_TOKEN or MOCK_OPENBAO_TOKEN_FILE is required")
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func newMockOpenBao(cfg config) (*mockOpenBao, error) {
	key, err := loadOrCreateKey(filepath.Join(cfg.dataDir, "ed25519.key"))
	if err != nil {
		return nil, err
	}
	return &mockOpenBao{
		token:      cfg.token,
		keyName:    cfg.keyName,
		privateKey: key,
		publicKey:  key.Public().(ed25519.PublicKey),
	}, nil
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
	mux.HandleFunc("GET /dev/ca.pub", s.handleSSHPublicKey)
	mux.HandleFunc("GET /v1/transit/keys/{name}", s.requireToken(s.handleKey))
	mux.HandleFunc("POST /v1/transit/sign/{name}", s.requireToken(s.handleSign))
	return logRequests(mux, logger)
}

func (s *mockOpenBao) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Vault-Token")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}})
			return
		}
		next(w, r)
	}
}

func (s *mockOpenBao) handleKey(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("name") != s.keyName {
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"key not found"}})
		return
	}
	publicKey := base64.StdEncoding.EncodeToString(s.publicKey)
	writeJSON(w, http.StatusOK, map[string]any{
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
	if r.PathValue("name") != s.keyName {
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"key not found"}})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req signRequest
	if err := decoder.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid sign request"}})
		return
	}
	if req.HashAlgorithm != "none" || req.Prehashed {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"ed25519 transit signing requires hash_algorithm=none and prehashed=false"}})
		return
	}
	if req.KeyVersion != 0 && req.KeyVersion != 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"unknown key version"}})
		return
	}
	input, err := base64.StdEncoding.DecodeString(req.Input)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"input is not base64"}})
		return
	}
	signature := ed25519.Sign(s.privateKey, input)
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(signature),
		},
	})
}

func (s *mockOpenBao) handleSSHPublicKey(w http.ResponseWriter, _ *http.Request) {
	publicKey, err := ssh.NewPublicKey(s.publicKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"public key unavailable"}})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintf(w, "%s mock-openbao-dev-ca\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey))))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(data []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(data)
}

func logRequests(next http.Handler, logger *log.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		// Never log request headers, bodies or vault tokens.
		logger.Printf("%s %s -> %d %s", r.Method, r.URL.Path, status, time.Since(start).Round(time.Millisecond))
	})
}
