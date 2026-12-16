// Command ca-mock-idp is a development-only mock IdP/CMDB attribute endpoint
// for the policy adapter in the compose integration stack.
//
// It implements only the attribute lookup contract: POST /v1/attributes with a
// bearer token returns fixed idp_groups/cmdb_groups for policy matching. It
// never returns an authorization decision; the CA's YAML policy remains the
// authority. This is NOT a production IdP.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type config struct {
	listenAddr string
	token      string
	idpGroups  []string
	cmdbGroups []string
	values     map[string]string
}

type mockIDP struct {
	token      string
	idpGroups  []string
	cmdbGroups []string
	values     map[string]string
}

func main() {
	logger := log.New(os.Stdout, "ca-mock-idp ", log.LstdFlags)
	cfg, err := loadConfig()
	if err != nil {
		logger.Fatal(err)
	}
	srv := &mockIDP{
		token:      cfg.token,
		idpGroups:  cfg.idpGroups,
		cmdbGroups: cfg.cmdbGroups,
		values:     cfg.values,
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
	logger.Printf("listening on %s (mock IdP attributes; development only)", cfg.listenAddr)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatal(err)
	}
}

func loadConfig() (config, error) {
	cfg := config{
		listenAddr: envOr("MOCK_IDP_LISTEN_ADDR", "0.0.0.0:8080"),
		idpGroups:  splitList(envOr("MOCK_IDP_GROUPS", "team-a")),
		cmdbGroups: splitList(envOr("MOCK_IDP_CMDB_GROUPS", "dev")),
		values:     parseValues(envOr("MOCK_IDP_VALUES", "environment=compose-dev")),
	}
	cfg.token = strings.TrimSpace(os.Getenv("MOCK_IDP_TOKEN"))
	if path := strings.TrimSpace(os.Getenv("MOCK_IDP_TOKEN_FILE")); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read MOCK_IDP_TOKEN_FILE: %w", err)
		}
		cfg.token = strings.TrimSpace(string(data))
	}
	if cfg.token == "" {
		return cfg, errors.New("MOCK_IDP_TOKEN or MOCK_IDP_TOKEN_FILE is required")
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func parseValues(raw string) map[string]string {
	out := make(map[string]string)
	for _, part := range splitList(raw) {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key != "" {
			out[key] = value
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *mockIDP) handler(logger *log.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("POST /v1/attributes", s.handleAttributes)
	return logRequests(mux, logger)
}

func (s *mockIDP) handleAttributes(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) ||
		subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(auth, prefix)), []byte(s.token)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input map[string]any
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}
	if len(input) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "request body is required"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"idp_groups":  s.idpGroups,
		"cmdb_groups": s.cmdbGroups,
		"values":      s.values,
	})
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
		// Never log request headers or bodies (the adapter token is in headers).
		logger.Printf("%s %s -> %d %s", r.Method, r.URL.Path, status, time.Since(start).Round(time.Millisecond))
	})
}
