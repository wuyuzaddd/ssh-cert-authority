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
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/devhttp"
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
		listenAddr: devhttp.EnvOr("MOCK_IDP_LISTEN_ADDR", "0.0.0.0:8080"),
		idpGroups:  splitList(devhttp.EnvOr("MOCK_IDP_GROUPS", "team-a")),
		cmdbGroups: splitList(devhttp.EnvOr("MOCK_IDP_CMDB_GROUPS", "dev")),
		values:     parseValues(devhttp.EnvOr("MOCK_IDP_VALUES", "environment=compose-dev")),
	}
	token, err := devhttp.LoadToken("MOCK_IDP_TOKEN", "MOCK_IDP_TOKEN_FILE")
	if err != nil {
		return cfg, err
	}
	cfg.token = token
	return cfg, nil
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
	return devhttp.LogRequests(mux, logger)
}

func (s *mockIDP) handleAttributes(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) ||
		subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(auth, prefix)), []byte(s.token)) != 1 {
		devhttp.WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input map[string]any
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&input); err != nil {
		devhttp.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}
	if len(input) == 0 {
		devhttp.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "request body is required"})
		return
	}
	devhttp.WriteJSON(w, http.StatusOK, map[string]any{
		"idp_groups":  s.idpGroups,
		"cmdb_groups": s.cmdbGroups,
		"values":      s.values,
	})
}
