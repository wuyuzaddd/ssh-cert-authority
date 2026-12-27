// Package devhttp contains small shared helpers for the development-only mock
// HTTP servers in cmd/ca-mock-openbao and cmd/ca-mock-idp. It is not intended
// as a production HTTP framework.
package devhttp

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// EnvOr returns the trimmed environment value, or fallback when empty.
func EnvOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

// LoadToken reads a bearer/vault token from envKey or from the file named by
// fileEnvKey (the file wins when both are set). Empty tokens fail closed.
func LoadToken(envKey, fileEnvKey string) (string, error) {
	token := strings.TrimSpace(os.Getenv(envKey))
	if path := strings.TrimSpace(os.Getenv(fileEnvKey)); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", fileEnvKey, err)
		}
		token = strings.TrimSpace(string(data))
	}
	if token == "" {
		return "", fmt.Errorf("%s or %s is required", envKey, fileEnvKey)
	}
	return token, nil
}

// WriteJSON writes a JSON response with the given status code.
func WriteJSON(w http.ResponseWriter, status int, value any) {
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

// LogRequests records method, path, status and latency. Request headers,
// query strings and bodies (which may contain tokens) are never logged.
func LogRequests(next http.Handler, logger *log.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		logger.Printf("%s %s -> %d %s", r.Method, r.URL.Path, status, time.Since(start).Round(time.Millisecond))
	})
}
