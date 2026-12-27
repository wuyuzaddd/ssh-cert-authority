package devhttp

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvOr(t *testing.T) {
	t.Setenv("DEVHTTP_TEST_VALUE", "  custom  ")
	if got := EnvOr("DEVHTTP_TEST_VALUE", "fallback"); got != "custom" {
		t.Fatalf("EnvOr = %q, want custom", got)
	}
	t.Setenv("DEVHTTP_TEST_VALUE", "   ")
	if got := EnvOr("DEVHTTP_TEST_VALUE", "fallback"); got != "fallback" {
		t.Fatalf("EnvOr = %q, want fallback", got)
	}
}

func TestLoadTokenFromEnvAndFile(t *testing.T) {
	t.Setenv("DEVHTTP_TOKEN", " env-token ")
	t.Setenv("DEVHTTP_TOKEN_FILE", "")
	if token, err := LoadToken("DEVHTTP_TOKEN", "DEVHTTP_TOKEN_FILE"); err != nil || token != "env-token" {
		t.Fatalf("LoadToken env = %q, %v", token, err)
	}

	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(" file-token \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEVHTTP_TOKEN", "env-token")
	t.Setenv("DEVHTTP_TOKEN_FILE", path)
	if token, err := LoadToken("DEVHTTP_TOKEN", "DEVHTTP_TOKEN_FILE"); err != nil || token != "file-token" {
		t.Fatalf("LoadToken file = %q, %v", token, err)
	}

	t.Setenv("DEVHTTP_TOKEN_FILE", filepath.Join(t.TempDir(), "missing"))
	if _, err := LoadToken("DEVHTTP_TOKEN", "DEVHTTP_TOKEN_FILE"); err == nil || !strings.Contains(err.Error(), "DEVHTTP_TOKEN_FILE") {
		t.Fatalf("missing file error = %v", err)
	}

	t.Setenv("DEVHTTP_TOKEN", "  ")
	t.Setenv("DEVHTTP_TOKEN_FILE", "")
	if _, err := LoadToken("DEVHTTP_TOKEN", "DEVHTTP_TOKEN_FILE"); err == nil {
		t.Fatal("empty token accepted")
	}
}

func TestWriteJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteJSON(rec, http.StatusForbidden, map[string]any{"error": "no"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "no" {
		t.Fatalf("body = %v", body)
	}
}

func TestLogRequestsRecordsStatusWithoutSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "test ", 0)
	handler := LogRequests(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		WriteJSON(w, http.StatusCreated, map[string]any{"ok": true})
	}), logger)
	req := httptest.NewRequest(http.MethodPost, "/v1/attributes?token=query-secret", strings.NewReader("body-secret"))
	req.Header.Set("Authorization", "Bearer header-secret")
	req.Header.Set("X-Vault-Token", "vault-secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	line := buf.String()
	if !strings.Contains(line, "POST /v1/attributes -> 201") {
		t.Fatalf("log line = %q", line)
	}
	for _, secret := range []string{"query-secret", "body-secret", "header-secret", "vault-secret"} {
		if strings.Contains(line, secret) {
			t.Fatalf("log line leaked %q: %q", secret, line)
		}
	}

	buf.Reset()
	handler = LogRequests(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), logger)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if !strings.Contains(buf.String(), "GET /healthz -> 200") {
		t.Fatalf("default status log line = %q", buf.String())
	}
}
