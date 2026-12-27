package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func probeHandler(probes Probes) http.Handler {
	return NewHandlerWithProbes(probes, nil, DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{})
}

func TestHealthzStaysLiveWhenDependenciesFail(t *testing.T) {
	h := probeHandler(Probes{
		Database: func(context.Context) error { return errors.New("db secret-detail") },
		Signer:   func(context.Context) error { return errors.New("kms secret-detail") },
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret-detail") {
		t.Fatalf("healthz leaked dependency detail: %q", rec.Body.String())
	}
}

func TestReadyzRequiresDatabaseAndSigner(t *testing.T) {
	ok := func(context.Context) error { return nil }
	failDB := func(context.Context) error { return errors.New("password secret-db-error") }
	failSigner := func(context.Context) error { return errors.New("token secret-kms-error") }

	t.Run("both ready", func(t *testing.T) {
		signerCalled := false
		h := probeHandler(Probes{
			Database: ok,
			Signer: func(ctx context.Context) error {
				signerCalled = true
				return nil
			},
		})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("readyz status = %d, want 200", rec.Code)
		}
		if !signerCalled {
			t.Fatal("readyz did not probe the signer")
		}
		if !strings.Contains(rec.Body.String(), "ready") {
			t.Fatalf("readyz body = %q", rec.Body.String())
		}
	})

	cases := []struct {
		name   string
		probes Probes
	}{
		{name: "database failure", probes: Probes{Database: failDB, Signer: ok}},
		{name: "signer failure", probes: Probes{Database: ok, Signer: failSigner}},
		{name: "signer unconfigured", probes: Probes{Database: ok}},
		{name: "database unconfigured", probes: Probes{Signer: ok}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			probeHandler(tc.probes).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("readyz status = %d, want 503", rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
				t.Fatalf("content type = %q, want problem+json", got)
			}
			var problem Problem
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem.Status != http.StatusServiceUnavailable || problem.Code != "SERVICE_UNAVAILABLE" {
				t.Fatalf("unexpected problem: %+v", problem)
			}
			body := rec.Body.String()
			for _, secret := range []string{"secret-db-error", "secret-kms-error", "password", "token"} {
				if strings.Contains(body, secret) {
					t.Fatalf("readyz problem leaked %q: %s", secret, body)
				}
			}
		})
	}
}

// Legacy constructors only accept a database probe; the signer probe stays
// nil and /readyz must fail closed intentionally even when the database is
// healthy. Production uses NewHandlerWithProbes (see ca-service).
func TestLegacyConstructorsFailClosedWithoutSignerProbe(t *testing.T) {
	ok := func(context.Context) error { return nil }
	handlers := map[string]http.Handler{
		"NewHandler":             NewHandler(ok, nil),
		"NewHandlerWithDevices":  NewHandlerWithDevices(ok, nil, DeviceOptions{}),
		"NewHandlerWithServices": NewHandlerWithServices(ok, nil, DeviceOptions{}, CertificateOptions{}),
		"NewHandlerWithAll":      NewHandlerWithAll(ok, nil, DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{}),
		"NewServer legacy ready": NewServer(":0", ok, nil).Handler,
	}
	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("legacy readyz status = %d, want 503", rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
				t.Fatalf("content type = %q, want problem+json", got)
			}
			var problem Problem
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem.Status != http.StatusServiceUnavailable || problem.Code != "SERVICE_UNAVAILABLE" {
				t.Fatalf("unexpected problem: %+v", problem)
			}
		})
	}
}
