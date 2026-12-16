package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestHealthz(t *testing.T) {
	h := NewHandler(func(context.Context) error { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestReadyzFailure(t *testing.T) {
	h := NewHandler(func(context.Context) error { return context.DeadlineExceeded }, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestBusinessRoutesAreContractStubs(t *testing.T) {
	h := NewHandler(nil, nil)
	tests := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/v1/certificates"},
		{http.MethodGet, "/v1/certificates/00000000-0000-4000-8000-000000000001"},
		{http.MethodGet, "/v1/approvals/pending"},
		{http.MethodGet, "/v1/approvals/00000000-0000-4000-8000-000000000001"},
		{http.MethodPost, "/v1/approvals/00000000-0000-4000-8000-000000000001/decision"},
		{http.MethodGet, "/v1/ca/public-keys"},
		{http.MethodGet, "/v1/revocations/krl"},
		{http.MethodPost, "/v1/devices/enroll"},
		{http.MethodGet, "/v1/devices/00000000-0000-4000-8000-000000000001"},
		{http.MethodGet, "/v1/devices/00000000-0000-4000-8000-000000000001/events"},
		{http.MethodPost, "/v1/devices/00000000-0000-4000-8000-000000000001/revoke"},
		{http.MethodPost, "/v1/audit/events"},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
			if rec.Code != http.StatusNotImplemented {
				t.Fatalf("status = %d, want 501", rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
				t.Fatalf("content type = %q", got)
			}
			var problem Problem
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			if problem.Code == "" || problem.RequestID == "" || problem.Status != http.StatusNotImplemented {
				t.Fatalf("unexpected problem: %+v", problem)
			}
		})
	}
}

func TestUnownedRoutesRemainStubsWhenOtherServicesWired(t *testing.T) {
	h := newS5Harness(t, 1)
	tests := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/ca/public-keys"},
		{http.MethodGet, "/v1/revocations/krl"},
		{http.MethodPost, "/v1/audit/events"},
		{http.MethodPost, "/v1/devices/enroll"},
	}
	for _, tc := range tests {
		req, err := http.NewRequest(tc.method, h.server.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented {
			t.Fatalf("%s %s status = %d, want 501", tc.method, tc.path, resp.StatusCode)
		}
	}
}

func TestRouteOwnersRegisterImplementedRoutes(t *testing.T) {
	// Certificate owner: a request with no device token must reach the real
	// handler and return 401, not the 501 contract stub.
	certHandler := NewHandlerWithServices(nil, nil, DeviceOptions{}, CertificateOptions{
		Requests:     &domain.Service{},
		Devices:      &fakeDevices{},
		Policy:       &fakePolicy{},
		Issuer:       &fakeIssuer{},
		ApproverAuth: func(string, string) (ApproverPrincipal, error) { return ApproverPrincipal{}, nil },
	})
	rec := httptest.NewRecorder()
	certHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/certificates/00000000-0000-4000-8000-000000000001", nil))
	if rec.Code == http.StatusNotImplemented {
		t.Fatal("certificate route was still registered as a stub")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("certificate status = %d, want 401", rec.Code)
	}

	// Device owner: no bearer token must reach the real enrolment handler.
	devHandler := NewHandlerWithDevices(nil, nil, DeviceOptions{Service: &fakeDevices{}})
	rec = httptest.NewRecorder()
	devHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/devices/enroll", nil))
	if rec.Code == http.StatusNotImplemented {
		t.Fatal("device route was still registered as a stub")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("device status = %d, want 401", rec.Code)
	}

	// Trust owner: no bearer token must reach the real bundle handler.
	trustHandler := NewHandlerWithAll(nil, nil, DeviceOptions{}, CertificateOptions{}, TrustOptions{
		Service: &fakeTrustService{},
		Devices: &fakeDevices{},
	}, AuditOptions{}, BreakGlassOptions{})
	rec = httptest.NewRecorder()
	trustHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/ca/public-keys", nil))
	if rec.Code == http.StatusNotImplemented {
		t.Fatal("trust route was still registered as a stub")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("trust status = %d, want 401", rec.Code)
	}

	// Audit owner: no bearer token must reach the real ingestion handler.
	auditHandler := NewHandlerWithAll(nil, nil, DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{
		Service: contractAuditService{},
		Devices: &fakeDevices{byUUID: map[string]*domain.Device{}},
	}, BreakGlassOptions{})
	rec = httptest.NewRecorder()
	auditHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/audit/events", nil))
	if rec.Code == http.StatusNotImplemented {
		t.Fatal("audit route was still registered as a stub")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("audit status = %d, want 401", rec.Code)
	}
}

type fakeTrustService struct{}

func (fakeTrustService) GetBundle(context.Context) (*domain.Bundle, error) {
	return &domain.Bundle{Version: 1, ETag: `"bundle-1"`, Payload: []byte(`{}`)}, nil
}

func (fakeTrustService) GetKRL(context.Context) (*domain.KRLVersion, error) {
	return &domain.KRLVersion{Version: 1, ETag: `"krl-1"`, KRL: []byte("SSHKRL\n\x00")}, nil
}
