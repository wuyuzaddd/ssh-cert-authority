package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const (
	t152RouteDevice  = "d1520000-0000-4000-8000-00000000a001"
	t152RouteSubject = "c1520000-0000-4000-8000-00000000a001"
	t152RouteRequest = "e1520000-0000-4000-8000-000000000001"
)

type t152RouteDevices struct {
	*fakeDevices
	authErr   error
	statusErr error
}

func (d *t152RouteDevices) AuthenticateDevice(ctx context.Context, token, fingerprint string) (*domain.Device, error) {
	if d.authErr != nil {
		return nil, d.authErr
	}
	return d.fakeDevices.AuthenticateDevice(ctx, token, fingerprint)
}

func (d *t152RouteDevices) GetDeviceStatus(_ context.Context, deviceUUID string) (*domain.DeviceStatus, error) {
	if d.statusErr != nil {
		return nil, d.statusErr
	}
	return &domain.DeviceStatus{DeviceUUID: deviceUUID, SubjectUUID: t152RouteSubject}, nil
}

func (d *t152RouteDevices) ListDeviceEvents(_ context.Context, _ string, _ *domain.DeviceEventCursor, _ int) ([]domain.DeviceEvent, error) {
	if d.statusErr != nil {
		return nil, d.statusErr
	}
	return nil, nil
}

func t152RouteFakeDevices() *fakeDevices {
	return &fakeDevices{byUUID: map[string]*domain.Device{
		t152RouteDevice: {
			UUID:         t152RouteDevice,
			Hostname:     "linux-route",
			Platform:     domain.PlatformLinux,
			ClientType:   domain.ClientTypeLinuxHeadless,
			SubjectUUID:  t152RouteSubject,
			MTLSNotAfter: nil,
		},
	}}
}

type t152RouteRequests struct{ err error }

func (s t152RouteRequests) CreateRequest(context.Context, *domain.Request, string, string) (*domain.Request, bool, error) {
	return nil, false, s.err
}

func (s t152RouteRequests) GetRequest(context.Context, string) (*domain.Request, error) {
	return nil, s.err
}

func (s t152RouteRequests) Decide(context.Context, string, int64, domain.Actor, domain.Decision, string, string, string) (*domain.Request, bool, error) {
	return nil, false, s.err
}

func (s t152RouteRequests) MarkIssued(context.Context, string, int64, []byte) error {
	return s.err
}

func (s t152RouteRequests) MarkFailed(context.Context, string, int64, domain.Failure) error {
	return s.err
}

func (s t152RouteRequests) ListPendingRequests(context.Context, string, *domain.RequestCursor, int) ([]*domain.Request, error) {
	return nil, s.err
}

func (s t152RouteRequests) ListApprovals(context.Context, string) ([]domain.Approval, error) {
	return nil, s.err
}

type t152RouteTrust struct{ err error }

func (s t152RouteTrust) GetBundle(context.Context) (*domain.Bundle, error) { return nil, s.err }
func (s t152RouteTrust) GetKRL(context.Context) (*domain.KRLVersion, error) {
	return nil, s.err
}

type t152RouteAudit struct{ err error }

func (s t152RouteAudit) IngestBatch(context.Context, *domain.Device, *audit.ParsedBatch) (*domain.AuditIngestResult, error) {
	return nil, s.err
}

type t152RouteBreakGlass struct{ err error }

func (s t152RouteBreakGlass) Create(context.Context, domain.BreakGlassEntitlementInput, string, string, string) (*domain.BreakGlassEntitlement, bool, error) {
	return nil, false, s.err
}

func (s t152RouteBreakGlass) GetEntitlement(context.Context, string) (*domain.BreakGlassEntitlement, error) {
	return nil, s.err
}

func (s t152RouteBreakGlass) Revoke(context.Context, string, string, string, string, string) (*domain.BreakGlassEntitlementRevocationResponse, bool, error) {
	return nil, false, s.err
}

func t152RequireStorage503(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	problem := decodeProblem(t, rec.Body.Bytes())
	if problem.Code != "SERVICE_UNAVAILABLE" {
		t.Fatalf("code = %s, want SERVICE_UNAVAILABLE", problem.Code)
	}
	body := rec.Body.String()
	for _, leaked := range []string{"supersecret", "dial tcp", "password", "postgres"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("503 response leaked %q: %s", leaked, body)
		}
	}
}

// TestT152StorageUnavailableRoutesFailClosedWithStable503 exercises the real
// routed HTTP handler for every fail-closed storage-unavailable mapping across
// domain, trust, audit and break-glass endpoints. It deliberately goes through
// the external routes instead of calling private problem helpers.
func TestT152StorageUnavailableRoutesFailClosedWithStable503(t *testing.T) {
	storageErr := fmt.Errorf("%w: postgres dial tcp db:5432 password=supersecret", domain.ErrStorageUnavailable)
	okProbe := func(context.Context) error { return nil }
	handlerFor := func(devices DeviceOptions, certs CertificateOptions, trust TrustOptions, auditOpts AuditOptions, breakGlass BreakGlassOptions) http.Handler {
		return NewHandlerWithProbes(Probes{Database: okProbe, Signer: okProbe}, nil,
			devices, certs, trust, auditOpts, breakGlass)
	}
	deviceRequest := func(method, path string, body []byte) *http.Request {
		var reader *strings.Reader
		if body != nil {
			reader = strings.NewReader(string(body))
		}
		var req *http.Request
		if reader != nil {
			req = httptest.NewRequest(method, path, reader)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "t152-route-storage-0001")
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.Header.Set("Authorization", "Bearer dev:"+t152RouteDevice)
		return req
	}

	t.Run("domain device status service failure", func(t *testing.T) {
		devices := &t152RouteDevices{fakeDevices: t152RouteFakeDevices(), statusErr: storageErr}
		h := handlerFor(DeviceOptions{Service: devices}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, deviceRequest(http.MethodGet, "/v1/devices/"+t152RouteDevice, nil))
		t152RequireStorage503(t, rec)
	})

	t.Run("domain device auth failure", func(t *testing.T) {
		devices := &t152RouteDevices{fakeDevices: t152RouteFakeDevices(), authErr: storageErr}
		h := handlerFor(DeviceOptions{Service: devices}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, deviceRequest(http.MethodGet, "/v1/devices/"+t152RouteDevice, nil))
		t152RequireStorage503(t, rec)
	})

	t.Run("domain certificate request failure", func(t *testing.T) {
		devices := &t152RouteDevices{fakeDevices: t152RouteFakeDevices()}
		h := handlerFor(DeviceOptions{}, CertificateOptions{
			Requests: t152RouteRequests{err: storageErr},
			Devices:  devices,
			Policy:   &fakePolicy{},
			Issuer:   &fakeIssuer{},
		}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, deviceRequest(http.MethodGet, "/v1/certificates/"+t152RouteRequest, nil))
		t152RequireStorage503(t, rec)
	})

	t.Run("trust service failure", func(t *testing.T) {
		devices := &t152RouteDevices{fakeDevices: t152RouteFakeDevices()}
		h := handlerFor(DeviceOptions{}, CertificateOptions{}, TrustOptions{
			Service: t152RouteTrust{err: storageErr},
			Devices: devices,
		}, AuditOptions{}, BreakGlassOptions{})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, deviceRequest(http.MethodGet, "/v1/ca/public-keys", nil))
		t152RequireStorage503(t, rec)
	})

	t.Run("trust device auth failure", func(t *testing.T) {
		devices := &t152RouteDevices{fakeDevices: t152RouteFakeDevices(), authErr: storageErr}
		h := handlerFor(DeviceOptions{}, CertificateOptions{}, TrustOptions{
			Service: t152RouteTrust{err: errors.New("unused")},
			Devices: devices,
		}, AuditOptions{}, BreakGlassOptions{})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, deviceRequest(http.MethodGet, "/v1/ca/public-keys", nil))
		t152RequireStorage503(t, rec)
	})

	t.Run("audit ingestion service failure", func(t *testing.T) {
		signer := newT58Signer(t, t58Device1)
		devices := &t152RouteDevices{fakeDevices: &fakeDevices{byUUID: map[string]*domain.Device{
			t58Device1: signer.device(t),
		}}}
		h := handlerFor(DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{
			Service: t152RouteAudit{err: storageErr},
			Devices: devices,
		}, BreakGlassOptions{})
		body := signer.batch(t, t58Batch1, []map[string]any{t58Event(0, 300)})
		req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer dev:"+t58Device1)
		req.Header.Set("Idempotency-Key", "t152-route-audit-0001")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		t152RequireStorage503(t, rec)
	})

	t.Run("audit device auth failure", func(t *testing.T) {
		signer := newT58Signer(t, t58Device1)
		devices := &t152RouteDevices{
			fakeDevices: &fakeDevices{byUUID: map[string]*domain.Device{t58Device1: signer.device(t)}},
			authErr:     storageErr,
		}
		h := handlerFor(DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{
			Service: t152RouteAudit{err: errors.New("unused")},
			Devices: devices,
		}, BreakGlassOptions{})
		req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer dev:"+t58Device1)
		req.Header.Set("Idempotency-Key", "t152-route-audit-0002")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		t152RequireStorage503(t, rec)
	})

	t.Run("break glass read service failure", func(t *testing.T) {
		devices := &t152RouteDevices{fakeDevices: t152RouteFakeDevices()}
		h := handlerFor(DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{
			Service: t152RouteBreakGlass{err: storageErr},
			Devices: devices,
			Admin: func(token string) (string, error) {
				if token == "admin-token" {
					return "admin@corp.example.com", nil
				}
				return "", errors.New("invalid admin token")
			},
		})
		req := httptest.NewRequest(http.MethodGet, "/v1/break-glass/entitlements/bg-20261216-000001", nil)
		req.Header.Set("Authorization", "Bearer admin-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		t152RequireStorage503(t, rec)
	})

	t.Run("break glass device auth failure", func(t *testing.T) {
		devices := &t152RouteDevices{fakeDevices: t152RouteFakeDevices(), authErr: storageErr}
		h := handlerFor(DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{
			Service: t152RouteBreakGlass{err: errors.New("unused")},
			Devices: devices,
			Admin: func(string) (string, error) {
				return "", errors.New("invalid admin token")
			},
		})
		req := httptest.NewRequest(http.MethodGet, "/v1/break-glass/entitlements/bg-20261216-000001", nil)
		req.Header.Set("Authorization", "Bearer dev:"+t152RouteDevice)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		t152RequireStorage503(t, rec)
	})
}

func TestT152CancellationAndTimeoutRoutesAreDistinctFromStorageOutage(t *testing.T) {
	okProbe := func(context.Context) error { return nil }
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantDetail string
	}{
		{"canceled", fmt.Errorf("query: %w", context.Canceled), http.StatusRequestTimeout, "request canceled"},
		{"deadline", fmt.Errorf("query: %w", context.DeadlineExceeded), http.StatusGatewayTimeout, "request timed out"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			devices := &t152RouteDevices{fakeDevices: t152RouteFakeDevices(), statusErr: tc.err}
			h := NewHandlerWithProbes(Probes{Database: okProbe, Signer: okProbe}, nil,
				DeviceOptions{Service: devices}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{})
			req := httptest.NewRequest(http.MethodGet, "/v1/devices/"+t152RouteDevice, nil)
			req.Header.Set("Authorization", "Bearer dev:"+t152RouteDevice)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			problem := decodeProblem(t, rec.Body.Bytes())
			if problem.Code != "SERVICE_UNAVAILABLE" || problem.Detail != tc.wantDetail {
				t.Fatalf("problem = %+v, want detail %q", problem, tc.wantDetail)
			}
		})
	}
}

// TestT152ReadyzRouteFailsClosedAndRedactsProbeErrors goes through the routed
// HTTP handler with failing database/signer probes and asserts a real 503
// problem response without leaking probe internals.
func TestT152ReadyzRouteFailsClosedAndRedactsProbeErrors(t *testing.T) {
	okProbe := func(context.Context) error { return nil }
	cases := []struct {
		name   string
		probes Probes
	}{
		{"database failure", Probes{
			Database: func(context.Context) error { return errors.New("postgres password=supersecret dial tcp") },
			Signer:   okProbe,
		}},
		{"signer failure", Probes{
			Database: okProbe,
			Signer:   func(context.Context) error { return errors.New("openbao token=supersecret") },
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandlerWithProbes(tc.probes, nil, DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("readyz status = %d, want 503: %s", rec.Code, rec.Body.String())
			}
			problem := decodeProblem(t, rec.Body.Bytes())
			if problem.Code != "SERVICE_UNAVAILABLE" || problem.Detail != "service not ready" {
				t.Fatalf("readyz problem = %+v", problem)
			}
			if strings.Contains(rec.Body.String(), "supersecret") {
				t.Fatalf("readyz leaked probe detail: %s", rec.Body.String())
			}
			health := httptest.NewRecorder()
			h.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if health.Code != http.StatusOK {
				t.Fatalf("healthz status = %d, want 200 liveness", health.Code)
			}
		})
	}
}
