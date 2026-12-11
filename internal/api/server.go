// Package api contains the S1 HTTP skeleton for the /v1 service.
//
// The routes and problem envelope match the frozen OpenAPI contract. Device
// enrolment/revocation (S2) and certificate/approval flows (S5) are implemented;
// trust bundle/KRL (S6) and audit ingestion (S7) still return 501 until their
// owning sessions. Keeping the routing table here makes each handler implement
// the contract directly instead of inventing a parallel API.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// Problem is the RFC 9457 application/problem+json envelope.
type Problem struct {
	Type       string         `json:"type"`
	Title      string         `json:"title"`
	Status     int            `json:"status"`
	Detail     string         `json:"detail,omitempty"`
	Instance   string         `json:"instance,omitempty"`
	Code       string         `json:"code"`
	RequestID  string         `json:"request_id"`
	RetryAfter *int           `json:"retry_after_seconds,omitempty"`
	Errors     []ProblemField `json:"errors,omitempty"`
}

// ProblemField is one field-level validation error.
type ProblemField struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// NewServer builds the HTTP server. ready is used by /readyz to check Postgres.
func NewServer(addr string, ready func(context.Context) error, logger *slog.Logger) *http.Server {
	return NewServerWithHandler(addr, NewHandler(ready, logger), logger)
}

// NewServerWithHandler builds the HTTP server around a pre-built handler.
func NewServerWithHandler(addr string, handler http.Handler, _ *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// NewHandler returns the routed handler without S2 device handlers.
func NewHandler(ready func(context.Context) error, logger *slog.Logger) http.Handler {
	return NewHandlerWithDevices(ready, logger, DeviceOptions{})
}

// NewHandlerWithDevices returns the routed handler with the S2 device
// enrolment/revocation endpoints wired in when opts.Service is non-nil.
func NewHandlerWithDevices(ready func(context.Context) error, logger *slog.Logger, opts DeviceOptions) http.Handler {
	return NewHandlerWithServices(ready, logger, opts, CertificateOptions{})
}

// NewHandlerWithServices returns the routed handler with S2 device and S5
// certificate/approval endpoints wired in when their services are configured.
func NewHandlerWithServices(ready func(context.Context) error, logger *slog.Logger, devices DeviceOptions, certs CertificateOptions) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if ready != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := ready(ctx); err != nil {
				writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "database not ready")
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ready\n"))
	})

	// S2 device endpoints. When not wired, they fall through to the same
	// contract-shaped 501 stubs as the remaining sessions.
	devicesWired := registerDeviceRoutes(mux, devices, logger)
	certWired := registerCertificateRoutes(mux, certs)

	// Contract route surface. Every remaining business handler is S6/S7.
	routes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/v1/certificates"},
		{http.MethodGet, "/v1/certificates/{request_id}"},
		{http.MethodGet, "/v1/approvals/pending"},
		{http.MethodGet, "/v1/approvals/{request_id}"},
		{http.MethodPost, "/v1/approvals/{request_id}/decision"},
		{http.MethodGet, "/v1/ca/public-keys"},
		{http.MethodGet, "/v1/revocations/krl"},
		{http.MethodPost, "/v1/devices/enroll"},
		{http.MethodPost, "/v1/devices/{device_uuid}/revoke"},
		{http.MethodPost, "/v1/audit/events"},
	}
	for _, route := range routes {
		if devicesWired && (route.path == "/v1/devices/enroll" || route.path == "/v1/devices/{device_uuid}/revoke") {
			continue
		}
		if certWired && strings.HasPrefix(route.path, "/v1/certificates") {
			continue
		}
		if certWired && certs.Devices != nil && certs.ApproverAuth != nil && strings.HasPrefix(route.path, "/v1/approvals") {
			continue
		}
		method, path := route.method, route.path
		mux.HandleFunc(method+" "+path, func(w http.ResponseWriter, r *http.Request) {
			logger.Debug("v1 handler not implemented yet", "method", method, "path", r.URL.Path)
			writeProblem(w, r, http.StatusNotImplemented, "INTERNAL_ERROR",
				"endpoint is part of the frozen contract but its business handler lands in a later session")
		})
	}

	return requestIDMiddleware(mux)
}

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			id, err := domain.NewUUIDv4()
			if err != nil {
				id = "unknown"
			}
			requestID = id
		}
		w.Header().Set("X-Request-ID", requestID)
		ctx := context.WithValue(r.Context(), requestIDKey{}, requestID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type requestIDKey struct{}

func requestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

func writeProblem(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	problem := Problem{
		Type:      "about:blank",
		Title:     http.StatusText(status),
		Status:    status,
		Detail:    detail,
		Instance:  r.URL.Path,
		Code:      code,
		RequestID: requestIDFrom(r.Context()),
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem)
}
