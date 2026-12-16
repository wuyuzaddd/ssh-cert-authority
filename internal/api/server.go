// Package api contains the S1 HTTP skeleton for the /v1 service.
//
// The routes and problem envelope match the frozen OpenAPI contract. Device
// enrolment/revocation (S2), certificate/approval flows (S5), trust
// bundle/KRL (S6) and audit ingestion/WORM (S7) are implemented. Keeping the
// routing table here makes each handler implement the contract directly instead
// of inventing a parallel API.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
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
//
// Deprecated: legacy constructor. It wires only the database probe, so the
// signer probe is nil and /readyz intentionally fails closed with 503
// SERVICE_UNAVAILABLE even when ready succeeds. Production callers must build
// the handler with NewHandlerWithProbes (database + signer probes) and pass it
// to NewServerWithHandler.
func NewServer(addr string, ready func(context.Context) error, logger *slog.Logger) *http.Server {
	return NewServerWithHandler(addr, NewHandler(ready, logger))
}

// NewServerWithHandler builds the HTTP server around a pre-built handler.
func NewServerWithHandler(addr string, handler http.Handler) *http.Server {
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
//
// Deprecated: legacy constructor. It wires only the database probe, leaving
// the signer probe nil so /readyz fails closed with 503 SERVICE_UNAVAILABLE;
// use NewHandlerWithProbes for production readiness semantics.
func NewHandler(ready func(context.Context) error, logger *slog.Logger) http.Handler {
	return NewHandlerWithDevices(ready, logger, DeviceOptions{})
}

// NewHandlerWithDevices returns the routed handler with the S2 device
// enrolment/revocation endpoints wired in when opts.Service is non-nil.
//
// Deprecated: legacy constructor. It wires only the database probe, leaving
// the signer probe nil so /readyz always fails closed; use
// NewHandlerWithProbes with both probes configured.
func NewHandlerWithDevices(ready func(context.Context) error, logger *slog.Logger, opts DeviceOptions) http.Handler {
	return NewHandlerWithServices(ready, logger, opts, CertificateOptions{})
}

// NewHandlerWithServices returns the routed handler with S2 device and S5
// certificate/approval endpoints wired in when their services are configured.
// S6 trust routes stay stubs; use NewHandlerWithAll to wire them.
//
// Deprecated: legacy constructor. It wires only the database probe, leaving
// the signer probe nil so /readyz always fails closed; use
// NewHandlerWithProbes with both probes configured.
func NewHandlerWithServices(ready func(context.Context) error, logger *slog.Logger, devices DeviceOptions, certs CertificateOptions) http.Handler {
	return NewHandlerWithAll(ready, logger, devices, certs, TrustOptions{}, AuditOptions{}, BreakGlassOptions{})
}

// Probes configures the internal operational readiness checks used by /readyz.
// Both probes are required; a nil or failing probe fails closed with a 503
// SERVICE_UNAVAILABLE problem. These endpoints are intentionally not part of
// the client OpenAPI contract.
type Probes struct {
	Database func(context.Context) error
	Signer   func(context.Context) error
}

// NewHandlerWithAll returns the routed handler with S2 device, S5
// certificate/approval, S6 trust, S7 audit (POST /v1/audit/events) and S12
// BreakGlass entitlement routes wired when their typed options carry services;
// unconfigured routes stay contract stubs. Options are explicit typed values so
// an unknown or misspelled option is a compile-time error.
//
// Deprecated: legacy constructor. It wires only the database probe, leaving
// the signer probe nil so /readyz always fails closed; use
// NewHandlerWithProbes with both probes configured.
func NewHandlerWithAll(ready func(context.Context) error, logger *slog.Logger, devices DeviceOptions, certs CertificateOptions, trust TrustOptions, auditOpts AuditOptions, breakGlassOpts BreakGlassOptions) http.Handler {
	return NewHandlerWithProbes(Probes{Database: ready}, logger, devices, certs, trust, auditOpts, breakGlassOpts)
}

// NewHandlerWithProbes is NewHandlerWithAll with explicit Postgres and signer
// readiness probes. /healthz remains a pure liveness endpoint. Both probes are
// required in production; a nil probe fails closed, which is the intentional
// behavior for legacy constructors that only wire Database.
func NewHandlerWithProbes(probes Probes, logger *slog.Logger, devices DeviceOptions, certs CertificateOptions, trust TrustOptions, auditOpts AuditOptions, breakGlassOpts BreakGlassOptions) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	if breakGlassOpts.Devices == nil {
		breakGlassOpts.Devices = devices.Service
	}
	if breakGlassOpts.Admin == nil {
		breakGlassOpts.Admin = devices.Admin
	}
	if devices.RequirePeerCert || certs.RequirePeerCert {
		breakGlassOpts.RequirePeerCert = true
	}
	if certs.BreakGlass == nil && breakGlassOpts.Service != nil {
		certs.BreakGlass = breakGlassOpts.Service
	}
	if certs.Clock == nil && breakGlassOpts.Clock != nil {
		certs.Clock = breakGlassOpts.Clock
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !probeReady(r.Context(), probes.Database) || !probeReady(r.Context(), probes.Signer) {
			// Fail closed without echoing dependency errors or secrets.
			writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "service not ready")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ready\n"))
	})

	// Each route owner registers its own endpoints. The central server only
	// composes owners and the health/readiness endpoints; it does not keep a
	// duplicate contract stub list or filter registered paths.
	registerDeviceRoutes(mux, devices, logger)
	registerCertificateRoutes(mux, certs)
	registerTrustRoutes(mux, trust)
	registerAuditRoutes(mux, auditOpts, logger)
	registerBreakGlassRoutes(mux, breakGlassOpts, logger)

	return requestIDMiddleware(mux)
}

func probeReady(parent context.Context, check func(context.Context) error) bool {
	if check == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	return check(ctx) == nil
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
	writeProblemWithErrors(w, r, status, code, detail)
}

// writeProblemWithErrors adds field-level machine codes to the RFC 9457
// envelope. The top-level code must stay inside problem.schema.json's enum;
// callers that need a finer taxonomy put it in errors[].code.
func writeProblemWithErrors(w http.ResponseWriter, r *http.Request, status int, code, detail string, fields ...ProblemField) {
	problem := Problem{
		Type:      "about:blank",
		Title:     http.StatusText(status),
		Status:    status,
		Detail:    detail,
		Instance:  r.URL.Path,
		Code:      code,
		RequestID: requestIDFrom(r.Context()),
		Errors:    fields,
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem)
}
