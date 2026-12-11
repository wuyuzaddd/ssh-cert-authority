package api

import "net/http"

// registerAuditRoutes owns the S7 audit ingestion route.
func registerAuditRoutes(mux *http.ServeMux) {
	registerStub(mux, http.MethodPost, "/v1/audit/events")
}
