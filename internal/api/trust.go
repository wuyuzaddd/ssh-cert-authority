package api

import "net/http"

// registerTrustRoutes owns the S6 trust/KRL routes. They stay contract-shaped
// 501 stubs until S6 wires them.
func registerTrustRoutes(mux *http.ServeMux) {
	registerStub(mux, http.MethodGet, "/v1/ca/public-keys")
	registerStub(mux, http.MethodGet, "/v1/revocations/krl")
}
