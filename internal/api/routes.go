package api

import "net/http"

// registerStub mounts the contract-shaped 501 used by sessions that have not
// wired their handlers yet. Route owners call it for their own paths.
func registerStub(mux *http.ServeMux, method, path string) {
	mux.HandleFunc(method+" "+path, func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, http.StatusNotImplemented, "INTERNAL_ERROR",
			"endpoint is part of the frozen contract but its business handler lands in a later session")
	})
}
