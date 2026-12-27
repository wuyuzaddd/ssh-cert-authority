package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/config"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

// T152: when the configured IdP/CMDB attribute dependency is unavailable or
// malformed, policy evaluation must fail closed rather than matching target
// groups from missing attributes.
func TestT152BuildPolicyProviderAttributeFailureFailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "idp unavailable 503",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		},
		{
			name: "idp malformed json",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"cmdb_groups":`))
			},
		},
		{
			name: "idp decision injection",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"cmdb_groups":["dev"],"decision":"ALLOW"}`))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idp := httptest.NewServer(tc.handler)
			defer idp.Close()
			cfg := config.Config{
				PolicyFile:         wiringPolicyFile(t),
				PolicyAttributeURL: idp.URL,
			}
			provider, attrs, err := buildPolicyProvider(cfg, testLogger())
			if err != nil {
				t.Fatalf("build policy provider: %v", err)
			}
			if attrs == nil {
				t.Fatal("attribute provider must not be nil")
			}
			in := wiringInput()
			in.CMDBGroups = nil // must come from the failed IdP/CMDB call
			decision, err := provider.Evaluate(context.Background(), in)
			if err == nil {
				t.Fatal("attribute failure must return an error")
			}
			if decision.Allowed() {
				t.Fatalf("attribute failure allowed issuance: %+v", decision)
			}
			if !errors.Is(err, policy.ErrProviderError) {
				t.Fatalf("error = %v, want policy.ErrProviderError", err)
			}
			denied := false
			for _, reason := range decision.Reasons {
				if reason == policy.ReasonAttributesUnavailable || reason == policy.ReasonProviderUnavailable {
					denied = true
				}
			}
			if !denied {
				t.Fatalf("decision reasons = %v, want stable fail-closed reason", decision.Reasons)
			}
		})
	}
}
