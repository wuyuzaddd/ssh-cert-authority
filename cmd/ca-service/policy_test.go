package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/config"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

const (
	wiringSubjectUUID = "11111111-1111-4111-8111-111111111111"
	wiringTargetUUID  = "33333333-3333-4333-8333-333333333333"
	wiringApprover    = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
)

func wiringPolicyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	data := `version: "1"
policy_id: wiring-test
required_approvals: 1
auto_sign_allowed: false
target_groups:
  - name: cmdb-dev
    cmdb_groups: [dev]
    ttl_cap_seconds: 600
  - name: idp-team
    target_uuids: ["33333333-3333-4333-8333-333333333333"]
    idp_groups: [team-a]
    ttl_cap_seconds: 300
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func wiringInput() policy.Input {
	return policy.Input{
		SubjectUUID:              wiringSubjectUUID,
		SubjectType:              "HUMAN",
		InitiatorUUID:            "22222222-2222-4222-8222-222222222222",
		InitiatorPlatform:        "WINDOWS",
		InitiatorClientType:      "WINDOWS_GUI",
		InitiatorApprovalCapable: true,
		TargetUUID:               wiringTargetUUID,
		CMDBGroups:               []string{"dev"},
		ConnectionMode:           "DIRECT",
		AppContext:               "ssh",
		Principals:               []string{"deploy"},
		CertificatePurpose:       "STANDARD",
		RequestedTTL:             300 * time.Second,
	}
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestBuildPolicyProviderInstallsAttributeProvider(t *testing.T) {
	cfg := config.Config{PolicyFile: wiringPolicyFile(t)}
	provider, attrs, err := buildPolicyProvider(cfg, testLogger())
	if err != nil {
		t.Fatalf("build policy provider: %v", err)
	}
	if provider == nil {
		t.Fatal("policy provider is nil")
	}
	if attrs == nil {
		t.Fatal("attribute provider must never be nil")
	}
	decision, err := provider.Evaluate(context.Background(), wiringInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestBuildPolicyProviderMatchesHTTPAttributes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"cmdb_groups":["dev"]}`)
	}))
	defer server.Close()

	cfg := config.Config{
		PolicyFile:         wiringPolicyFile(t),
		PolicyAttributeURL: server.URL,
	}
	provider, attrs, err := buildPolicyProvider(cfg, testLogger())
	if err != nil {
		t.Fatalf("build policy provider: %v", err)
	}
	if _, ok := attrs.(*policy.HTTPAttributeProvider); !ok {
		t.Fatalf("attribute provider = %T, want HTTP adapter", attrs)
	}
	in := wiringInput()
	in.CMDBGroups = nil
	decision, err := provider.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() {
		t.Fatalf("cmdb group from the attribute provider did not match: %+v", decision)
	}
}

func TestBuildPolicyProviderOPAFailsClosed(t *testing.T) {
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer opa.Close()

	cfg := config.Config{
		PolicyFile:   wiringPolicyFile(t),
		PolicyOPAURL: opa.URL,
	}
	provider, _, err := buildPolicyProvider(cfg, testLogger())
	if err != nil {
		t.Fatalf("build policy provider: %v", err)
	}
	decision, err := provider.Evaluate(context.Background(), wiringInput())
	if err == nil {
		t.Fatal("expected OPA failure to fail closed")
	}
	if decision.Allowed() {
		t.Fatalf("OPA failure allowed the request: %+v", decision)
	}
}

func TestBuildPolicyProviderOPACannotOverrideYAMLDeny(t *testing.T) {
	called := false
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":1,"auto_sign_allowed":false,"approver_device_uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","approver_fallback_after_seconds":15,"single_device_mode":false}}`)
	}))
	defer opa.Close()

	cfg := config.Config{
		PolicyFile:   wiringPolicyFile(t),
		PolicyOPAURL: opa.URL,
	}
	provider, _, err := buildPolicyProvider(cfg, testLogger())
	if err != nil {
		t.Fatalf("build policy provider: %v", err)
	}
	in := wiringInput()
	in.TargetUUID = "99999999-9999-4999-8999-999999999999"
	in.CMDBGroups = nil
	decision, err := provider.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision.Allowed() {
		t.Fatalf("OPA overrode a YAML deny: %+v", decision)
	}
	if called {
		t.Fatal("OPA was consulted even though YAML denied")
	}
}
