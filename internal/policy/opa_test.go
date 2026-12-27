package policy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOPAProviderAllow(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		var payload struct {
			Input opaInput `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if payload.Input.TargetUUID != targetUUID || payload.Input.Principals[0] != "deploy" {
			t.Errorf("unexpected input: %+v", payload.Input)
		}
		_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa-v1","reasons":["prod"],"ttl_cap_seconds":300,"required_approvals":1,"auto_sign_allowed":false,"approver_device_uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","approver_fallback_after_seconds":15,"single_device_mode":false}}`)
	}))
	defer server.Close()

	provider, err := NewOPAProvider(OPAConfig{URL: server.URL})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() || decision.PolicyID != "opa-v1" {
		t.Fatalf("decision = %+v", decision)
	}
	if decision.TTLCap != 300*time.Second || decision.RequiredApprovals != 1 {
		t.Fatalf("decision = %+v", decision)
	}
	if decision.ApproverFallback != 15*time.Second || decision.SingleDeviceMode {
		t.Fatalf("routing fields = %+v", decision)
	}
}

func TestOPAProviderDeny(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"result":{"effect":"DENY","policy_id":"opa-v1","reasons":["target outside allowlist"]}}`)
	}))
	defer server.Close()
	provider, _ := NewOPAProvider(OPAConfig{URL: server.URL})

	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision.Effect != EffectDeny || !contains(decision.Reasons, "target outside allowlist") {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestOPAProviderFailClosed(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "http 500",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
		},
		{
			name: "malformed json",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"result":`)
			},
		},
		{
			name: "missing result",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{}`)
			},
		},
		{
			name: "invalid effect",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"result":{"effect":"MAYBE","policy_id":"opa"}}`)
			},
		},
		{
			name: "deny without reasons",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"result":{"effect":"DENY","policy_id":"opa"}}`)
			},
		},
		{
			name: "allow without ttl",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","required_approvals":1}}`)
			},
		},
		{
			name: "allow without approver",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":1,"single_device_mode":false,"approver_fallback_after_seconds":15}}`)
			},
		},
		{
			name: "allow without single device mode",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":0,"approver_fallback_after_seconds":15}}`)
			},
		},
		{
			name: "allow without fallback",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":0,"single_device_mode":false}}`)
			},
		},
		{
			name: "ttl above hard cap",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":3601,"required_approvals":0}}`)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			defer server.Close()
			provider, _ := NewOPAProvider(OPAConfig{URL: server.URL})
			decision, err := provider.Evaluate(context.Background(), baseInput())
			if err == nil {
				t.Fatalf("expected fail-closed error")
			}
			if !errors.Is(err, ErrProviderError) {
				t.Fatalf("error = %v, want ErrProviderError", err)
			}
			assertDenied(t, decision, ReasonProviderUnavailable)
		})
	}
}

func TestOPAProviderTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":0,"approver_fallback_after_seconds":15,"single_device_mode":false}}`)
	}))
	defer server.Close()
	provider, _ := NewOPAProvider(OPAConfig{URL: server.URL, Timeout: 30 * time.Millisecond})

	start := time.Now()
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err == nil {
		t.Fatalf("expected timeout error")
	}
	if time.Since(start) > 150*time.Millisecond {
		t.Fatalf("timeout was not enforced: %v", time.Since(start))
	}
	assertDenied(t, decision, ReasonProviderUnavailable)
	if len(decision.Reasons) != 1 {
		t.Fatalf("provider failure must expose only the stable reason code, got %v", decision.Reasons)
	}
}

func TestOPAProviderRequestHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test" {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":0,"approver_fallback_after_seconds":15,"single_device_mode":false}}`)
	}))
	defer server.Close()
	provider, err := NewOPAProvider(OPAConfig{
		URL:     server.URL,
		Headers: map[string]string{"Authorization": "Bearer test"},
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err := provider.Evaluate(context.Background(), baseInput()); err != nil {
		t.Fatalf("evaluate: %v", err)
	}
}

func TestOPAProviderIgnoresUnknownResponseFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":0,"approver_fallback_after_seconds":15,"single_device_mode":false,"future_field":true}}`)
	}))
	defer server.Close()
	provider, err := NewOPAProvider(OPAConfig{URL: server.URL})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !decision.Allowed() {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestOPAProviderRejectsOversizeResponse(t *testing.T) {
	body := strings.Repeat(" ", 1024*1024) + `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":0,"approver_fallback_after_seconds":15,"single_device_mode":false}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	provider, err := NewOPAProvider(OPAConfig{URL: server.URL})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err == nil {
		t.Fatal("expected size limit error")
	}
	if !errors.Is(err, ErrProviderError) {
		t.Fatalf("error = %v, want ErrProviderError", err)
	}
	assertDenied(t, decision, ReasonProviderUnavailable)
}

func TestOPAProviderZeroValueFailsClosed(t *testing.T) {
	var provider OPAProvider
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if err == nil {
		t.Fatal("expected uninitialized provider error")
	}
	if !errors.Is(err, ErrProviderError) {
		t.Fatalf("error = %v, want ErrProviderError", err)
	}
	if decision.Effect != EffectDeny || !contains(decision.Reasons, ReasonProviderUnavailable) {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestOPAProviderRequiresURL(t *testing.T) {
	if _, err := NewOPAProvider(OPAConfig{}); err == nil {
		t.Fatal("expected URL validation error")
	}
}

func TestOPAProviderInputValidation(t *testing.T) {
	provider, err := NewOPAProvider(OPAConfig{URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	in := baseInput()
	in.TargetUUID = "not-a-uuid"
	decision, err := provider.Evaluate(context.Background(), in)
	if err == nil {
		t.Fatal("expected validation error")
	}
	assertDenied(t, decision, ReasonInvalidInput)
	if !errors.Is(err, ErrProviderError) {
		t.Fatalf("error = %v, want ErrProviderError", err)
	}
}

func TestOPAProviderIncludesAttributes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Input opaInput `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if len(payload.Input.CMDBGroups) != 1 || payload.Input.CMDBGroups[0] != "dev" {
			t.Errorf("cmdb groups = %v", payload.Input.CMDBGroups)
		}
		if len(payload.Input.IDPGroups) != 1 || payload.Input.IDPGroups[0] != "team-a" {
			t.Errorf("idp groups = %v", payload.Input.IDPGroups)
		}
		_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa","ttl_cap_seconds":300,"required_approvals":0,"approver_fallback_after_seconds":15,"single_device_mode":false}}`)
	}))
	defer server.Close()
	provider, err := NewOPAProvider(OPAConfig{
		URL: server.URL,
		Attributes: StaticAttributeProvider{
			BySubject: map[string]Attributes{subjectUUID: {IDPGroups: []string{"team-a"}}},
			ByTarget:  map[string]Attributes{targetUUID: {CMDBGroups: []string{"dev"}}},
		},
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err := provider.Evaluate(context.Background(), baseInput()); err != nil {
		t.Fatalf("evaluate: %v", err)
	}
}

func TestOPAProviderPolicyIDFallback(t *testing.T) {
	provider, err := NewOPAProvider(OPAConfig{URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	decision, _ := provider.Evaluate(context.Background(), baseInput())
	if decision.PolicyID != "opa" {
		t.Fatalf("policy id = %q, want opa", decision.PolicyID)
	}
}

func TestT152OPAProviderFailureReasonsAreStableAndRedacted(t *testing.T) {
	secretURL := "http://user:super-secret-password@opa.internal:8181/v1/data/sshca/decision"
	provider, err := NewOPAProvider(OPAConfig{
		URL: secretURL,
		Client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("Post " + secretURL + ": dial tcp Authorization: Bearer provider-token")
		})},
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	decision, err := provider.Evaluate(context.Background(), baseInput())
	if !errors.Is(err, ErrProviderError) {
		t.Fatalf("error = %v, want ErrProviderError", err)
	}
	if decision.Effect != EffectDeny || len(decision.Reasons) != 1 || decision.Reasons[0] != ReasonProviderUnavailable {
		t.Fatalf("decision = %+v, want only stable %s", decision, ReasonProviderUnavailable)
	}
	for _, secret := range []string{"super-secret-password", "provider-token", "opa.internal"} {
		for _, reason := range decision.Reasons {
			if strings.Contains(reason, secret) {
				t.Fatalf("decision reason leaked %q: %v", secret, decision.Reasons)
			}
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
