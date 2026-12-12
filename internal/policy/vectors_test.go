package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"
)

type vectorFile struct {
	Name   string      `json:"name"`
	Policy string      `json:"policy,omitempty"`
	OPA    *vectorOPA  `json:"opa,omitempty"`
	Input  vectorInput `json:"input"`
	Want   vectorWant  `json:"want"`
}

// vectorOPA selects a deterministic OPA guard response. Modes are data so the
// vector file can describe fail-closed cases without embedding Go handlers.
type vectorOPA struct {
	Mode          string `json:"mode"`
	TTLCapSeconds *int64 `json:"ttl_cap_seconds,omitempty"`
}

type vectorInput struct {
	SubjectUUID              string   `json:"subject_uuid"`
	SubjectType              string   `json:"subject_type"`
	IDPGroups                []string `json:"idp_groups"`
	InitiatorUUID            string   `json:"initiator_uuid"`
	InitiatorPlatform        string   `json:"initiator_platform"`
	InitiatorClientType      string   `json:"initiator_client_type"`
	InitiatorApprovalCapable bool     `json:"initiator_approval_capable"`
	TargetUUID               string   `json:"target_uuid"`
	CMDBGroups               []string `json:"cmdb_groups"`
	ConnectionMode           string   `json:"connection_mode"`
	AppContext               string   `json:"app_context"`
	Principals               []string `json:"principals"`
	CertificatePurpose       string   `json:"certificate_purpose"`
	TTLSeconds               int64    `json:"ttl_seconds"`
	LocalGrantPresented      bool     `json:"local_grant_presented"`
	LocalGrantValid          bool     `json:"local_grant_valid"`
	ApproverDeviceUUID       string   `json:"approver_device_uuid"`
}

type vectorWant struct {
	Effect             string `json:"effect"`
	PolicyID           string `json:"policy_id"`
	TTLCapSeconds      int64  `json:"ttl_cap_seconds"`
	RequiredApprovals  int    `json:"required_approvals"`
	AutoSignAllowed    bool   `json:"auto_sign_allowed"`
	ApproverDeviceUUID string `json:"approver_device_uuid"`
	ApproverFallback   int64  `json:"approver_fallback_seconds"`
	SingleDeviceMode   bool   `json:"single_device_mode"`
	Reason             string `json:"reason"`
	Error              bool   `json:"error"`
}

func (v vectorInput) toInput() Input {
	return Input{
		SubjectUUID:              v.SubjectUUID,
		SubjectType:              v.SubjectType,
		IDPGroups:                v.IDPGroups,
		InitiatorUUID:            v.InitiatorUUID,
		InitiatorPlatform:        v.InitiatorPlatform,
		InitiatorClientType:      v.InitiatorClientType,
		InitiatorApprovalCapable: v.InitiatorApprovalCapable,
		TargetUUID:               v.TargetUUID,
		CMDBGroups:               v.CMDBGroups,
		ConnectionMode:           v.ConnectionMode,
		AppContext:               v.AppContext,
		Principals:               v.Principals,
		CertificatePurpose:       v.CertificatePurpose,
		RequestedTTL:             time.Duration(v.TTLSeconds) * time.Second,
		LocalGrantPresented:      v.LocalGrantPresented,
		LocalGrantValid:          v.LocalGrantValid,
		ApproverDeviceUUID:       v.ApproverDeviceUUID,
	}
}

// TestPolicyVectors is the CI-facing vector suite. Vectors are data, not Go
// code, so security review can add cases without editing the evaluator.
func TestPolicyVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vectors []vectorFile
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(vectors) == 0 {
		t.Fatal("no policy vectors")
	}
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			provider := vectorProvider(t, vector)
			decision, err := provider.Evaluate(context.Background(), vector.Input.toInput())
			if vector.Want.Error {
				if err == nil {
					t.Fatal("expected a fail-closed error")
				}
			} else if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if string(decision.Effect) != vector.Want.Effect {
				t.Fatalf("effect = %s, want %s (reasons=%v)", decision.Effect, vector.Want.Effect, decision.Reasons)
			}
			if vector.Want.Reason != "" && !contains(decision.Reasons, vector.Want.Reason) {
				t.Fatalf("reasons = %v, want reason %s", decision.Reasons, vector.Want.Reason)
			}
			if vector.Want.Effect != string(EffectAllow) {
				return
			}
			if decision.PolicyID != vector.Want.PolicyID {
				t.Fatalf("policy id = %q, want %q", decision.PolicyID, vector.Want.PolicyID)
			}
			if decision.TTLCap != time.Duration(vector.Want.TTLCapSeconds)*time.Second {
				t.Fatalf("ttl cap = %v, want %ds", decision.TTLCap, vector.Want.TTLCapSeconds)
			}
			if decision.RequiredApprovals != vector.Want.RequiredApprovals {
				t.Fatalf("required approvals = %d, want %d", decision.RequiredApprovals, vector.Want.RequiredApprovals)
			}
			if decision.AutoSignAllowed != vector.Want.AutoSignAllowed {
				t.Fatalf("auto sign = %v, want %v", decision.AutoSignAllowed, vector.Want.AutoSignAllowed)
			}
			if decision.ApproverDeviceUUID != vector.Want.ApproverDeviceUUID {
				t.Fatalf("approver = %q, want %q", decision.ApproverDeviceUUID, vector.Want.ApproverDeviceUUID)
			}
			if decision.ApproverFallback != time.Duration(vector.Want.ApproverFallback)*time.Second {
				t.Fatalf("fallback = %v, want %ds", decision.ApproverFallback, vector.Want.ApproverFallback)
			}
			if decision.SingleDeviceMode != vector.Want.SingleDeviceMode {
				t.Fatalf("single device = %v, want %v", decision.SingleDeviceMode, vector.Want.SingleDeviceMode)
			}
		})
	}
}

func vectorProvider(t *testing.T, vector vectorFile) Provider {
	t.Helper()
	var yamlProvider *YAMLProvider
	var err error
	if vector.Policy != "" {
		yamlProvider, err = ParseYAML([]byte(vector.Policy), nil)
	} else {
		yamlProvider, err = LoadYAMLFile("testdata/default-policy.yaml", nil)
	}
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	if vector.OPA == nil {
		return yamlProvider
	}
	return NewGuardedProvider(yamlProvider, newVectorOPA(t, *vector.OPA))
}

func newVectorOPA(t *testing.T, spec vectorOPA) *OPAProvider {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch spec.Mode {
		case "http_500":
			w.WriteHeader(http.StatusInternalServerError)
		case "malformed":
			_, _ = io.WriteString(w, `{"result":`)
		case "timeout":
			time.Sleep(200 * time.Millisecond)
			_, _ = io.WriteString(w, `{"result":{"effect":"ALLOW","policy_id":"opa"}}`)
		case "allow":
			ttl := int64(300)
			if spec.TTLCapSeconds != nil {
				ttl = *spec.TTLCapSeconds
			}
			body, _ := json.Marshal(map[string]any{
				"result": map[string]any{
					"effect":                          "ALLOW",
					"policy_id":                       "opa-vector",
					"reasons":                         []string{"OPA_ALLOW"},
					"ttl_cap_seconds":                 ttl,
					"required_approvals":              1,
					"auto_sign_allowed":               false,
					"approver_device_uuid":            approver1,
					"approver_fallback_after_seconds": 15,
					"single_device_mode":              false,
				},
			})
			_, _ = w.Write(body)
		default:
			t.Errorf("unknown OPA vector mode %q", spec.Mode)
		}
	}))
	t.Cleanup(server.Close)
	provider, err := NewOPAProvider(OPAConfig{URL: server.URL, Timeout: 30 * time.Millisecond})
	if err != nil {
		t.Fatalf("OPA provider: %v", err)
	}
	return provider
}

// TestAutoSignReasonVectors pins the complete Policy_Reasons slice for every
// auto-sign / LocalGrant combination. The evaluator's branch shape may change,
// but these reason lists are part of the request and audit contract.
func TestAutoSignReasonVectors(t *testing.T) {
	policyFor := func(t *testing.T, requiredApprovals int, autoSign bool) *YAMLProvider {
		t.Helper()
		doc := fmt.Sprintf(`version: "1"
policy_id: auto-vector
required_approvals: %d
auto_sign_allowed: %t
target_groups:
  - name: prod
    target_uuids: ["%s"]
`, requiredApprovals, autoSign, targetUUID)
		provider, err := ParseYAML([]byte(doc), nil)
		if err != nil {
			t.Fatalf("parse policy: %v", err)
		}
		return provider
	}
	inputFor := func(presented bool) Input {
		in := baseInput()
		in.TargetUUID = targetUUID
		in.ApproverDeviceUUID = approver1
		in.LocalGrantPresented = presented
		in.LocalGrantValid = presented
		return in
	}

	tests := []struct {
		name              string
		requiredApprovals int
		autoSign          bool
		grantPresented    bool
		want              []string
		wantAutoSign      bool
		wantEffect        Effect
	}{
		{
			name:              "auto sign allowed with grant",
			requiredApprovals: 1,
			autoSign:          true,
			grantPresented:    true,
			want:              []string{"TARGET_GROUP_MATCHED:prod", ReasonAutoSignAllowed, ApproverRoutingExplicit},
			wantAutoSign:      true,
			wantEffect:        EffectAllow,
		},
		{
			name:              "auto sign allowed without grant",
			requiredApprovals: 1,
			autoSign:          true,
			grantPresented:    false,
			want:              []string{"TARGET_GROUP_MATCHED:prod", ReasonLocalGrantRequired, ApproverRoutingExplicit},
			wantAutoSign:      false,
			wantEffect:        EffectAllow,
		},
		{
			name:              "auto sign disabled with grant",
			requiredApprovals: 1,
			autoSign:          false,
			grantPresented:    true,
			want:              []string{"TARGET_GROUP_MATCHED:prod", ApproverRoutingExplicit},
			wantAutoSign:      false,
			wantEffect:        EffectAllow,
		},
		{
			name:              "auto sign disabled without grant",
			requiredApprovals: 1,
			autoSign:          false,
			grantPresented:    false,
			want:              []string{"TARGET_GROUP_MATCHED:prod", ApproverRoutingExplicit},
			wantAutoSign:      false,
			wantEffect:        EffectAllow,
		},
		{
			name:              "zero approvals with grant",
			requiredApprovals: 0,
			autoSign:          true,
			grantPresented:    true,
			want:              []string{"TARGET_GROUP_MATCHED:prod", ReasonAutoSignAllowed},
			wantAutoSign:      true,
			wantEffect:        EffectAllow,
		},
		{
			name:              "zero approvals without grant",
			requiredApprovals: 0,
			autoSign:          true,
			grantPresented:    false,
			want:              []string{ReasonLocalGrantRequired},
			wantAutoSign:      false,
			wantEffect:        EffectDeny,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decision, err := policyFor(t, test.requiredApprovals, test.autoSign).Evaluate(context.Background(), inputFor(test.grantPresented))
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if decision.Effect != test.wantEffect {
				t.Fatalf("effect = %s, want %s (reasons=%v)", decision.Effect, test.wantEffect, decision.Reasons)
			}
			if !slices.Equal(decision.Reasons, test.want) {
				t.Fatalf("reasons = %v, want %v", decision.Reasons, test.want)
			}
			if decision.AutoSignAllowed != test.wantAutoSign {
				t.Fatalf("auto sign = %v, want %v", decision.AutoSignAllowed, test.wantAutoSign)
			}
		})
	}
}
