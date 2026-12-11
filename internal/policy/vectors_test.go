package policy

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

type vectorFile struct {
	Name  string      `json:"name"`
	Input vectorInput `json:"input"`
	Want  vectorWant  `json:"want"`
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
	provider := loadDefaultPolicy(t, nil)
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			decision, err := provider.Evaluate(context.Background(), vector.Input.toInput())
			if err != nil {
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
