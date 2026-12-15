package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

// T123: the real YAMLProvider denies an invalid LocalGrant with only
// LOCAL_GRANT_INVALID. The API must merge the specific verifier failure too,
// keep the HTTP detail and persisted/audited Policy_Reasons identical, and not
// duplicate LOCAL_GRANT_INVALID.
func TestT123YAMLLocalGrantDenialMergesSpecificReason(t *testing.T) {
	const yamlPolicy = `version: "1"
policy_id: t123-yaml-policy
defaults:
  ttl_cap_seconds: 900
required_approvals: 0
auto_sign_allowed: true
target_groups:
  - name: t123-target
    target_uuids:
      - ` + s5Target + `
    principals:
      - alice
`
	provider, err := policy.ParseYAML([]byte(yamlPolicy), nil)
	if err != nil {
		t.Fatalf("parse YAML policy: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*testing.T, *s5Harness, map[string]any)
		reason string
	}{
		{
			name: "malformed",
			mutate: func(_ *testing.T, _ *s5Harness, generic map[string]any) {
				generic["local_grant"].(map[string]any)["grant_id"] = "not-a-uuid"
			},
			reason: localgrant.ReasonMalformed,
		},
		{
			name: "missing",
			mutate: func(_ *testing.T, _ *s5Harness, generic map[string]any) {
				delete(generic["local_grant"].(map[string]any), "grant_id")
			},
			reason: localgrant.ReasonMalformed,
		},
		{
			name: "empty",
			mutate: func(_ *testing.T, _ *s5Harness, generic map[string]any) {
				generic["local_grant"].(map[string]any)["grant_id"] = ""
			},
			reason: localgrant.ReasonMalformed,
		},
		{
			name: "over-24h",
			mutate: func(_ *testing.T, h *s5Harness, generic map[string]any) {
				grant := h.localGrant(h.now)
				grant.ExpiresAt = grant.IssuedAt.Add(24*time.Hour + time.Second)
				signed := h.signedLocalGrant(h.now, grant)
				rawGrant, err := json.Marshal(signed)
				if err != nil {
					t.Fatal(err)
				}
				var grantMap map[string]any
				if err := json.Unmarshal(rawGrant, &grantMap); err != nil {
					t.Fatal(err)
				}
				generic["local_grant"] = grantMap
			},
			reason: localgrant.ReasonLifetimeInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newS5HarnessWithOptions(t, 0, func(opts *CertificateOptions) {
				opts.Policy = provider
			})
			body := createBodyWithGrant(h.signedLocalGrant(h.now, h.localGrant(h.now)))
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			var generic map[string]any
			if err := json.Unmarshal(raw, &generic); err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, h, generic)

			resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
				generic, map[string]string{"Idempotency-Key": "t123-yaml-grant-" + tc.name})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, payload)
			}
			problem := requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

			wantReasons := []string{policy.ReasonLocalGrantInvalid, tc.reason}
			evidence := collectDenialEvidence(t, h)
			requireDeniedAuditShape(t, evidence)
			if !reflect.DeepEqual(evidence.request.PolicyReasons, wantReasons) {
				t.Fatalf("request PolicyReasons = %v, want %v", evidence.request.PolicyReasons, wantReasons)
			}
			if problem.Detail != reasonDetail(wantReasons) {
				t.Fatalf("problem detail = %q, want %q", problem.Detail, reasonDetail(wantReasons))
			}
			// The audit payload must match the persisted request reasons exactly.
			reasons, ok := evidence.issuanceFails["Policy_Reasons"].([]any)
			if !ok || len(reasons) != len(wantReasons) {
				t.Fatalf("ISSUANCE_FAILED Policy_Reasons = %v, want %v",
					evidence.issuanceFails["Policy_Reasons"], wantReasons)
			}
			for i, reason := range reasons {
				if reason != wantReasons[i] {
					t.Fatalf("ISSUANCE_FAILED Policy_Reasons[%d] = %v, want %q", i, reason, wantReasons[i])
				}
			}
		})
	}
}
