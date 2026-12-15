package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

// T121: a malformed/missing/empty LocalGrant grant_id must not emit any
// Grant_ID/Grant_Type/Local_Grant_Status fields (which would violate the
// v1.4.0 conditionals). The rejection still writes ISSUANCE_FAILED with the
// reason in Policy_Reasons.
func TestT121MalformedLocalGrantDoesNotEmitGrantAuditFields(t *testing.T) {
	cases := map[string]func(map[string]any){
		"malformed": func(lg map[string]any) { lg["grant_id"] = "not-a-uuid" },
		"missing":   func(lg map[string]any) { delete(lg, "grant_id") },
		"empty":     func(lg map[string]any) { lg["grant_id"] = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newS5Harness(t, 0)
			h.policy.decision.AutoSignAllowed = true
			grant := h.signedLocalGrant(h.now, h.localGrant(h.now))
			body := createBodyWithGrant(grant)
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			var generic map[string]any
			if err := json.Unmarshal(raw, &generic); err != nil {
				t.Fatal(err)
			}
			mutate(generic["local_grant"].(map[string]any))

			resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
				generic, map[string]string{"Idempotency-Key": "t121-malformed-grant-" + name})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, payload)
			}
			problem := decodeProblem(t, payload)
			if problem.Code != "FORBIDDEN" ||
				!strings.Contains(problem.Detail, policy.ReasonLocalGrantInvalid) ||
				!strings.Contains(problem.Detail, localgrant.ReasonMalformed) {
				t.Fatalf("problem = %+v, want FORBIDDEN with %s/%s",
					problem, policy.ReasonLocalGrantInvalid, localgrant.ReasonMalformed)
			}

			failed := 0
			for _, event := range h.store.Events() {
				var body map[string]any
				if err := json.Unmarshal(event.Payload, &body); err != nil {
					t.Fatal(err)
				}
				if _, ok := body["Grant_ID"]; ok {
					t.Fatalf("%s emitted Grant_ID for malformed grant: %s", event.EventType, event.Payload)
				}
				if _, ok := body["Grant_Type"]; ok {
					t.Fatalf("%s emitted Grant_Type for malformed grant: %s", event.EventType, event.Payload)
				}
				if _, ok := body["Local_Grant_Status"]; ok {
					t.Fatalf("%s emitted Local_Grant_Status for malformed grant: %s", event.EventType, event.Payload)
				}
				if event.EventType != audit.EventTypeIssuanceFailed {
					continue
				}
				failed++
				reasons, _ := body["Policy_Reasons"].([]any)
				joined := make([]string, 0, len(reasons))
				for _, reason := range reasons {
					if text, ok := reason.(string); ok {
						joined = append(joined, text)
					}
				}
				all := strings.Join(joined, ",")
				if !strings.Contains(all, policy.ReasonLocalGrantInvalid) ||
					!strings.Contains(all, localgrant.ReasonMalformed) {
					t.Fatalf("ISSUANCE_FAILED Policy_Reasons = %v, want %s and %s",
						joined, policy.ReasonLocalGrantInvalid, localgrant.ReasonMalformed)
				}
			}
			if failed == 0 {
				t.Fatal("malformed LocalGrant did not write ISSUANCE_FAILED")
			}
		})
	}
}
