package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	contract "sshca.local/contract"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

const (
	s5GrantID = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
)

func (h *s5Harness) localGrant(now time.Time) contract.LocalGrant {
	h.t.Helper()
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s5PublicKey))
	if err != nil {
		h.t.Fatal(err)
	}
	return contract.LocalGrant{
		GrantID:                    contract.UUID(s5GrantID),
		DeviceUUID:                 contract.UUID(s5Initiator),
		ProcessIdentity:            `C:\Program Files\Microsoft VS Code\Code.exe|4242|2026-12-09T07:55:00Z`,
		TargetUUID:                 contract.UUID(s5Target),
		Principal:                  "alice",
		PublicKeyFingerprintSHA256: ssh.FingerprintSHA256(key),
		IssuedAt:                   now.Add(-5 * time.Minute),
		ExpiresAt:                  now.Add(10 * time.Minute),
	}
}

func (h *s5Harness) signedLocalGrant(now time.Time, grant contract.LocalGrant) *contract.LocalGrant {
	h.t.Helper()
	payload := localgrant.CanonicalPayload(domainGrant(grant))
	grant.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(h.keys[s5Initiator], payload))
	return &grant
}

func domainGrant(in contract.LocalGrant) localgrant.Grant {
	return localgrant.Grant{
		GrantID:                    string(in.GrantID),
		DeviceUUID:                 string(in.DeviceUUID),
		ProcessIdentity:            in.ProcessIdentity,
		TargetUUID:                 string(in.TargetUUID),
		Principal:                  in.Principal,
		PublicKeyFingerprintSHA256: in.PublicKeyFingerprintSHA256,
		IssuedAt:                   in.IssuedAt,
		ExpiresAt:                  in.ExpiresAt,
		Signature:                  in.Signature,
		SignatureKeyID:             in.SignatureKeyID,
	}
}

func createBodyWithGrant(grant *contract.LocalGrant) contract.CertificateRequest {
	body := createBody("")
	body.LocalGrant = grant
	return body
}

func TestLocalGrantAutoSignIssuesCertificate(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision.AutoSignAllowed = true
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	grant := h.signedLocalGrant(now, h.localGrant(now))

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		createBodyWithGrant(grant), map[string]string{"Idempotency-Key": "local-grant-success"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}

	resp, payload = h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll status=%d body=%s", resp.StatusCode, payload)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "ISSUED" || status.Certificate == nil {
		t.Fatalf("expected auto-signed ISSUED certificate, got %+v", status)
	}
	if h.issuer.calls != 1 {
		t.Fatalf("issuer calls = %d, want 1", h.issuer.calls)
	}
	// The LocalGrant never changes the certificate TTL: policy clamps the
	// requested 300 seconds, regardless of the 15 minute grant window.
	if got := h.issuer.lastTTL; got != 300 {
		t.Fatalf("issued TTL = %d, want 300", got)
	}

	input := h.policy.lastInput()
	if !input.LocalGrantPresented || !input.LocalGrantValid {
		t.Fatalf("policy input grant flags = presented:%v valid:%v, want true/true", input.LocalGrantPresented, input.LocalGrantValid)
	}

	var approved, issued bool
	for _, event := range h.store.Events() {
		var body map[string]any
		if err := json.Unmarshal(event.Payload, &body); err != nil {
			t.Fatal(err)
		}
		switch event.EventType {
		case audit.EventTypeApprovalGranted:
			approved = true
			if body["Grant_ID"] != s5GrantID {
				t.Fatalf("Grant_ID = %v, want %s", body["Grant_ID"], s5GrantID)
			}
			if body["Grant_Type"] != "LOCAL_GRANT" {
				t.Fatalf("Grant_Type = %v, want LOCAL_GRANT", body["Grant_Type"])
			}
			if body["Auto_Sign"] != true {
				t.Fatalf("Auto_Sign = %v, want true", body["Auto_Sign"])
			}
		case audit.EventTypeCertificateIssued:
			issued = true
		}
	}
	if !approved || !issued {
		t.Fatalf("audit events approved=%v issued=%v, want both", approved, issued)
	}
}

func TestLocalGrantMismatchIsRejectedAndAudited(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		mutate func(*contract.LocalGrant)
		reason string
	}{
		"expired": {
			mutate: func(g *contract.LocalGrant) {
				g.IssuedAt = now.Add(-20 * time.Minute)
				g.ExpiresAt = now.Add(-time.Minute)
			},
			reason: localgrant.ReasonExpired,
		},
		"wrong device": {
			mutate: func(g *contract.LocalGrant) { g.DeviceUUID = contract.UUID(s5Approver1) },
			reason: localgrant.ReasonDeviceMismatch,
		},
		"wrong target": {
			mutate: func(g *contract.LocalGrant) { g.TargetUUID = contract.UUID(s5Approver1) },
			reason: localgrant.ReasonTargetMismatch,
		},
		"wrong principal": {
			mutate: func(g *contract.LocalGrant) { g.Principal = "root" },
			reason: localgrant.ReasonPrincipalMismatch,
		},
		"wrong fingerprint": {
			mutate: func(g *contract.LocalGrant) {
				g.PublicKeyFingerprintSHA256 = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			},
			reason: localgrant.ReasonFingerprintMismatch,
		},
		"missing signature": {
			mutate: func(g *contract.LocalGrant) { g.Signature = "" },
			reason: localgrant.ReasonSignatureMissing,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newS5Harness(t, 0)
			h.policy.decision.AutoSignAllowed = true
			grant := h.localGrant(now)
			tc.mutate(&grant)
			// Scope and lifetime failures are re-signed so only the rejected
			// binding can explain the denial; the missing-signature case stays
			// unsigned.
			if tc.reason != localgrant.ReasonSignatureMissing {
				signed := h.signedLocalGrant(now, grant)
				grant.Signature = signed.Signature
			}

			resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
				createBodyWithGrant(&grant), map[string]string{"Idempotency-Key": "local-grant-" + strings.ReplaceAll(name, " ", "-")})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, payload)
			}
			problem := decodeProblem(t, payload)
			if problem.Code != "FORBIDDEN" {
				t.Fatalf("code = %s", problem.Code)
			}
			if !strings.Contains(problem.Detail, policy.ReasonLocalGrantInvalid) {
				t.Fatalf("detail = %q, want %s", problem.Detail, policy.ReasonLocalGrantInvalid)
			}
			if !strings.Contains(problem.Detail, tc.reason) {
				t.Fatalf("detail = %q, want reason %s", problem.Detail, tc.reason)
			}
			if h.issuer.calls != 0 {
				t.Fatalf("issuer called %d times for rejected grant", h.issuer.calls)
			}

			var audited bool
			for _, event := range h.store.Events() {
				if event.EventType == audit.EventTypeApprovalGranted || event.EventType == audit.EventTypeCertificateIssued {
					t.Fatalf("unexpected %s event for rejected grant", event.EventType)
				}
				var body map[string]any
				if err := json.Unmarshal(event.Payload, &body); err != nil {
					t.Fatal(err)
				}
				if body["Grant_ID"] == s5GrantID {
					audited = true
					status, _ := body["Local_Grant_Status"].(string)
					if !strings.Contains(status, tc.reason) {
						t.Fatalf("Local_Grant_Status = %q, want reason %s", status, tc.reason)
					}
				}
			}
			if !audited {
				t.Fatal("rejected grant was not recorded in the audit outbox")
			}
		})
	}
}

func TestLocalGrantDoesNotBypassPolicyDeny(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision = policy.Denied("test-policy", policy.ReasonTargetNotAllowed)
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	grant := h.signedLocalGrant(now, h.localGrant(now))

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		createBodyWithGrant(grant), map[string]string{"Idempotency-Key": "local-grant-policy-deny"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	problem := decodeProblem(t, payload)
	if !strings.Contains(problem.Detail, policy.ReasonTargetNotAllowed) {
		t.Fatalf("detail = %q, want policy denial", problem.Detail)
	}
	if h.issuer.calls != 0 {
		t.Fatalf("issuer called %d times after policy denial", h.issuer.calls)
	}
}

func TestLocalGrantAutoSignIdempotentReplayDoesNotResign(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision.AutoSignAllowed = true
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	body := createBodyWithGrant(h.signedLocalGrant(now, h.localGrant(now)))
	headers := map[string]string{"Idempotency-Key": "local-grant-replay"}

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, body, headers)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("first create status=%d body=%s", resp.StatusCode, payload)
	}
	if h.issuer.calls != 1 {
		t.Fatalf("issuer calls after first create = %d, want 1", h.issuer.calls)
	}

	resp, payload = h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, body, headers)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("replay status=%d body=%s", resp.StatusCode, payload)
	}
	if h.issuer.calls != 1 {
		t.Fatalf("idempotent replay re-invoked the issuer: calls=%d, want 1", h.issuer.calls)
	}
}
