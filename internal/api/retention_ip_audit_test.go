package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func (h *s5Harness) createWithHeaders(key string, headers map[string]string) (*http.Response, []byte) {
	h.t.Helper()
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Idempotency-Key"] = key
	return h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, createBody(s5Approver1), headers)
}

func (h *s5Harness) status(requestID string) (*http.Response, []byte) {
	h.t.Helper()
	return h.request(http.MethodGet, "/v1/certificates/"+requestID, "dev:"+s5Initiator, nil, nil)
}

func decodeAuditPayload(t *testing.T, event audit.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatalf("decode audit payload: %v", err)
	}
	return payload
}

// TestStatusReturnsGoneAfterPurgeAndNotFoundForUnknown locks the HTTP polling
// contract: EXPIRED is queryable until retention cleanup installs the tombstone,
// then polling is 410 REQUEST_EXPIRED. An unknown request stays 404.
func TestStatusReturnsGoneAfterPurgeAndNotFoundForUnknown(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)

	h.advance(3 * time.Minute)
	if n, err := h.svc.ExpireDue(context.Background(), 10); err != nil || n != 1 {
		t.Fatalf("ExpireDue = %d, %v; want 1, nil", n, err)
	}

	resp, payload := h.status(string(receipt.RequestID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expired-before-purge status=%d body=%s, want 200", resp.StatusCode, payload)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != contract.RequestStatusExpired {
		t.Fatalf("status = %s, want EXPIRED", status.Status)
	}

	if n, err := h.svc.PurgeExpired(context.Background(), 30*time.Minute, 10); err != nil || n != 0 {
		t.Fatalf("PurgeExpired inside retention = %d, %v; want 0, nil", n, err)
	}
	h.advance(31 * time.Minute)
	if n, err := h.svc.PurgeExpired(context.Background(), 30*time.Minute, 10); err != nil || n != 1 {
		t.Fatalf("PurgeExpired = %d, %v; want 1, nil", n, err)
	}

	resp, payload = h.status(string(receipt.RequestID))
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("purged status=%d body=%s, want 410", resp.StatusCode, payload)
	}
	if problem := decodeProblem(t, payload); problem.Code != "REQUEST_EXPIRED" {
		t.Fatalf("problem code = %s, want REQUEST_EXPIRED", problem.Code)
	}

	resp, payload = h.status("99999999-9999-4999-8999-999999999999")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown status=%d body=%s, want 404", resp.StatusCode, payload)
	}
	if problem := decodeProblem(t, payload); problem.Code != "REQUEST_NOT_FOUND" {
		t.Fatalf("problem code = %s, want REQUEST_NOT_FOUND", problem.Code)
	}
}

// TestObservedSourceIPTrustsOnlyProxyAndBecomesAuditFact checks both halves of
// the trust boundary: a trusted peer's forwarded address becomes the observed
// fact, an untrusted peer's header is ignored, and body IPs remain declarations.
func TestObservedSourceIPTrustsOnlyProxyAndBecomesAuditFact(t *testing.T) {
	t.Run("trusted reverse proxy", func(t *testing.T) {
		resolver, err := NewSourceIPResolver([]string{"127.0.0.1/32"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
			opts.SourceIP = resolver
		})
		resp, payload := h.createWithHeaders("trusted-proxy-001", map[string]string{
			"X-Forwarded-For": "203.0.113.10",
		})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
		}

		event := firstEvent(t, h, audit.EventTypeRequestReceived)
		assertAuditIP(t, event, "Observed_Source_IP", "203.0.113.10")
		assertAuditIP(t, event, "Declared_Initiator_IP", "10.10.20.15")
		assertAuditIP(t, event, "Initiator_IP", "10.10.20.15")
		assertAuditIP(t, event, "Effective_Public_IP", "203.0.113.10")
		if event["IP_Resolution"] != string(domain.IPResolutionObservedPublicOverPrivate) {
			t.Fatalf("IP_Resolution = %v", event["IP_Resolution"])
		}
		if event["Declared_IP_Class"] != string(domain.IPClassPrivate) || event["Observed_IP_Class"] != string(domain.IPClassPublic) {
			t.Fatalf("IP classes = %v/%v", event["Declared_IP_Class"], event["Observed_IP_Class"])
		}
	})

	t.Run("untrusted peer ignores header and body", func(t *testing.T) {
		resolver, err := NewSourceIPResolver([]string{"10.0.0.0/8"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
			opts.SourceIP = resolver
		})
		body := createBody(s5Approver1)
		// Both header and body claim public addresses; neither is an observed
		// transport fact.
		body.Audit.InitiatorIP = "203.0.113.42"
		resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, body, map[string]string{
			"Idempotency-Key": "untrusted-proxy-01",
			"X-Forwarded-For": "203.0.113.99",
		})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
		}

		event := firstEvent(t, h, audit.EventTypeRequestReceived)
		assertAuditIP(t, event, "Observed_Source_IP", "127.0.0.1")
		assertAuditIP(t, event, "Declared_Initiator_IP", "203.0.113.42")
		assertAuditIP(t, event, "Initiator_IP", "203.0.113.42")
		assertAuditIP(t, event, "Effective_Public_IP", "203.0.113.42")
		if event["IP_Resolution"] != string(domain.IPResolutionDeclaredPublicOverObservedPrivate) {
			t.Fatalf("IP_Resolution = %v", event["IP_Resolution"])
		}
	})
}

// TestObservedIPReconcilesTransportHopEndpoint locks data dictionary §3.5
// rule 5: the observed transport source calibrates the hop, not the Windows
// initiator IP.
func TestObservedIPReconcilesTransportHopEndpoint(t *testing.T) {
	resolver, err := NewSourceIPResolver([]string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.SourceIP = resolver
	})
	body := createBody(s5Approver1)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	body.Audit.InitiatorIP = "198.51.100.5"
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	body.Audit.TransportHopIP = "10.10.20.99"
	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, body, map[string]string{
		"Idempotency-Key": "hop-observed-ip-01",
		"X-Forwarded-For": "203.0.113.10",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}

	event := firstEvent(t, h, audit.EventTypeRequestReceived)
	assertAuditIP(t, event, "Declared_Initiator_IP", "198.51.100.5")
	assertAuditIP(t, event, "Declared_TransportHop_IP", "10.10.20.99")
	assertAuditIP(t, event, "Observed_Source_IP", "203.0.113.10")
	assertAuditIP(t, event, "Effective_Public_IP", "203.0.113.10")
	if event["IP_Resolution"] != string(domain.IPResolutionObservedPublicOverPrivate) {
		t.Fatalf("IP_Resolution = %v", event["IP_Resolution"])
	}
	if event["Declared_IP_Class"] != string(domain.IPClassPrivate) || event["Observed_IP_Class"] != string(domain.IPClassPublic) {
		t.Fatalf("IP classes = %v/%v", event["Declared_IP_Class"], event["Observed_IP_Class"])
	}
}

// TestTransportHopDeclaredIPMayDifferFromObservedSource proves T19 does not
// require TransportHop_IP to equal the registry or the observed source. A hop
// behind NAT/VPN egress legitimately declares its private/VPN address while the
// CA observes a different public source; §3.5 reconciliation records the
// difference instead of rejecting the request.
func TestTransportHopDeclaredIPMayDifferFromObservedSource(t *testing.T) {
	resolver, err := NewSourceIPResolver([]string{"127.0.0.1/32"}, []string{"10.8.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.SourceIP = resolver
	})
	body := createBody(s5Approver1)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	// Declared hop address is on the VPN network; the CA observes the VPN
	// egress public address. They differ and the request must still be accepted.
	body.Audit.TransportHopIP = "10.8.0.5"
	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, body, map[string]string{
		"Idempotency-Key": "hop-nat-vpn-000001",
		"X-Forwarded-For": "203.0.113.44",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status=%d body=%s, want 202 for NAT/VPN hop", resp.StatusCode, payload)
	}

	event := firstEvent(t, h, audit.EventTypeRequestReceived)
	assertAuditIP(t, event, "Declared_TransportHop_IP", "10.8.0.5")
	assertAuditIP(t, event, "Observed_Source_IP", "203.0.113.44")
	assertAuditIP(t, event, "Effective_Public_IP", "203.0.113.44")
	if event["IP_Resolution"] != string(domain.IPResolutionVPNEGressResolved) {
		t.Fatalf("IP_Resolution = %v, want %s", event["IP_Resolution"], domain.IPResolutionVPNEGressResolved)
	}
	if event["Declared_IP_Class"] != string(domain.IPClassVPN) || event["Observed_IP_Class"] != string(domain.IPClassPublic) {
		t.Fatalf("IP classes = %v/%v, want VPN/PUBLIC", event["Declared_IP_Class"], event["Observed_IP_Class"])
	}
}

// TestAuditCarriesPolicyApproverAndPurpose checks the reconstructable audit
// fields required by T13 on every event type.
func TestAuditCarriesPolicyApproverAndPurpose(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	resp, payload := h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll status=%d body=%s", resp.StatusCode, payload)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	resp, payload = h.request(http.MethodPost, "/v1/approvals/"+string(receipt.RequestID)+"/decision", "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, string(receipt.RequestID), "APPROVE", status.Revision), map[string]string{"Idempotency-Key": "audit-decision-1"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
	}

	for _, eventType := range []audit.EventType{
		audit.EventTypeRequestReceived,
		audit.EventTypeApprovalGranted,
		audit.EventTypeCertificateIssued,
	} {
		event := firstEvent(t, h, eventType)
		if event["Policy_ID"] != "test-policy" {
			t.Fatalf("%s Policy_ID = %v", eventType, event["Policy_ID"])
		}
		if event["Policy_Decision"] != "ALLOW" {
			t.Fatalf("%s Policy_Decision = %v", eventType, event["Policy_Decision"])
		}
		reasons, ok := event["Policy_Reasons"].([]any)
		if !ok || len(reasons) == 0 || reasons[0] != "TARGET_GROUP_MATCHED:test" {
			t.Fatalf("%s Policy_Reasons = %#v", eventType, event["Policy_Reasons"])
		}
		if event["Approver_Device_UUID"] != s5Approver1 {
			t.Fatalf("%s Approver_Device_UUID = %v", eventType, event["Approver_Device_UUID"])
		}
		if event["Certificate_Purpose"] != "STANDARD" {
			t.Fatalf("%s Certificate_Purpose = %v", eventType, event["Certificate_Purpose"])
		}
	}
}

func assertAuditIP(t *testing.T, event map[string]any, key, want string) {
	t.Helper()
	if event[key] != want {
		t.Fatalf("%s = %v, want %s", key, event[key], want)
	}
}
