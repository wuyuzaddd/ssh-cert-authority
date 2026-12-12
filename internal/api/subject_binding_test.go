package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const (
	s5Subject1Account = "alice@corp.example.com"
	s5Subject2Account = "bob@corp.example.com"
)

// createBodyForDevice builds a certificate request whose Subject and Initiator
// are supplied explicitly so a test can forge either one.
func createBodyForDevice(initiator, subject, subjectAccount string) contract.CertificateRequest {
	body := createBody(s5Approver1)
	body.Audit.InitiatorUUID = contract.UUID(initiator)
	body.Audit.SubjectUUID = contract.UUID(subject)
	body.Audit.SubjectAccount = subjectAccount
	return body
}

func (h *s5Harness) postCertificate(key string, body contract.CertificateRequest, token string) (*http.Response, []byte) {
	h.t.Helper()
	return h.request(http.MethodPost, "/v1/certificates", token, body, map[string]string{"Idempotency-Key": key})
}

func requireDeviceMismatch(t *testing.T, resp *http.Response, payload []byte) {
	t.Helper()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, payload)
	}
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatalf("decode problem: %v (%s)", err, payload)
	}
	if problem.Code != "DEVICE_MISMATCH" {
		t.Fatalf("problem code = %s, want DEVICE_MISMATCH (%s)", problem.Code, payload)
	}
}

func TestCreateRejectsForgedSubjectUUID(t *testing.T) {
	h := newS5Harness(t, 1)
	// Route the approval to Subject 2 so only the Subject binding check can
	// reject the forged Subject, not the approver-ownership check.
	h.policy.decision.ApproverDeviceUUID = s5Approver2
	// The authenticated device belongs to Subject 1, but the body claims
	// Subject 2 (another human's subject).
	body := createBodyForDevice(s5Initiator, s5Subject2, s5Subject2Account)

	resp, payload := h.postCertificate("forged-subject-uuid-1", body, "dev:"+s5Initiator)
	requireDeviceMismatch(t, resp, payload)
}

func TestCreateRejectsForgedSubjectAccount(t *testing.T) {
	h := newS5Harness(t, 1)
	// Subject UUID matches the authenticated device, but the account is another
	// Subject's account.
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject2Account)

	resp, payload := h.postCertificate("forged-subject-acct-1", body, "dev:"+s5Initiator)
	requireDeviceMismatch(t, resp, payload)
}

func TestCreateRejectsForgedInitiator(t *testing.T) {
	h := newS5Harness(t, 1)
	// The device token authenticates Subject 1's initiator, but the body claims
	// another registered device as the Initiator.
	body := createBodyForDevice(s5Approver1, s5Subject1, s5Subject1Account)

	resp, payload := h.postCertificate("forged-initiator-01", body, "dev:"+s5Initiator)
	requireDeviceMismatch(t, resp, payload)
}

func TestCreateRejectsTransportHopStandingInForInitiator(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	// The old code accepted the TransportHop UUID as a substitute for the
	// authenticated Initiator. A hop is a declaration, never the requester.
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	body.Audit.TransportHopIP = "10.10.20.99"

	resp, payload := h.postCertificate("hop-as-initiator-001", body, "dev:"+s5Headless)
	requireDeviceMismatch(t, resp, payload)
}

func TestCreateAllowsAuthenticatedGUIAndAuditsAuthenticatedIdentity(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	// The body cannot choose the audit identity; the CA records the
	// authenticated device's observed hostname and platform instead.
	body.Audit.InitiatorHostname = "forged-host"

	resp, payload := h.postCertificate("gui-normal-binding-1", body, "dev:"+s5Initiator)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}

	event := firstEvent(t, h, audit.EventTypeRequestReceived)
	if event["Subject_UUID"] != s5Subject1 {
		t.Fatalf("Subject_UUID = %v, want %s", event["Subject_UUID"], s5Subject1)
	}
	if event["Subject_Account"] != s5Subject1Account {
		t.Fatalf("Subject_Account = %v, want %s", event["Subject_Account"], s5Subject1Account)
	}
	if event["Initiator_UUID"] != s5Initiator {
		t.Fatalf("Initiator_UUID = %v, want %s", event["Initiator_UUID"], s5Initiator)
	}
	if event["Initiator_Hostname"] != "win-alice-01" {
		t.Fatalf("Initiator_Hostname = %v, want authenticated device hostname", event["Initiator_Hostname"])
	}
	if event["Initiator_Platform"] != "WINDOWS" {
		t.Fatalf("Initiator_Platform = %v, want authenticated device platform", event["Initiator_Platform"])
	}
}

func TestCreateAllowsAuthenticatedHeadlessDevice(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Headless, s5Subject1, s5Subject1Account)
	body.Audit.InitiatorHostname = "linux-01"
	body.Audit.InitiatorPlatform = "LINUX"

	resp, payload := h.postCertificate("headless-normal-01", body, "dev:"+s5Headless)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
}

func TestCreateValidatesTransportHopDeclarationSeparately(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	// A authenticated Initiator still has to supply a complete TransportHop
	// declaration; the hop is never inferred from the token.
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop

	resp, payload := h.postCertificate("incomplete-hop-0001", body, "dev:"+s5Initiator)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s, want 422", resp.StatusCode, payload)
	}
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatalf("decode problem: %v (%s)", err, payload)
	}
	if problem.Code != "VALIDATION_FAILED" {
		t.Fatalf("problem code = %s, want VALIDATION_FAILED", problem.Code)
	}
}

func TestCreateAllowsGUIDeclaredTransportHop(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	body.Audit.TransportHopIP = "10.10.20.99"

	resp, payload := h.postCertificate("gui-declared-hop-01", body, "dev:"+s5Initiator)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}

	event := firstEvent(t, h, audit.EventTypeRequestReceived)
	if event["TransportHop_UUID"] != s5Headless {
		t.Fatalf("TransportHop_UUID = %v, want registered hop %s", event["TransportHop_UUID"], s5Headless)
	}
	if event["TransportHop_Hostname"] != "linux-01" {
		t.Fatalf("TransportHop_Hostname = %v, want registered hostname", event["TransportHop_Hostname"])
	}
	if event["Initiator_UUID"] != s5Initiator {
		t.Fatalf("Initiator_UUID = %v, want authenticated initiator", event["Initiator_UUID"])
	}
}

func TestCreateRejectsUnknownTransportHop(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	// Shape is complete, but the hop UUID is not an enrolled device.
	hop := contract.UUID("99999999-9999-4999-8999-999999999999")
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "unknown-bastion"
	body.Audit.TransportHopIP = "10.10.20.99"

	resp, payload := h.postCertificate("unknown-hop-000001", body, "dev:"+s5Initiator)
	requireDeviceMismatch(t, resp, payload)
}

func TestCreateRejectsForgedTransportHopHostname(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	// The UUID resolves to an enrolled device, but the declared hostname is
	// forged. The registered hostname is authoritative.
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "rogue-bastion"
	body.Audit.TransportHopIP = "10.10.20.99"

	resp, payload := h.postCertificate("forged-hop-host-001", body, "dev:"+s5Initiator)
	requireDeviceMismatch(t, resp, payload)
}

func TestCreateRejectsRevokedTransportHop(t *testing.T) {
	h := newS5Harness(t, 1)
	// Data dictionary rule 9: a revoked device is not a valid registered hop,
	// even though GetDevice itself keeps plain identity semantics.
	revokedAt := time.Date(2026, 12, 9, 7, 0, 0, 0, time.UTC)
	h.devs.byUUID[s5Headless].RevokedAt = &revokedAt
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	body.Audit.TransportHopIP = "10.10.20.99"

	resp, payload := h.postCertificate("revoked-hop-000001", body, "dev:"+s5Initiator)
	requireDeviceMismatch(t, resp, payload)

	// A rejected hop must never be recorded as a valid request hop.
	for _, event := range h.store.Events() {
		if event.EventType == audit.EventTypeRequestReceived {
			t.Fatalf("revoked hop produced a request audit event: %s", event.Payload)
		}
	}
}

func TestCreateMapsTransportHopRepositoryFailureToInternalError(t *testing.T) {
	h := newS5Harness(t, 1)
	// A repository/DB failure is not a declaration mismatch: the client gets a
	// 500 INTERNAL_ERROR from the certificate problem mapper, never 403 or 503.
	h.devs.getDeviceErr = errors.New("database unavailable")
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	body.Audit.TransportHopIP = "10.10.20.99"

	resp, payload := h.postCertificate("hop-repo-failure-1", body, "dev:"+s5Initiator)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", resp.StatusCode, payload)
	}
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatalf("decode problem: %v (%s)", err, payload)
	}
	if problem.Code != "INTERNAL_ERROR" {
		t.Fatalf("problem code = %s, want INTERNAL_ERROR (%s)", problem.Code, payload)
	}
	for _, event := range h.store.Events() {
		if event.EventType == audit.EventTypeRequestReceived {
			t.Fatalf("failed hop lookup produced a request audit event: %s", event.Payload)
		}
	}
}

// hopErrorDevices is an alternate DeviceService that keeps the harness's
// authentication and subject behaviour but makes the TransportHop lookup fail
// with a chosen error. GetDevice is the only hop-facing method, so this isolates
// the repository boundary the mapper has to classify.
type hopErrorDevices struct {
	DeviceService
	err error
}

func (f *hopErrorDevices) GetDevice(context.Context, string) (*domain.Device, error) {
	return nil, f.err
}

func (h *s5Harness) postTransportHop(key string) (*http.Response, []byte) {
	h.t.Helper()
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	body.Audit.TransportHopIP = "10.10.20.99"
	return h.postCertificate(key, body, "dev:"+s5Initiator)
}

// TestCreateMapsTransportHopLookupErrors locks the alternate-DeviceService
// contract: not-found and revoked hops are declaration mismatches (403
// DEVICE_MISMATCH), while an unclassified repository failure stays a 500
// INTERNAL_ERROR and never leaks into 401/403/404.
func TestCreateMapsTransportHopLookupErrors(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{name: "domain not found", err: domain.ErrNotFound, status: http.StatusForbidden, code: "DEVICE_MISMATCH"},
		{name: "device not found", err: domain.ErrDeviceNotFound, status: http.StatusForbidden, code: "DEVICE_MISMATCH"},
		{name: "device revoked", err: domain.ErrDeviceRevoked, status: http.StatusForbidden, code: "DEVICE_MISMATCH"},
		{name: "repository failure", err: errors.New("database unavailable"), status: http.StatusInternalServerError, code: "INTERNAL_ERROR"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
				opts.Devices = &hopErrorDevices{DeviceService: opts.Devices, err: tc.err}
			})

			resp, payload := h.postTransportHop(fmt.Sprintf("hop-lookup-error-%02d", i))
			if resp.StatusCode != tc.status {
				t.Fatalf("status=%d body=%s, want %d", resp.StatusCode, payload, tc.status)
			}
			var problem Problem
			if err := json.Unmarshal(payload, &problem); err != nil {
				t.Fatalf("decode problem: %v (%s)", err, payload)
			}
			if problem.Code != tc.code {
				t.Fatalf("problem code = %s, want %s (%s)", problem.Code, tc.code, payload)
			}
			// A hop rejected during binding must never be persisted as a
			// request or audit event.
			if requests := h.store.Requests(); len(requests) != 0 {
				t.Fatalf("%s wrote %d request row(s): %v", tc.name, len(requests), requests[0].ID)
			}
			for _, event := range h.store.Events() {
				if event.EventType == audit.EventTypeRequestReceived {
					t.Fatalf("%s produced a request audit event: %s", tc.name, event.Payload)
				}
			}
		})
	}
}

// TestCreatePreservesTransportHopSentinelMapping proves the hop mapper only
// classifies lookup failures and leaves already-classified domain sentinels on
// their existing status codes.
func TestCreatePreservesTransportHopSentinelMapping(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{name: "idempotency conflict", err: domain.ErrIdempotencyConflict, status: http.StatusConflict, code: "IDEMPOTENCY_CONFLICT"},
		{name: "revision conflict", err: domain.ErrRevisionConflict, status: http.StatusConflict, code: "REVISION_CONFLICT"},
		{name: "device token invalid", err: domain.ErrDeviceTokenInvalid, status: http.StatusUnauthorized, code: "UNAUTHENTICATED"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
				opts.Devices = &hopErrorDevices{DeviceService: opts.Devices, err: tc.err}
			})

			resp, payload := h.postTransportHop(fmt.Sprintf("hop-sentinel-map-%02d", i))
			if resp.StatusCode != tc.status {
				t.Fatalf("status=%d body=%s, want %d", resp.StatusCode, payload, tc.status)
			}
			var problem Problem
			if err := json.Unmarshal(payload, &problem); err != nil {
				t.Fatalf("decode problem: %v (%s)", err, payload)
			}
			if problem.Code != tc.code {
				t.Fatalf("problem code = %s, want %s (%s)", problem.Code, tc.code, payload)
			}
		})
	}
}

func TestCreateRejectsHopUUIDAsInitiator(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	body.Audit.ConnectionMode = "VIA_TRANSPORT_HOP"
	// The hop is enrolled, but a hop declaration can never stand in for the
	// authenticated Initiator.
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	body.Audit.TransportHopIP = "10.10.20.99"
	body.Audit.InitiatorUUID = contract.UUID(s5Headless)

	resp, payload := h.postCertificate("hop-as-initiator-002", body, "dev:"+s5Initiator)
	requireDeviceMismatch(t, resp, payload)
}

func TestCreateRejectsTransportHopFieldsInDirectMode(t *testing.T) {
	h := newS5Harness(t, 1)
	body := createBodyForDevice(s5Initiator, s5Subject1, s5Subject1Account)
	// DIRECT must not carry any TransportHop_* field (data dictionary rule 9).
	hop := contract.UUID(s5Headless)
	body.Audit.TransportHopUUID = &hop
	body.Audit.TransportHopHostname = "linux-01"
	body.Audit.TransportHopIP = "10.10.20.99"

	resp, payload := h.postCertificate("direct-with-hop-0001", body, "dev:"+s5Initiator)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s, want 422", resp.StatusCode, payload)
	}
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatalf("decode problem: %v (%s)", err, payload)
	}
	if problem.Code != "VALIDATION_FAILED" {
		t.Fatalf("problem code = %s, want VALIDATION_FAILED", problem.Code)
	}
}

func firstEvent(t *testing.T, h *s5Harness, eventType audit.EventType) map[string]any {
	t.Helper()
	for _, event := range h.store.Events() {
		if event.EventType != eventType {
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			t.Fatalf("decode audit payload: %v", err)
		}
		return payload
	}
	t.Fatalf("no %s audit event", eventType)
	return nil
}
