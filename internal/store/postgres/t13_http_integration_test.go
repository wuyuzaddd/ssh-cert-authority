package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
)

const (
	t13SubjectUUID  = "11111111-1111-4111-8111-111111111111"
	t13DeviceUUID   = "22222222-2222-4222-8222-222222222222"
	t13ApproverUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	t13TargetUUID   = "33333333-3333-4333-8333-333333333333"
)

// t13Devices is the minimum S5 device surface for the HTTP/Postgres seam. The
// approval and subject rows are intentionally fixed so the test focuses on
// retention and observed-IP persistence.
type t13Devices struct{}

func (t13Devices) Enroll(context.Context, domain.EnrollInput, string, string, string) (*domain.EnrollResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (t13Devices) Revoke(context.Context, string, domain.RevokeInput, string, string) (*domain.RevokeResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (t13Devices) AuthenticateDevice(context.Context, string, string) (*domain.Device, error) {
	return &domain.Device{
		UUID:            t13DeviceUUID,
		Hostname:        "win-alice-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     t13SubjectUUID,
	}, nil
}

func (t13Devices) GetSubject(context.Context, string) (*domain.Subject, error) {
	return &domain.Subject{UUID: t13SubjectUUID, Account: "alice@corp.example.com", Type: domain.SubjectTypeHuman}, nil
}

func (t13Devices) GetDevice(context.Context, string) (*domain.Device, error) {
	return nil, domain.ErrDeviceNotFound
}

func (t13Devices) AuthorizeApprover(context.Context, string) (*domain.Device, error) {
	return &domain.Device{
		UUID:            t13ApproverUUID,
		Hostname:        "win-alice-02",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     t13SubjectUUID,
	}, nil
}

func (t13Devices) RecordApprovalActivity(context.Context, string) error { return nil }

type t13Policy struct{}

func (t13Policy) Evaluate(context.Context, policy.Input) (policy.Decision, error) {
	return policy.Decision{
		Effect:             policy.EffectAllow,
		PolicyID:           "integration-policy",
		Reasons:            []string{"TARGET_GROUP_MATCHED:integration"},
		TTLCap:             5 * time.Minute,
		RequiredApprovals:  1,
		ApproverDeviceUUID: t13ApproverUUID,
	}, nil
}

type t13Issuer struct{}

func (t13Issuer) Issue(context.Context, signer.IssueRequest) (*signer.IssuedCertificate, error) {
	return nil, errors.New("issuer not used")
}

// TestIntegrationT13HTTPRetentionAndObservedIP exercises the real HTTP handler
// over the Postgres repository: observed IP extraction lands in the audit outbox,
// and an expired purged request maps to 410 while an unknown id maps to 404.
func TestIntegrationT13HTTPRetentionAndObservedIP(t *testing.T) {
	store, svc := integrationStore(t)
	resolver, err := api.NewSourceIPResolver([]string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := api.NewHandlerWithServices(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), api.DeviceOptions{}, api.CertificateOptions{
		Requests: svc,
		Devices:  t13Devices{},
		Policy:   t13Policy{},
		Issuer:   t13Issuer{},
		SourceIP: resolver,
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	body := contract.CertificateRequest{
		PublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Audit: contract.AuditContext{
			ConnectionMode:    "DIRECT",
			SubjectUUID:       contract.UUID(t13SubjectUUID),
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       "HUMAN",
			InitiatorUUID:     contract.UUID(t13DeviceUUID),
			InitiatorHostname: "win-alice-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: "WINDOWS",
			TargetUUID:        contract.UUID(t13TargetUUID),
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  "DECLARED",
		},
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/certificates", bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer device-token")
	req.Header.Set("Idempotency-Key", "t13-http-create-0001")
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}

	payloads := t163ReadPayloads(t, store, `
		SELECT payload, payload_compact, payload_encoding
		FROM audit_events
		WHERE request_id = $1 AND event_type = 'REQUEST_RECEIVED'`, string(receipt.RequestID))
	if len(payloads) != 1 {
		t.Fatalf("REQUEST_RECEIVED payloads = %d, want 1", len(payloads))
	}
	var payloadBody map[string]any
	if err := json.Unmarshal(payloads[0], &payloadBody); err != nil {
		t.Fatal(err)
	}
	observed, _ := payloadBody["Observed_Source_IP"].(string)
	observedClass, _ := payloadBody["Observed_IP_Class"].(string)
	if observed != "203.0.113.10" || observedClass != "PUBLIC" {
		t.Fatalf("observed audit = %q/%q, want trusted proxy address", observed, observedClass)
	}

	// Age the request through EXPIRED, then past retention.
	if _, err := store.Pool().Exec(context.Background(),
		`UPDATE certificate_requests SET expires_at = now() - interval '1 second' WHERE request_id = $1`, string(receipt.RequestID)); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.ExpireDue(context.Background(), 10); err != nil || n != 1 {
		t.Fatalf("ExpireDue = %d, %v; want 1, nil", n, err)
	}
	if _, err := store.Pool().Exec(context.Background(),
		`UPDATE certificate_requests SET updated_at = now() - interval '2 hours' WHERE request_id = $1`, string(receipt.RequestID)); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.PurgeExpired(context.Background(), time.Hour, 10); err != nil || n != 1 {
		t.Fatalf("PurgeExpired = %d, %v; want 1, nil", n, err)
	}

	status, bodyBytes := t13Get(t, server.URL, string(receipt.RequestID))
	if status != http.StatusGone {
		t.Fatalf("purged status=%d body=%s, want 410", status, bodyBytes)
	}
	var problem api.Problem
	if err := json.Unmarshal(bodyBytes, &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "REQUEST_EXPIRED" {
		t.Fatalf("problem code = %s, want REQUEST_EXPIRED", problem.Code)
	}

	status, bodyBytes = t13Get(t, server.URL, "99999999-9999-4999-8999-999999999999")
	if status != http.StatusNotFound {
		t.Fatalf("unknown status=%d body=%s, want 404", status, bodyBytes)
	}
	if err := json.Unmarshal(bodyBytes, &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "REQUEST_NOT_FOUND" {
		t.Fatalf("problem code = %s, want REQUEST_NOT_FOUND", problem.Code)
	}
}

func t13Get(t *testing.T, baseURL, requestID string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/v1/certificates/"+requestID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer device-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, payload
}
