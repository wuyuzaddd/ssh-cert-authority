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
	t30ServiceSubject = "99999999-9999-4999-8999-999999999999"
	t30ServiceAccount = "svc_deploy@corp.example.com"
	t30ServiceDevice  = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	t30OwnerSubject   = "11111111-1111-4111-8111-111111111111"
	t30OwnerAccount   = "owner@corp.example.com"
	t30OwnerDevice    = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	t30Target         = "33333333-3333-4333-8333-333333333333"
)

// fixedClock pins CertificateOptions.Clock to one instant while keeping the
// real wait timer.
type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

func (fixedClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// TestIntegrationT30ServiceOwnerHTTPCreateListDecide is the Postgres counterpart
// of the in-memory SERVICE owner routing tests. It exercises the real HTTP
// handlers over the Postgres repository: create resolves the owner as the
// primary approver, the owner sees the request in its pending inbox, and the
// owner can decide it.
func TestIntegrationT30ServiceOwnerHTTPCreateListDecide(t *testing.T) {
	store, svc := integrationStore(t)
	resolver, err := api.NewSourceIPResolver(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	if err := store.CreateDevice(context.Background(), &domain.Device{
		UUID:            t30ServiceDevice,
		Hostname:        "svc-deploy-01",
		Platform:        domain.PlatformLinux,
		ClientType:      domain.ClientTypeLinuxHeadless,
		ApprovalCapable: false,
		SubjectUUID:     t30ServiceSubject,
		Revision:        1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}); err != nil {
		t.Fatalf("seed service device: %v", err)
	}
	requireAssertion := false
	handler := api.NewHandlerWithServices(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), api.DeviceOptions{}, api.CertificateOptions{
		Requests:                 svc,
		Devices:                  t30Devices{},
		Policy:                   t30Policy{},
		Issuer:                   t30Issuer{now: now},
		ApproverAuth:             t30ApproverAuth,
		RequireApprovalAssertion: &requireAssertion,
		SourceIP:                 resolver,
		Clock:                    fixedClock{now: now},
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	body := contract.CertificateRequest{
		PublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg svc-deploy@host",
		TTLSeconds: 300,
		Principals: []string{"deploy"},
		Audit: contract.AuditContext{
			ConnectionMode:    "DIRECT",
			SubjectUUID:       contract.UUID(t30ServiceSubject),
			SubjectAccount:    t30ServiceAccount,
			SubjectType:       "SERVICE",
			InitiatorUUID:     contract.UUID(t30ServiceDevice),
			InitiatorHostname: "svc-deploy-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: "LINUX",
			TargetUUID:        contract.UUID(t30Target),
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  "DECLARED",
		},
	}
	owner := contract.UUID(t30OwnerSubject)
	body.Audit.SubjectOwnerUUID = &owner

	status, payload := t30Request(t, server.URL+"/v1/certificates", "service-token", "t30-http-create-0001", body)
	if status != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", status, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}
	requestID := string(receipt.RequestID)

	// Pending visibility is provided by the Postgres owner predicate.
	status, payload = t30Get(t, server.URL+"/v1/approvals/pending", "owner-token")
	if status != http.StatusOK {
		t.Fatalf("pending status=%d body=%s", status, payload)
	}
	var list contract.PendingApprovalList
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || string(list.Items[0].RequestID) != requestID {
		t.Fatalf("owner inbox = %+v, want request %s", list.Items, requestID)
	}

	// The owner is the primary route, so the decision is eligible immediately.
	decision := contract.ApprovalDecisionRequest{
		Decision:         contract.ApprovalDecision("APPROVE"),
		ExpectedRevision: receipt.Revision,
		Approver: contract.ApproverIdentity{
			Account:         t30OwnerAccount,
			DeviceUUID:      contract.UUID(t30OwnerDevice),
			Hostname:        "win-owner-01",
			IP:              "10.10.20.16",
			AuthMethod:      "WINDOWS_HELLO",
			AuthenticatedAt: now,
		},
	}
	status, payload = t30Request(t, server.URL+"/v1/approvals/"+requestID+"/decision", "owner-token", "t30-http-decide-0001", decision)
	if status != http.StatusOK {
		t.Fatalf("decide status=%d body=%s", status, payload)
	}
	var decided contract.ApprovalDecisionResponse
	if err := json.Unmarshal(payload, &decided); err != nil {
		t.Fatal(err)
	}
	if decided.Status != "ISSUED" || decided.DecidedBy != t30OwnerAccount {
		t.Fatalf("decision response = %+v, want ISSUED by %s", decided, t30OwnerAccount)
	}

	var storedSubject, storedOwner, storedApprover, storedStatus string
	if err := store.Pool().QueryRow(context.Background(), `
		SELECT subject_uuid::text, subject_owner_uuid::text, approver_device_uuid::text, status
		FROM certificate_requests WHERE request_id = $1`, requestID).
		Scan(&storedSubject, &storedOwner, &storedApprover, &storedStatus); err != nil {
		t.Fatal(err)
	}
	if storedSubject != t30ServiceSubject || storedOwner != t30OwnerSubject || storedApprover != t30OwnerDevice {
		t.Fatalf("stored routing = %s/%s/%s, want service/owner/owner-device", storedSubject, storedOwner, storedApprover)
	}
	if storedStatus != string(domain.StatusIssued) {
		t.Fatalf("stored status = %s, want ISSUED", storedStatus)
	}
	var approvalSubject, approvalDevice string
	if err := store.Pool().QueryRow(context.Background(), `
		SELECT approver_subject_uuid::text, approver_device_uuid::text
		FROM approvals WHERE request_id = $1`, requestID).Scan(&approvalSubject, &approvalDevice); err != nil {
		t.Fatal(err)
	}
	if approvalSubject != t30OwnerSubject || approvalDevice != t30OwnerDevice {
		t.Fatalf("approval identity = %s/%s, want owner/owner-device", approvalSubject, approvalDevice)
	}

	status, payload = t30Get(t, server.URL+"/v1/approvals/pending", "owner-token")
	if status != http.StatusOK {
		t.Fatalf("pending-after status=%d body=%s", status, payload)
	}
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 0 {
		t.Fatalf("owner inbox after decision = %+v, want empty", list.Items)
	}
}

type t30Devices struct{}

func (t30Devices) Enroll(context.Context, domain.EnrollInput, string, string, string) (*domain.EnrollResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (t30Devices) Revoke(context.Context, string, domain.RevokeInput, string, string) (*domain.RevokeResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (t30Devices) AuthenticateDevice(_ context.Context, token, _ string) (*domain.Device, error) {
	if token != "service-token" {
		return nil, domain.ErrDeviceTokenInvalid
	}
	return t30ServiceDeviceRecord(), nil
}

func (t30Devices) GetSubject(_ context.Context, subjectUUID string) (*domain.Subject, error) {
	switch subjectUUID {
	case t30ServiceSubject:
		return &domain.Subject{
			UUID:             t30ServiceSubject,
			Account:          t30ServiceAccount,
			Type:             domain.SubjectTypeService,
			OwnerSubjectUUID: t30OwnerSubject,
		}, nil
	case t30OwnerSubject:
		return &domain.Subject{UUID: t30OwnerSubject, Account: t30OwnerAccount, Type: domain.SubjectTypeHuman}, nil
	default:
		return nil, domain.ErrNotFound
	}
}

func (t30Devices) GetDevice(context.Context, string) (*domain.Device, error) {
	return nil, domain.ErrDeviceNotFound
}

func (t30Devices) AuthorizeApprover(_ context.Context, deviceUUID string) (*domain.Device, error) {
	if deviceUUID != t30OwnerDevice {
		return nil, domain.ErrDeviceNotFound
	}
	return t30OwnerDeviceRecord(), nil
}

func (t30Devices) RecordApprovalActivity(context.Context, string) error { return nil }

func t30ServiceDeviceRecord() *domain.Device {
	return &domain.Device{
		UUID:            t30ServiceDevice,
		Hostname:        "svc-deploy-01",
		Platform:        domain.PlatformLinux,
		ClientType:      domain.ClientTypeLinuxHeadless,
		ApprovalCapable: false,
		SubjectUUID:     t30ServiceSubject,
	}
}

func t30OwnerDeviceRecord() *domain.Device {
	return &domain.Device{
		UUID:            t30OwnerDevice,
		Hostname:        "win-owner-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     t30OwnerSubject,
	}
}

func t30ApproverAuth(token, _ string) (api.ApproverPrincipal, error) {
	if token != "owner-token" {
		return api.ApproverPrincipal{}, errors.New("invalid approver token")
	}
	return api.ApproverPrincipal{Account: t30OwnerAccount, DeviceUUID: t30OwnerDevice, AuthMethod: "WINDOWS_HELLO"}, nil
}

type t30Policy struct{}

func (t30Policy) Evaluate(context.Context, policy.Input) (policy.Decision, error) {
	return policy.Decision{
		Effect:                  policy.EffectAllow,
		PolicyID:                "t30-integration-policy",
		Reasons:                 []string{"TARGET_GROUP_MATCHED:t30"},
		TTLCap:                  5 * time.Minute,
		RequiredApprovals:       1,
		ApproverDeviceUUID:      t30OwnerDevice,
		ApproverFallback:        15 * time.Second,
		ApproverFallbackEnabled: true,
	}, nil
}

type t30Issuer struct {
	now time.Time
}

func (i t30Issuer) Issue(_ context.Context, req signer.IssueRequest) (*signer.IssuedCertificate, error) {
	return &signer.IssuedCertificate{
		Certificate:        "ssh-ed25519-cert-v01@openssh.com integration",
		CAKeyID:            "ca-integration",
		Serial:             "1",
		KeyID:              "sshca:" + req.RequestID,
		Principals:         append([]string(nil), req.Principals...),
		ValidAfter:         i.now,
		ValidBefore:        i.now.Add(time.Duration(req.TTLSeconds) * time.Second),
		FingerprintSHA256:  "SHA256:integration",
		CertificateType:    "user",
		CertificatePurpose: req.Purpose,
		IssuedAt:           i.now,
		TTLSeconds:         req.TTLSeconds,
	}, nil
}

func t30Request(t *testing.T, url, token, idempotencyKey string, body any) (int, []byte) {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", idempotencyKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, payload
}

func t30Get(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, payload
}
