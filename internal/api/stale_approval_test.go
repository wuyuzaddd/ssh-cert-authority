package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// TestStaleApprovalCapabilityReturns403 exercises the real device sweep and the
// real approval guard: after 30 days without a heartbeat the GUI device loses
// approval capability and the approval API returns 403.
func TestStaleApprovalCapabilityReturns403(t *testing.T) {
	const (
		deviceUUID  = "d0000000-0000-4000-8000-0000000000a1"
		subjectUUID = "c0000000-0000-4000-8000-0000000000a1"
	)

	store := memory.New()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	ca, err := deviceca.NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := devicetoken.NewManager([]byte("0123456789abcdef0123456789abcdef"), devicetoken.TTLs{Device: time.Minute, Admin: time.Minute, Approver: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), ca, tokens).
		WithClock(func() time.Time { return now })
	requests := domain.NewService(store, domain.DefaultConfig()).
		WithClock(func() time.Time { return now })

	enrollmentToken, err := devices.IssueEnrollmentToken(context.Background(), domain.EnrollmentTokenSpec{
		DeviceUUID:     deviceUUID,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjectUUID,
		SubjectAccount: "alice@corp.example.com",
		SubjectType:    domain.SubjectTypeHuman,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "device"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	if _, _, err := devices.Enroll(context.Background(), domain.EnrollInput{
		DeviceUUID:     deviceUUID,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjectUUID,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         csrPEM,
	}, enrollmentToken, "stale-enroll-00000001", "stale-enroll-hash-01"); err != nil {
		t.Fatal(err)
	}

	req := &domain.Request{
		RequestedTTLSeconds: 300,
		Principals:          []string{"alice"},
		PublicKey:           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		Audit: domain.AuditContext{
			ConnectionMode:     domain.ConnectionModeDirect,
			SubjectUUID:        subjectUUID,
			SubjectAccount:     "alice@corp.example.com",
			SubjectType:        domain.SubjectTypeHuman,
			ApproverDeviceUUID: deviceUUID,
			InitiatorUUID:      "33333333-3333-4333-8333-333333333333",
			InitiatorHostname:  "win-alice-01",
			InitiatorIP:        "10.10.20.15",
			InitiatorPlatform:  domain.PlatformWindows,
			TargetUUID:         "44444444-4444-4444-8444-444444444444",
			TargetHostname:     "prod-db-01",
			TargetIP:           "10.0.30.8",
			AppContext:         "ssh",
			AppContextSource:   domain.AppContextSourceDeclared,
		},
		RequiredApprovals: 1,
	}
	if _, _, err := requests.CreateRequest(context.Background(), req, "stale-create-0000001", "stale-create-hash-01"); err != nil {
		t.Fatal(err)
	}

	// 31 days without a heartbeat triggers the 30-day approval-capability sweep.
	now = now.Add(31 * 24 * time.Hour)
	count, err := devices.RevokeStaleApprovalCapability(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("swept %d devices, want 1", count)
	}

	handler := NewHandlerWithServices(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), DeviceOptions{}, CertificateOptions{
		Requests: requests,
		Devices:  devices,
		Policy:   &fakePolicy{},
		Issuer:   &fakeIssuer{},
		ApproverAuth: func(string, string) (ApproverPrincipal, error) {
			return ApproverPrincipal{Account: "alice", DeviceUUID: deviceUUID, AuthMethod: "WINDOWS_HELLO"}, nil
		},
		Clock: testClock{now: func() time.Time { return now }},
	})
	server := httptest.NewServer(handler)
	defer server.Close()

	httpReq, err := http.NewRequest(http.MethodGet, server.URL+"/v1/approvals/pending", nil)
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Authorization", "Bearer approver-token")
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	var problem Problem
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "FORBIDDEN" {
		t.Fatalf("code = %s, want FORBIDDEN", problem.Code)
	}
}
