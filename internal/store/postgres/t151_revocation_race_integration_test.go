package postgres_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func t151IntegrationRequest(deviceUUID, subjectUUID, account string) *domain.Request {
	req := integrationRequest()
	req.Audit.SubjectUUID = subjectUUID
	req.Audit.SubjectAccount = account
	req.Audit.InitiatorUUID = deviceUUID
	req.RequiredApprovals = 0
	req.AutoSignAuthorized = true
	return req
}

func t151IntegrationCertificate(requestID, serial string, validBefore time.Time) []byte {
	raw, err := json.Marshal(map[string]any{
		"certificate":        "ssh-ed25519-cert-v01@openssh.com AAAA",
		"ca_key_id":          "ca-151",
		"serial":             serial,
		"key_id":             "sshca:" + requestID,
		"principals":         []string{"alice"},
		"valid_after":        validBefore.Add(-time.Hour).Format(time.RFC3339),
		"valid_before":       validBefore.Format(time.RFC3339),
		"fingerprint_sha256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		"certificate_type":   "user",
		"issued_at":          validBefore.Add(-time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		panic(err)
	}
	return raw
}

func t151IntegrationSeedDevice(t *testing.T, store interface {
	CreateDevice(context.Context, *domain.Device) error
}, deviceUUID, subjectUUID string, now time.Time) {
	t.Helper()
	if err := store.CreateDevice(context.Background(), &domain.Device{
		UUID:            deviceUUID,
		Hostname:        "win-alice-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     subjectUUID,
		Revision:        1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}); err != nil {
		t.Fatalf("seed device %s: %v", deviceUUID, err)
	}
}

// T151 real-Postgres proof for the revocation/issuance ordering invariant:
// revocation and standard MarkIssued serialize on the same device advisory
// lock. A committed certificate is always queued into the KRL by revocation;
// a revocation that commits first makes issuance fail closed terminally.
func TestIntegrationT151StandardIssuanceAndDeviceRevokeRace(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
	devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), nil, nil).WithClock(clock)
	trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).WithClock(clock)
	if _, err := trust.AddCAKey(ctx, domain.AddCAKeyInput{
		KeyID: "ca-151", PublicKey: testCAPublicKey(t), Actor: "integration",
	}); err != nil {
		t.Fatal(err)
	}

	// Sequential issued-before-revoke: revocation must queue the serial.
	issuedDevice := "d1510000-0000-4000-8000-000000000001"
	issuedSubject := "11111111-1111-4111-8111-000000000001"
	t151IntegrationSeedDevice(t, store, issuedDevice, issuedSubject, now)
	issuedRequest, _, err := requests.CreateRequest(ctx,
		t151IntegrationRequest(issuedDevice, issuedSubject, "issued@corp.example.com"),
		"t151-sequential-create", "t151-sequential-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := requests.MarkIssued(ctx, issuedRequest.ID, issuedRequest.Revision,
		t151IntegrationCertificate(issuedRequest.ID, "15001", now.Add(5*time.Minute))); err != nil {
		t.Fatalf("mark issued before revoke: %v", err)
	}
	result, _, err := devices.Revoke(ctx, issuedDevice, domain.RevokeInput{
		Reason: "device stolen", Actor: "admin@corp.example.com",
	}, "t151-sequential-revoke", "t151-sequential-revoke-hash")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if result.CertificatesRevoked != 1 || !result.KRLVersionPending {
		t.Fatalf("revoke result = %+v, want one queued certificate", result)
	}

	// Sequential revoke-before-issuance: pending/approved request must fail
	// closed and store no certificate.
	blockedDevice := "d1510000-0000-4000-8000-000000000002"
	blockedSubject := "11111111-1111-4111-8111-000000000002"
	t151IntegrationSeedDevice(t, store, blockedDevice, blockedSubject, now)
	blockedRequest, _, err := requests.CreateRequest(ctx,
		t151IntegrationRequest(blockedDevice, blockedSubject, "blocked@corp.example.com"),
		"t151-blocked-create", "t151-blocked-hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := devices.Revoke(ctx, blockedDevice, domain.RevokeInput{
		Reason: "device stolen", Actor: "admin@corp.example.com",
	}, "t151-blocked-revoke", "t151-blocked-revoke-hash"); err != nil {
		t.Fatal(err)
	}
	err = requests.MarkIssued(ctx, blockedRequest.ID, blockedRequest.Revision,
		t151IntegrationCertificate(blockedRequest.ID, "15002", now.Add(5*time.Minute)))
	if !errors.Is(err, domain.ErrIssuanceDeviceRevoked) {
		t.Fatalf("post-revoke MarkIssued error = %v, want ErrIssuanceDeviceRevoked", err)
	}
	blockedStored, err := requests.GetRequest(ctx, blockedRequest.ID)
	if err != nil {
		t.Fatal(err)
	}
	if blockedStored.Status != domain.StatusFailed || len(blockedStored.Certificate) != 0 {
		t.Fatalf("post-revoke request = %s cert=%s, want FAILED with no certificate",
			blockedStored.Status, blockedStored.Certificate)
	}

	// Concurrent race with real Postgres advisory-lock serialization.
	issuedSerials := []string{"15001"}
	for iteration := 0; iteration < 8; iteration++ {
		deviceUUID := fmt.Sprintf("d1510000-0000-4000-8000-%012d", iteration+10)
		subjectUUID := fmt.Sprintf("11111111-1111-4111-8111-%012d", iteration+10)
		t151IntegrationSeedDevice(t, store, deviceUUID, subjectUUID, now)
		req, _, err := requests.CreateRequest(ctx,
			t151IntegrationRequest(deviceUUID, subjectUUID, fmt.Sprintf("race%d@corp.example.com", iteration)),
			fmt.Sprintf("t151-race-create-%02d", iteration), "t151-race-hash")
		if err != nil {
			t.Fatalf("iteration %d create: %v", iteration, err)
		}
		serial := fmt.Sprintf("%d", 15200+iteration)
		start := make(chan struct{})
		var wg sync.WaitGroup
		var markErr, revokeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			markErr = requests.MarkIssued(ctx, req.ID, req.Revision,
				t151IntegrationCertificate(req.ID, serial, now.Add(5*time.Minute)))
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _, revokeErr = devices.Revoke(ctx, deviceUUID, domain.RevokeInput{
				Reason: "device stolen", Actor: "admin@corp.example.com",
			}, fmt.Sprintf("t151-race-revoke-%02d", iteration), "t151-race-revoke-hash")
		}()
		close(start)
		wg.Wait()
		if revokeErr != nil {
			t.Fatalf("iteration %d revoke: %v", iteration, revokeErr)
		}
		stored, err := requests.GetRequest(ctx, req.ID)
		if err != nil {
			t.Fatal(err)
		}
		switch stored.Status {
		case domain.StatusIssued:
			if markErr != nil {
				t.Fatalf("iteration %d issued with error %v", iteration, markErr)
			}
			var pending int
			if err := store.Pool().QueryRow(ctx,
				`SELECT count(*) FROM pending_revocations WHERE serial = $1 AND device_uuid = $2`,
				serial, deviceUUID).Scan(&pending); err != nil {
				t.Fatal(err)
			}
			if pending != 1 {
				t.Fatalf("iteration %d issued serial %s not queued (rows=%d)", iteration, serial, pending)
			}
			issuedSerials = append(issuedSerials, serial)
		case domain.StatusFailed:
			if !errors.Is(markErr, domain.ErrIssuanceDeviceRevoked) {
				t.Fatalf("iteration %d failed with error %v, want ErrIssuanceDeviceRevoked", iteration, markErr)
			}
			if len(stored.Certificate) != 0 {
				t.Fatalf("iteration %d failed request stored a certificate", iteration)
			}
			var pending int
			if err := store.Pool().QueryRow(ctx,
				`SELECT count(*) FROM pending_revocations WHERE serial = $1`, serial).Scan(&pending); err != nil {
				t.Fatal(err)
			}
			if pending != 0 {
				t.Fatalf("iteration %d failed request queued serial %s", iteration, serial)
			}
		default:
			t.Fatalf("iteration %d unexpected status %s (markErr=%v)", iteration, stored.Status, markErr)
		}
	}

	krl, err := trust.GetKRL(ctx)
	if err != nil {
		t.Fatalf("materialize KRL: %v", err)
	}
	for _, raw := range issuedSerials {
		var serial uint64
		if _, err := fmt.Sscanf(raw, "%d", &serial); err != nil {
			t.Fatal(err)
		}
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], serial)
		if !bytes.Contains(krl.KRL, buf[:]) {
			t.Fatalf("KRL %d missing issued/revoked serial %s", krl.Version, raw)
		}
	}
}
