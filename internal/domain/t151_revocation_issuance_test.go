package domain_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

func t151SeedDevice(t *testing.T, store *memory.Store, deviceUUID string, now time.Time) *domain.Device {
	t.Helper()
	device := &domain.Device{
		UUID:            deviceUUID,
		Hostname:        "win-alice-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     subjectUUID,
		Revision:        1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := store.CreateDevice(context.Background(), device); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	return device
}

func t151StandardCertificate(t *testing.T, requestID, serial string, validBefore time.Time) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"certificate":        "ssh-ed25519-cert-v01@openssh.com AAAA",
		"ca_key_id":          "ca-2026-01",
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
		t.Fatalf("marshal T151 certificate fixture: %v", err)
	}
	return raw
}

func t151ApprovedStandardRequest(t *testing.T, requests *domain.Service, now time.Time, deviceUUID, keySuffix string) *domain.Request {
	t.Helper()
	req := baseRequest()
	req.Audit.InitiatorUUID = deviceUUID
	created, _, err := requests.CreateRequest(context.Background(), req, "t151-create-"+keySuffix, "t151-hash-"+keySuffix)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	approved, _, err := requests.Decide(context.Background(), created.ID, created.Revision,
		actor(approver1UUID, "alice"), domain.DecisionApprove, "", "t151-decide-"+keySuffix, "t151-decide-hash-"+keySuffix)
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}
	if approved.Status != domain.StatusApproved {
		t.Fatalf("approved status = %s, want APPROVED", approved.Status)
	}
	return approved
}

// A pending standard request approved before device revocation must not issue
// after the revocation commits. The terminal FAILED state must carry no
// certificate and no CERTIFICATE_ISSUED audit event.
func TestT151StandardIssuanceAfterDeviceRevocationFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	store := memory.New()
	clock := func() time.Time { return now }
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
	devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), nil, nil).WithClock(clock)

	t151SeedDevice(t, store, initiatorUUID, now)
	approved := t151ApprovedStandardRequest(t, requests, now, initiatorUUID, "sequential")

	if _, _, err := devices.Revoke(context.Background(), initiatorUUID, domain.RevokeInput{
		Reason: "device stolen", Actor: "admin@corp.example.com",
	}, "t151-revoke-sequential", "t151-revoke-hash"); err != nil {
		t.Fatalf("revoke device: %v", err)
	}

	err := requests.MarkIssued(context.Background(), approved.ID, approved.Revision,
		t151StandardCertificate(t, approved.ID, "15101", now.Add(5*time.Minute)))
	if err == nil {
		t.Fatal("MarkIssued succeeded for a revoked initiator device")
	}
	stored, getErr := requests.GetRequest(context.Background(), approved.ID)
	if getErr != nil {
		t.Fatal(getErr)
	}
	if stored.Status != domain.StatusFailed || stored.Revision != approved.Revision+1 {
		t.Fatalf("stored state = %s/%d, want FAILED/%d", stored.Status, stored.Revision, approved.Revision+1)
	}
	if len(stored.Certificate) != 0 {
		t.Fatalf("failed issuance stored a certificate: %s", stored.Certificate)
	}
	if stored.Failure == nil || stored.Failure.Code != "INTERNAL_ERROR" || stored.Failure.Retryable {
		t.Fatalf("failure = %+v, want non-retryable INTERNAL_ERROR", stored.Failure)
	}
	var issuedEvents, failedEvents int
	for _, event := range store.Events() {
		switch event.EventType {
		case audit.EventTypeCertificateIssued:
			issuedEvents++
		case audit.EventTypeIssuanceFailed:
			failedEvents++
		}
	}
	if issuedEvents != 0 || failedEvents != 1 {
		t.Fatalf("audit events issued=%d failed=%d, want 0/1", issuedEvents, failedEvents)
	}
	if pending := store.PendingRevocations(); len(pending) != 0 {
		t.Fatalf("failed issuance queued revocations: %+v", pending)
	}
}

// Racing MarkIssued against device revocation must serialize on the device
// authority lock: either the certificate commits first and revocation queues
// its serial for the KRL, or revocation commits first and issuance fails closed.
func TestT151StandardIssuanceAndDeviceRevokeRaceNeverLeavesUnrevokedCertificate(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	for iteration := 0; iteration < 20; iteration++ {
		store := memory.New()
		clock := func() time.Time { return now }
		requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
		devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), nil, nil).WithClock(clock)
		deviceUUID := fmt.Sprintf("d1510000-0000-4000-8000-%012d", iteration+1)
		t151SeedDevice(t, store, deviceUUID, now)
		approved := t151ApprovedStandardRequest(t, requests, now, deviceUUID, fmt.Sprintf("%02d", iteration))
		serial := fmt.Sprintf("%d", 15200+iteration)
		markCert := t151StandardCertificate(t, approved.ID, serial, now.Add(5*time.Minute))

		start := make(chan struct{})
		markErrCh := make(chan error, 1)
		go func() {
			<-start
			markErrCh <- requests.MarkIssued(context.Background(), approved.ID, approved.Revision, markCert)
		}()
		revokeErrCh := make(chan error, 1)
		go func() {
			<-start
			_, _, err := devices.Revoke(context.Background(), deviceUUID, domain.RevokeInput{
				Reason: "device stolen", Actor: "admin@corp.example.com",
			}, fmt.Sprintf("t151-race-revoke-%02d", iteration), "t151-race-hash")
			revokeErrCh <- err
		}()
		close(start)
		markErr := <-markErrCh
		revokeErr := <-revokeErrCh
		if revokeErr != nil {
			t.Fatalf("iteration %d revoke error: %v", iteration, revokeErr)
		}
		stored, err := requests.GetRequest(context.Background(), approved.ID)
		if err != nil {
			t.Fatal(err)
		}
		pending := store.PendingRevocations()
		switch stored.Status {
		case domain.StatusIssued:
			if markErr != nil {
				t.Fatalf("iteration %d issued with error %v", iteration, markErr)
			}
			if len(pending) != 1 || pending[0].Serial != serial || pending[0].DeviceUUID != deviceUUID {
				t.Fatalf("iteration %d issued but serial %s not queued: %+v", iteration, serial, pending)
			}
		case domain.StatusFailed:
			if markErr == nil {
				t.Fatalf("iteration %d failed without a MarkIssued error", iteration)
			}
			if len(stored.Certificate) != 0 {
				t.Fatalf("iteration %d failed request stored a certificate", iteration)
			}
			if len(pending) != 0 {
				t.Fatalf("iteration %d failed request queued revocations: %+v", iteration, pending)
			}
		default:
			t.Fatalf("iteration %d unexpected status %s (markErr=%v)", iteration, stored.Status, markErr)
		}
	}
}

// A missing initiating device (for example a dangling/legacy request) is
// treated like a revoked device: standard issuance fails closed terminally.
func TestT151StandardIssuanceMissingDeviceFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	store := memory.New()
	clock := func() time.Time { return now }
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
	approved := t151ApprovedStandardRequest(t, requests, now, initiatorUUID, "missing-device")

	err := requests.MarkIssued(context.Background(), approved.ID, approved.Revision,
		t151StandardCertificate(t, approved.ID, "15102", now.Add(5*time.Minute)))
	if !errors.Is(err, domain.ErrIssuanceDeviceRevoked) {
		t.Fatalf("MarkIssued missing device error = %v, want ErrIssuanceDeviceRevoked", err)
	}
	stored, getErr := requests.GetRequest(context.Background(), approved.ID)
	if getErr != nil {
		t.Fatal(getErr)
	}
	if stored.Status != domain.StatusFailed || stored.Revision != approved.Revision+1 ||
		len(stored.Certificate) != 0 || stored.Failure == nil ||
		stored.Failure.Code != "INTERNAL_ERROR" || stored.Failure.Retryable {
		t.Fatalf("missing-device request = %+v", stored)
	}
	if pending := store.PendingRevocations(); len(pending) != 0 {
		t.Fatalf("missing-device failed issuance queued revocations: %+v", pending)
	}
}

// Renewal is a new request on POST /v1/certificates (same initiator device);
// racing the renewal's MarkIssued against device revocation must preserve the
// same ordering invariant as initial issuance: a committed renewal serial is
// queued by revocation; a revocation-first renewal fails closed.
func TestT151RenewalIssuanceAndDeviceRevokeRaceNeverLeavesUnrevokedCertificate(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	for iteration := 0; iteration < 20; iteration++ {
		store := memory.New()
		clock := func() time.Time { return now }
		requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
		devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), nil, nil).WithClock(clock)
		deviceUUID := fmt.Sprintf("d1520000-0000-4000-8000-%012d", iteration+1)
		t151SeedDevice(t, store, deviceUUID, now)

		initial := t151ApprovedStandardRequest(t, requests, now, deviceUUID, fmt.Sprintf("renew-initial-%02d", iteration))
		initialSerial := fmt.Sprintf("%d", 15300+iteration*2)
		if err := requests.MarkIssued(context.Background(), initial.ID, initial.Revision,
			t151StandardCertificate(t, initial.ID, initialSerial, now.Add(5*time.Minute))); err != nil {
			t.Fatalf("iteration %d initial issuance: %v", iteration, err)
		}
		renewal := t151ApprovedStandardRequest(t, requests, now, deviceUUID, fmt.Sprintf("renew-next-%02d", iteration))
		renewalSerial := fmt.Sprintf("%d", 15301+iteration*2)
		renewalCert := t151StandardCertificate(t, renewal.ID, renewalSerial, now.Add(5*time.Minute))

		start := make(chan struct{})
		markErrCh := make(chan error, 1)
		go func() {
			<-start
			markErrCh <- requests.MarkIssued(context.Background(), renewal.ID, renewal.Revision, renewalCert)
		}()
		revokeErrCh := make(chan error, 1)
		go func() {
			<-start
			_, _, err := devices.Revoke(context.Background(), deviceUUID, domain.RevokeInput{
				Reason: "device stolen", Actor: "admin@corp.example.com",
			}, fmt.Sprintf("t151-renew-race-%02d", iteration), "t151-renew-hash")
			revokeErrCh <- err
		}()
		close(start)
		markErr := <-markErrCh
		if revokeErr := <-revokeErrCh; revokeErr != nil {
			t.Fatalf("iteration %d revoke error: %v", iteration, revokeErr)
		}
		stored, err := requests.GetRequest(context.Background(), renewal.ID)
		if err != nil {
			t.Fatal(err)
		}
		pending := store.PendingRevocations()
		pendingSerials := map[string]bool{}
		for _, rev := range pending {
			pendingSerials[rev.Serial] = true
		}
		if !pendingSerials[initialSerial] {
			t.Fatalf("iteration %d initial serial %s not queued by revocation: %+v", iteration, initialSerial, pending)
		}
		switch stored.Status {
		case domain.StatusIssued:
			if markErr != nil {
				t.Fatalf("iteration %d issued with error %v", iteration, markErr)
			}
			if !pendingSerials[renewalSerial] {
				t.Fatalf("iteration %d issued renewal serial %s not queued: %+v", iteration, renewalSerial, pending)
			}
		case domain.StatusFailed:
			if !errors.Is(markErr, domain.ErrIssuanceDeviceRevoked) {
				t.Fatalf("iteration %d failed with error %v, want ErrIssuanceDeviceRevoked", iteration, markErr)
			}
			if len(stored.Certificate) != 0 || pendingSerials[renewalSerial] {
				t.Fatalf("iteration %d failed renewal cert=%s queued=%v", iteration, stored.Certificate, pendingSerials[renewalSerial])
			}
		default:
			t.Fatalf("iteration %d unexpected renewal status %s (markErr=%v)", iteration, stored.Status, markErr)
		}
	}
}
