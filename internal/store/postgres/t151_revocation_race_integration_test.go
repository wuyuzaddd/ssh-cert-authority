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

func t151IntegrationCertificate(t *testing.T, requestID, serial string, validBefore time.Time) []byte {
	t.Helper()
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
		t.Fatalf("marshal T151 certificate fixture: %v", err)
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
		t151IntegrationCertificate(t, issuedRequest.ID, "15001", now.Add(5*time.Minute))); err != nil {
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
		t151IntegrationCertificate(t, blockedRequest.ID, "15002", now.Add(5*time.Minute)))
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
		markCert := t151IntegrationCertificate(t, req.ID, serial, now.Add(5*time.Minute))
		start := make(chan struct{})
		var wg sync.WaitGroup
		var markErr, revokeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			markErr = requests.MarkIssued(ctx, req.ID, req.Revision, markCert)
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

func t151IntegrationBreakGlassCertificate(t *testing.T, requestID, entitlementID, serial string, validBefore time.Time) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"certificate":                "ssh-ed25519-cert-v01@openssh.com AAAA",
		"ca_key_id":                  "ca-151",
		"serial":                     serial,
		"key_id":                     "sshca:" + requestID,
		"principals":                 []string{"alice"},
		"valid_after":                validBefore.Add(-30 * time.Second).Format(time.RFC3339),
		"valid_before":               validBefore.Format(time.RFC3339),
		"fingerprint_sha256":         "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		"certificate_type":           "user",
		"certificate_purpose":        "BREAK_GLASS_CACHE",
		"break_glass_entitlement_id": entitlementID,
		"issued_at":                  validBefore.Add(-time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("marshal T151 BreakGlass certificate fixture: %v", err)
	}
	return raw
}

func t151IntegrationPendingRequest(deviceUUID, subjectUUID, account string) *domain.Request {
	req := integrationRequest()
	req.Audit.SubjectUUID = subjectUUID
	req.Audit.SubjectAccount = account
	req.Audit.InitiatorUUID = deviceUUID
	req.RequiredApprovals = 1
	return req
}

func t151IntegrationBreakGlassRequest(entitlementID, deviceUUID, subjectUUID, account string) *domain.Request {
	req := integrationRequest()
	req.RequestedTTLSeconds = 3600
	req.CertificatePurpose = domain.PurposeBreakGlassCache
	req.BreakGlassEntitlementID = entitlementID
	req.RequiredApprovals = 0
	req.EntitlementApproved = true
	req.AutoSignAuthorized = false
	req.Audit.SubjectUUID = subjectUUID
	req.Audit.SubjectAccount = account
	req.Audit.InitiatorUUID = deviceUUID
	req.PolicyID = "integration-t151-bg"
	req.PolicyDecision = "ALLOW"
	req.PolicyReasons = []string{"BREAK_GLASS_ALLOWED"}
	req.PolicyTTLCapSeconds = 86400
	return req
}

// T151 race coverage beyond initial STANDARD requests: concurrent standard
// renewal, BREAK_GLASS_CACHE renewal, device revocation and retention
// cleanup/expiry/purge on real Postgres transactions.
func TestIntegrationT151RenewalBreakGlassAndCleanupRace(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
	devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), nil, nil).WithClock(clock)
	breakGlass := domain.NewBreakGlassService(store, nil).WithClock(clock)
	trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).WithClock(clock)
	if _, err := trust.AddCAKey(ctx, domain.AddCAKeyInput{
		KeyID: "ca-151", PublicKey: testCAPublicKey(t), Actor: "integration",
	}); err != nil {
		t.Fatal(err)
	}
	expireDue := domain.NewService(store, domain.DefaultConfig()).WithClock(func() time.Time { return now.Add(3 * time.Hour) })
	purge := domain.NewService(store, domain.DefaultConfig()).WithClock(func() time.Time { return now.Add(48 * time.Hour) })

	const subjectUUID = "11111111-1111-4111-8111-000000000151"
	ent, _, err := breakGlass.Create(ctx, domain.BreakGlassEntitlementInput{
		SubjectUUID: subjectUUID,
		TargetUUIDs: []string{"33333333-3333-4333-8333-333333333333"},
		TTLSeconds:  86400,
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		ApprovedBy:  "alice.admin@corp.example.com",
		Reason:      "T151 renewal/cleanup race",
	}, "admin@corp.example.com", "t151-cleanup-race-entitlement", "t151-cleanup-race-entitlement-hash")
	if err != nil {
		t.Fatal(err)
	}

	for iteration := 0; iteration < 4; iteration++ {
		deviceUUID := fmt.Sprintf("d1510000-0000-4000-8000-%012d", iteration+100)
		account := fmt.Sprintf("renew%d@corp.example.com", iteration)
		t151IntegrationSeedDevice(t, store, deviceUUID, subjectUUID, now)

		initialReq, _, err := requests.CreateRequest(ctx,
			t151IntegrationRequest(deviceUUID, subjectUUID, account),
			fmt.Sprintf("t151-init-create-%02d", iteration), "t151-init-hash")
		if err != nil {
			t.Fatalf("iteration %d create initial: %v", iteration, err)
		}
		initialSerial := fmt.Sprintf("%d", 15400+iteration*4)
		if err := requests.MarkIssued(ctx, initialReq.ID, initialReq.Revision,
			t151IntegrationCertificate(t, initialReq.ID, initialSerial, now.Add(5*time.Minute))); err != nil {
			t.Fatalf("iteration %d initial issuance: %v", iteration, err)
		}
		renewalReq, _, err := requests.CreateRequest(ctx,
			t151IntegrationRequest(deviceUUID, subjectUUID, account),
			fmt.Sprintf("t151-renew-create-%02d", iteration), "t151-renew-hash")
		if err != nil {
			t.Fatalf("iteration %d create renewal: %v", iteration, err)
		}
		renewalSerial := fmt.Sprintf("%d", 15401+iteration*4)

		bgInitialReq, _, err := requests.CreateRequest(ctx,
			t151IntegrationBreakGlassRequest(ent.EntitlementID, deviceUUID, subjectUUID, account),
			fmt.Sprintf("t151-bg-init-create-%02d", iteration), "t151-bg-init-hash")
		if err != nil {
			t.Fatalf("iteration %d create bg initial: %v", iteration, err)
		}
		bgInitialSerial := fmt.Sprintf("%d", 15402+iteration*4)
		if err := requests.MarkIssued(ctx, bgInitialReq.ID, bgInitialReq.Revision,
			t151IntegrationBreakGlassCertificate(t, bgInitialReq.ID, ent.EntitlementID, bgInitialSerial, now.Add(6*time.Hour))); err != nil {
			t.Fatalf("iteration %d bg initial issuance: %v", iteration, err)
		}
		bgRenewalReq, _, err := requests.CreateRequest(ctx,
			t151IntegrationBreakGlassRequest(ent.EntitlementID, deviceUUID, subjectUUID, account),
			fmt.Sprintf("t151-bg-renew-create-%02d", iteration), "t151-bg-renew-hash")
		if err != nil {
			t.Fatalf("iteration %d create bg renewal: %v", iteration, err)
		}
		bgRenewalSerial := fmt.Sprintf("%d", 15403+iteration*4)

		pendingReq, _, err := requests.CreateRequest(ctx,
			t151IntegrationPendingRequest(deviceUUID, subjectUUID, account),
			fmt.Sprintf("t151-cleanup-create-%02d", iteration), "t151-cleanup-hash")
		if err != nil {
			t.Fatalf("iteration %d create cleanup pending: %v", iteration, err)
		}

		renewalCert := t151IntegrationCertificate(t, renewalReq.ID, renewalSerial, now.Add(5*time.Minute))
		bgRenewalCert := t151IntegrationBreakGlassCertificate(t, bgRenewalReq.ID, ent.EntitlementID, bgRenewalSerial, now.Add(6*time.Hour))
		var (
			markErr, bgErr, revokeErr, expireErr, purgeErr error
			expired, purged                                int
			wg                                             sync.WaitGroup
		)
		start := make(chan struct{})
		wg.Add(5)
		go func() {
			defer wg.Done()
			<-start
			markErr = requests.MarkIssued(ctx, renewalReq.ID, renewalReq.Revision, renewalCert)
		}()
		go func() {
			defer wg.Done()
			<-start
			bgErr = requests.MarkIssued(ctx, bgRenewalReq.ID, bgRenewalReq.Revision, bgRenewalCert)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _, revokeErr = devices.Revoke(ctx, deviceUUID, domain.RevokeInput{
				Reason: "device stolen", Actor: "admin@corp.example.com",
			}, fmt.Sprintf("t151-cleanup-revoke-%02d", iteration), "t151-cleanup-revoke-hash")
		}()
		go func() {
			defer wg.Done()
			<-start
			expired, expireErr = expireDue.ExpireDue(ctx, 100)
		}()
		go func() {
			defer wg.Done()
			<-start
			purged, purgeErr = purge.PurgeExpired(ctx, 24*time.Hour, 100)
		}()
		close(start)
		wg.Wait()
		if revokeErr != nil {
			t.Fatalf("iteration %d revoke: %v", iteration, revokeErr)
		}
		if expireErr != nil || purgeErr != nil {
			t.Fatalf("iteration %d cleanup errors: expire=%v purge=%v", iteration, expireErr, purgeErr)
		}
		_ = expired
		_ = purged

		pendingSerials := map[string]bool{}
		rows, err := store.Pool().Query(ctx,
			`SELECT serial FROM pending_revocations WHERE device_uuid = $1`, deviceUUID)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var serial string
			if err := rows.Scan(&serial); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			pendingSerials[serial] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		for _, required := range []string{initialSerial, bgInitialSerial} {
			if !pendingSerials[required] {
				t.Fatalf("iteration %d issued serial %s not queued by revocation: %v",
					iteration, required, pendingSerials)
			}
		}

		storedRenewal, err := requests.GetRequest(ctx, renewalReq.ID)
		if err != nil {
			t.Fatal(err)
		}
		switch storedRenewal.Status {
		case domain.StatusIssued:
			if markErr != nil {
				t.Fatalf("iteration %d renewal issued with error %v", iteration, markErr)
			}
			if !pendingSerials[renewalSerial] {
				t.Fatalf("iteration %d renewal serial %s not queued: %v", iteration, renewalSerial, pendingSerials)
			}
		case domain.StatusFailed:
			if !errors.Is(markErr, domain.ErrIssuanceDeviceRevoked) {
				t.Fatalf("iteration %d renewal failed with error %v", iteration, markErr)
			}
			if len(storedRenewal.Certificate) != 0 || pendingSerials[renewalSerial] {
				t.Fatalf("iteration %d failed renewal cert=%s queued=%v", iteration, storedRenewal.Certificate, pendingSerials[renewalSerial])
			}
		default:
			t.Fatalf("iteration %d renewal status = %s (markErr=%v)", iteration, storedRenewal.Status, markErr)
		}

		storedBG, err := requests.GetRequest(ctx, bgRenewalReq.ID)
		if err != nil {
			t.Fatal(err)
		}
		switch storedBG.Status {
		case domain.StatusIssued:
			if bgErr != nil {
				t.Fatalf("iteration %d bg renewal issued with error %v", iteration, bgErr)
			}
			if !pendingSerials[bgRenewalSerial] {
				t.Fatalf("iteration %d bg renewal serial %s not queued: %v", iteration, bgRenewalSerial, pendingSerials)
			}
		case domain.StatusFailed:
			if !errors.Is(bgErr, domain.ErrBreakGlassAuthorizationChanged) {
				t.Fatalf("iteration %d bg renewal failed with error %v", iteration, bgErr)
			}
			if len(storedBG.Certificate) != 0 || pendingSerials[bgRenewalSerial] {
				t.Fatalf("iteration %d failed bg renewal cert=%s queued=%v", iteration, storedBG.Certificate, pendingSerials[bgRenewalSerial])
			}
		default:
			t.Fatalf("iteration %d bg renewal status = %s (bgErr=%v)", iteration, storedBG.Status, bgErr)
		}
		var uncleared int
		if err := store.Pool().QueryRow(ctx,
			`SELECT count(*) FROM break_glass_cache WHERE device_uuid = $1 AND cleared_at IS NULL`,
			deviceUUID).Scan(&uncleared); err != nil {
			t.Fatal(err)
		}
		if uncleared != 0 {
			t.Fatalf("iteration %d left %d uncleared break_glass_cache rows after revocation", iteration, uncleared)
		}

		// The pending request may finish EXPIRED or still PENDING if this
		// iteration's cleanup raced another test operation; running cleanup
		// once more deterministically drives it to a 410 tombstone.
		if _, err := expireDue.ExpireDue(ctx, 100); err != nil {
			t.Fatal(err)
		}
		if _, err := purge.PurgeExpired(ctx, 24*time.Hour, 100); err != nil {
			t.Fatalf("iteration %d deterministic purge: %v", iteration, err)
		}
		var status string
		var purgedAt *time.Time
		if err := store.Pool().QueryRow(ctx,
			`SELECT status, purged_at FROM certificate_requests WHERE request_id = $1`,
			pendingReq.ID).Scan(&status, &purgedAt); err != nil {
			t.Fatal(err)
		}
		if status != string(domain.StatusExpired) || purgedAt == nil {
			t.Fatalf("iteration %d cleanup request status=%s purged_at=%v, want EXPIRED/purged", iteration, status, purgedAt)
		}
		if _, err := requests.GetRequest(ctx, pendingReq.ID); !errors.Is(err, domain.ErrRequestExpired) {
			t.Fatalf("iteration %d purged request error = %v, want ErrRequestExpired", iteration, err)
		}
		var issuedAudit int
		if err := store.Pool().QueryRow(ctx,
			`SELECT count(*) FROM audit_events WHERE request_id = $1 AND event_type = 'CERTIFICATE_ISSUED'`,
			pendingReq.ID).Scan(&issuedAudit); err != nil {
			t.Fatal(err)
		}
		if issuedAudit != 0 {
			t.Fatalf("iteration %d purged request emitted CERTIFICATE_ISSUED", iteration)
		}
	}
}
