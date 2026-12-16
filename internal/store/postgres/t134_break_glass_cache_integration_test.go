package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestIntegrationBreakGlassCacheIssuanceRollbackAndRevocation(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
	breakGlass := domain.NewBreakGlassService(store, nil).WithClock(clock)
	trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).WithClock(clock)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	caLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caSigner.PublicKey())))
	if _, err := trust.AddCAKey(ctx, domain.AddCAKeyInput{
		KeyID: "ca-2026-01", PublicKey: caLine, Actor: "test", Reason: "bootstrap",
	}); err != nil {
		t.Fatal(err)
	}

	ent, _, err := breakGlass.Create(ctx, domain.BreakGlassEntitlementInput{
		SubjectUUID: "11111111-1111-4111-8111-111111111111",
		TargetUUIDs: []string{"33333333-3333-4333-8333-333333333333"},
		TTLSeconds:  86400,
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		ApprovedBy:  "alice.admin@corp.example.com",
		Reason:      "Regional CA outage contingency",
	}, "admin@corp.example.com", "integration-t134-ent-create-0001", "integration-t134-ent-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateDevice(ctx, &domain.Device{
		UUID:            "22222222-2222-4222-8222-222222222222",
		Hostname:        "win-alice-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     "11111111-1111-4111-8111-111111111111",
		Revision:        1,
		CreatedAt:       now.Add(-time.Hour),
		UpdatedAt:       now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("seed device: %v", err)
	}

	bgRequest := func(now time.Time) *domain.Request {
		req := integrationRequest()
		req.RequestedTTLSeconds = 3600
		req.CertificatePurpose = domain.PurposeBreakGlassCache
		req.BreakGlassEntitlementID = ent.EntitlementID
		req.RequiredApprovals = 0
		req.EntitlementApproved = true
		req.PolicyID = "integration-bg-policy"
		req.PolicyDecision = "ALLOW"
		req.PolicyReasons = []string{"BREAK_GLASS_ALLOWED"}
		req.PolicyTTLCapSeconds = 86400
		req.CreatedAt = now
		return req
	}
	certJSON := func(requestID, entID, serial string, validBefore time.Time) []byte {
		raw, err := json.Marshal(map[string]any{
			"certificate":                "ssh-ed25519-cert-v01@openssh.com " + strings.Repeat("A", 64),
			"ca_key_id":                  "ca-2026-01",
			"serial":                     serial,
			"key_id":                     "sshca:" + requestID,
			"principals":                 []string{"alice"},
			"valid_after":                validBefore.Add(-30 * time.Second).Format(time.RFC3339),
			"valid_before":               validBefore.Format(time.RFC3339),
			"fingerprint_sha256":         "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
			"certificate_type":           "user",
			"certificate_purpose":        "BREAK_GLASS_CACHE",
			"break_glass_entitlement_id": entID,
			"issued_at":                  validBefore.Add(-time.Hour).Format(time.RFC3339),
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	first, _, err := requests.CreateRequest(ctx, bgRequest(now), "integration-t134-create-0001", "integration-t134-hash-0001")
	if err != nil {
		t.Fatalf("create first break-glass request: %v", err)
	}
	if first.Status != domain.StatusApproved || first.Revision != 1 || !first.EntitlementApproved {
		t.Fatalf("first created request = %s/%d approved=%v", first.Status, first.Revision, first.EntitlementApproved)
	}
	if err := requests.MarkIssued(ctx, first.ID, first.Revision, certJSON(first.ID, ent.EntitlementID, "7001", now.Add(6*time.Hour))); err != nil {
		t.Fatalf("mark first issued: %v", err)
	}
	issued, err := requests.GetRequest(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Status != domain.StatusIssued || issued.Revision != 2 {
		t.Fatalf("first issued = %s/%d", issued.Status, issued.Revision)
	}

	// Verify the persisted cache row fields, including T133 entitlement_id.
	var (
		cacheID, cacheEnt, deviceUUID, requestID, serial, caKeyID string
		expiresAt, createdAt                                      time.Time
		clearedAt                                                 *time.Time
	)
	if err := store.Pool().QueryRow(ctx, `
		SELECT cache_id::text, entitlement_id, device_uuid::text, request_id::text, serial, ca_key_id,
		       expires_at, created_at, cleared_at
		FROM break_glass_cache WHERE request_id = $1`, first.ID).Scan(
		&cacheID, &cacheEnt, &deviceUUID, &requestID, &serial, &caKeyID,
		&expiresAt, &createdAt, &clearedAt); err != nil {
		t.Fatalf("load issued cache row: %v", err)
	}
	if !domain.IsUUID(cacheID) || cacheEnt != ent.EntitlementID || deviceUUID != first.Audit.InitiatorUUID ||
		requestID != first.ID || serial != "7001" || caKeyID != "ca-2026-01" ||
		!expiresAt.Equal(now.Add(6*time.Hour)) || !createdAt.Equal(now) || clearedAt != nil {
		t.Fatalf("cache row mismatch: id=%s ent=%s dev=%s req=%s serial=%s ca=%s exp=%s created=%s cleared=%v",
			cacheID, cacheEnt, deviceUUID, requestID, serial, caKeyID, expiresAt, createdAt, clearedAt)
	}

	// A cache insert failure must roll back the request transition and audit in
	// the same Postgres transaction.
	second, _, err := requests.CreateRequest(ctx, bgRequest(now), "integration-t134-create-0002", "integration-t134-hash-0002")
	if err != nil {
		t.Fatal(err)
	}
	if err := requests.MarkIssued(ctx, second.ID, second.Revision,
		certJSON(second.ID, ent.EntitlementID, "7001", now.Add(7*time.Hour))); err == nil {
		t.Fatal("mark issued with duplicate (ca_key_id, serial) succeeded")
	}
	rolledBack, err := requests.GetRequest(ctx, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rolledBack.Status != domain.StatusApproved || rolledBack.Revision != 1 || len(rolledBack.Certificate) != 0 {
		t.Fatalf("second request was not rolled back: %s/%d cert=%s",
			rolledBack.Status, rolledBack.Revision, rolledBack.Certificate)
	}
	var secondIssuedAudit, secondCacheRows int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE request_id = $1 AND event_type = 'CERTIFICATE_ISSUED'`, second.ID).Scan(&secondIssuedAudit); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM break_glass_cache WHERE request_id = $1`, second.ID).Scan(&secondCacheRows); err != nil {
		t.Fatal(err)
	}
	if secondIssuedAudit != 0 || secondCacheRows != 0 {
		t.Fatalf("failed issuance left effects: audits=%d cache=%d", secondIssuedAudit, secondCacheRows)
	}

	// The same request can now be issued with a distinct serial.
	if err := requests.MarkIssued(ctx, second.ID, second.Revision,
		certJSON(second.ID, ent.EntitlementID, "7002", now.Add(8*time.Hour))); err != nil {
		t.Fatalf("mark second issued: %v", err)
	}

	// At now+7h the first cache cert (expires now+6h) is expired and must not be
	// queued; only the unexpired second serial is counted and queued.
	now = now.Add(7 * time.Hour)
	result, _, err := breakGlass.Revoke(ctx, ent.EntitlementID, "Primary CA restored", "admin@corp.example.com",
		"integration-t134-revoke-0001", "integration-t134-revoke-hash")
	if err != nil {
		t.Fatalf("revoke entitlement: %v", err)
	}
	if result.RevokedCacheCertificates != 1 {
		t.Fatalf("revoked_cache_certificates = %d, want 1 (7002 only)", result.RevokedCacheCertificates)
	}
	var pendingCount, clearedCount int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM pending_revocations WHERE serial = '7002'`).Scan(&pendingCount); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM pending_revocations WHERE serial = '7001'`).Scan(&clearedCount); err != nil {
		t.Fatal(err)
	}
	if pendingCount != 1 || clearedCount != 0 {
		t.Fatalf("pending revocations 7002=%d 7001=%d, want 1/0", pendingCount, clearedCount)
	}
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM break_glass_cache
		WHERE entitlement_id = $1 AND cleared_at IS NOT NULL AND clear_reason = 'Primary CA restored'`,
		ent.EntitlementID).Scan(&clearedCount); err != nil {
		t.Fatal(err)
	}
	if clearedCount != 2 {
		t.Fatalf("soft-cleared cache rows = %d, want 2", clearedCount)
	}

	krl, err := trust.GetKRL(ctx)
	if err != nil {
		t.Fatalf("generate next KRL: %v", err)
	}
	if krl.Version < 1 || !strings.HasPrefix(string(krl.KRL), "SSHKRL\n\x00") {
		t.Fatalf("unexpected KRL version/header: %d", krl.Version)
	}
	serialBytes := func(serial uint64) []byte {
		buf := make([]byte, 8)
		binary.BigEndian.PutUint64(buf, serial)
		return buf
	}
	if !bytes.Contains(krl.KRL, serialBytes(7002)) || bytes.Contains(krl.KRL, serialBytes(7001)) {
		t.Fatalf("KRL must contain 7002 and not expired 7001")
	}
	var assigned int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM pending_revocations
		WHERE serial = '7002' AND krl_version = $1`, krl.Version).Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if assigned != 1 {
		t.Fatalf("pending revocation 7002 not assigned to KRL %d", krl.Version)
	}
}
