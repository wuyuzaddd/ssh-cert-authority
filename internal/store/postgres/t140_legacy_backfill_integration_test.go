package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// T140: legacy BREAK_GLASS_CACHE rows whose stored certificate JSON predates
// the conditional break_glass_entitlement_id field are backfilled from the
// request column; when both sources are empty the status endpoint fails closed
// with a 500 problem instead of emitting a schema-invalid certificate.
func TestIntegrationT140LegacyBreakGlassCertificateEntitlementBackfill(t *testing.T) {
	store, svc := integrationStore(t)
	ctx := context.Background()
	handler := api.NewHandlerWithServices(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), api.DeviceOptions{}, api.CertificateOptions{
		Requests: svc,
		Devices:  t13Devices{},
		Policy:   t13Policy{},
		Issuer:   t13Issuer{},
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	seed := func(requestID, entitlementID string) {
		req := integrationRequest()
		req.ID = requestID
		req.Status = domain.StatusIssued
		req.Revision = 2
		req.CreatedAt = now
		req.UpdatedAt = now
		req.ExpiresAt = now.Add(2 * time.Minute)
		req.RequestedTTLSeconds = 3600
		req.EffectiveTTLSeconds = 3600
		req.CertificatePurpose = domain.PurposeBreakGlassCache
		req.BreakGlassEntitlementID = entitlementID
		req.Principals = []string{"alice"}
		req.PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host"
		fields := map[string]any{
			"certificate":         "ssh-ed25519-cert-v01@openssh.com " + strings.Repeat("A", 64),
			"ca_key_id":           "ca-2026-01",
			"serial":              "7401",
			"key_id":              "sshca:" + requestID,
			"principals":          []string{"alice"},
			"valid_after":         now.Add(-30 * time.Second).Format(time.RFC3339),
			"valid_before":        now.Add(time.Hour).Format(time.RFC3339),
			"fingerprint_sha256":  "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
			"certificate_type":    "user",
			"certificate_purpose": "BREAK_GLASS_CACHE",
			"issued_at":           now.Format(time.RFC3339),
		}
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		req.Certificate = raw
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed legacy request %s: %v", requestID, err)
		}
	}

	get := func(requestID string) (int, []byte) {
		req, err := http.NewRequest(http.MethodGet, server.URL+"/v1/certificates/"+requestID, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer device-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, body
	}

	t.Run("backfills missing certificate entitlement id from request column", func(t *testing.T) {
		const requestID = "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0140"
		const entitlementID = "bge-2026-12-16-140"
		seed(requestID, entitlementID)
		code, body := get(requestID)
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", code, body)
		}
		var status contract.CertificateStatusResponse
		if err := json.Unmarshal(body, &status); err != nil {
			t.Fatalf("decode status: %v", err)
		}
		if status.Certificate == nil || string(status.Certificate.BreakGlassEntitlementID) != entitlementID ||
			status.Certificate.CertificatePurpose != contract.CertificatePurposeBreakGlassCache {
			t.Fatalf("legacy backfill mismatch: %+v", status.Certificate)
		}
	})

	t.Run("both stored and request entitlement ids empty fail closed", func(t *testing.T) {
		const requestID = "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0141"
		seed(requestID, "")
		code, body := get(requestID)
		if code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500: %s", code, body)
		}
		var problem api.Problem
		if err := json.Unmarshal(body, &problem); err != nil {
			t.Fatalf("decode problem: %v", err)
		}
		if problem.Code != "INTERNAL_ERROR" {
			t.Fatalf("problem code = %q, want INTERNAL_ERROR", problem.Code)
		}
		if strings.Contains(string(body), `"certificate"`) {
			t.Fatalf("fail-closed response leaked a certificate: %s", body)
		}
	})
}

func TestIntegrationT140BreakGlassMarkIssuedRevocationLockRace(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock)
	breakGlass := domain.NewBreakGlassService(store, nil).WithClock(clock)
	devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), nil, nil).WithClock(clock)

	for iteration := 0; iteration < 6; iteration++ {
		deviceUUID := fmt.Sprintf("22222222-2222-4222-8222-%012d", iteration+1)
		entID := fmt.Sprintf("bge-pg-race-%02d", iteration)
		ent := &domain.BreakGlassEntitlement{
			EntitlementID: entID,
			SubjectUUID:   "11111111-1111-4111-8111-111111111111",
			TargetUUIDs:   []string{"33333333-3333-4333-8333-333333333333"},
			TTLSeconds:    86400,
			NotBefore:     now.Add(-time.Hour),
			NotAfter:      now.Add(24 * time.Hour),
			ApprovedBy:    "alice.admin@corp.example.com",
			Reason:        "Regional CA outage contingency",
			CreatedAt:     now.Add(-time.Hour),
		}
		if err := store.CreateBreakGlassEntitlement(ctx, ent); err != nil {
			t.Fatal(err)
		}
		if err := store.UpsertSubject(ctx, &domain.Subject{
			UUID: "11111111-1111-4111-8111-111111111111", Account: "alice@corp.example.com",
			Type: domain.SubjectTypeHuman, CreatedAt: now, UpdatedAt: now,
		}); err != nil && !strings.Contains(err.Error(), "conflict") {
			// Subject may already exist from the previous iteration.
			var existing *domain.Subject
			if existing, _ = store.GetSubject(ctx, "11111111-1111-4111-8111-111111111111"); existing == nil {
				t.Fatal(err)
			}
		}
		device := &domain.Device{
			UUID: deviceUUID, Hostname: "win-alice-01", Platform: domain.PlatformWindows,
			ClientType: domain.ClientTypeWindowsGUI, ApprovalCapable: true,
			SubjectUUID: "11111111-1111-4111-8111-111111111111",
			Revision:    1, CreatedAt: now, UpdatedAt: now,
		}
		if err := store.CreateDevice(ctx, device); err != nil {
			t.Fatalf("iteration %d create device: %v", iteration, err)
		}
		req := integrationRequest()
		req.RequestedTTLSeconds = 3600
		req.CertificatePurpose = domain.PurposeBreakGlassCache
		req.BreakGlassEntitlementID = entID
		req.RequiredApprovals = 0
		req.EntitlementApproved = true
		req.PolicyID = "pg-race-policy"
		req.PolicyDecision = "ALLOW"
		req.PolicyTTLCapSeconds = 3600
		req.Audit.SubjectUUID = "11111111-1111-4111-8111-111111111111"
		req.Audit.InitiatorUUID = deviceUUID
		created, _, err := requests.CreateRequest(ctx, req,
			fmt.Sprintf("t140-pg-race-req-%02d", iteration), "t140-pg-race-hash")
		if err != nil {
			t.Fatalf("iteration %d create request: %v", iteration, err)
		}
		serial := fmt.Sprintf("%d", 9100+iteration)
		certJSON, err := json.Marshal(map[string]any{
			"certificate":                "ssh-ed25519-cert-v01@openssh.com " + strings.Repeat("A", 64),
			"ca_key_id":                  "ca-2026-01",
			"serial":                     serial,
			"key_id":                     "sshca:" + created.ID,
			"principals":                 []string{"alice"},
			"valid_after":                now.Add(-30 * time.Second).Format(time.RFC3339),
			"valid_before":               now.Add(time.Hour).Format(time.RFC3339),
			"fingerprint_sha256":         "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
			"certificate_type":           "user",
			"certificate_purpose":        "BREAK_GLASS_CACHE",
			"break_glass_entitlement_id": entID,
			"issued_at":                  now.Format(time.RFC3339),
		})
		if err != nil {
			t.Fatal(err)
		}

		// Alternate revocation target so both commit orders are exercised:
		// even iterations race entitlement revoke, odd iterations device revoke.
		start := make(chan struct{})
		var wg sync.WaitGroup
		var markErr, revokeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			markErr = requests.MarkIssued(ctx, created.ID, created.Revision, certJSON)
		}()
		if iteration%2 == 0 {
			go func() {
				defer wg.Done()
				<-start
				_, _, revokeErr = breakGlass.Revoke(ctx, entID, "Primary CA restored", "admin",
					fmt.Sprintf("t140-pg-race-revoke-%02d", iteration), "t140-pg-race-revoke-hash")
			}()
		} else {
			go func() {
				defer wg.Done()
				<-start
				_, _, revokeErr = devices.Revoke(ctx, deviceUUID, domain.RevokeInput{
					Reason: "device stolen", Actor: "admin",
				}, fmt.Sprintf("t140-pg-dev-race-revoke-%02d", iteration), "t140-pg-dev-race-hash")
			}()
		}
		close(start)
		wg.Wait()
		if revokeErr != nil {
			t.Fatalf("iteration %d revoke: %v", iteration, revokeErr)
		}
		stored, err := requests.GetRequest(ctx, created.ID)
		if err != nil {
			t.Fatal(err)
		}
		var cacheRows, pendingRows int
		if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM break_glass_cache WHERE request_id = $1`, created.ID).Scan(&cacheRows); err != nil {
			t.Fatal(err)
		}
		if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM pending_revocations WHERE serial = $1`, serial).Scan(&pendingRows); err != nil {
			t.Fatal(err)
		}
		switch stored.Status {
		case domain.StatusIssued:
			if markErr != nil {
				t.Fatalf("iteration %d issued with error %v", iteration, markErr)
			}
			var uncleared int
			if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM break_glass_cache WHERE request_id = $1 AND cleared_at IS NULL`, created.ID).Scan(&uncleared); err != nil {
				t.Fatal(err)
			}
			if cacheRows != 1 || uncleared != 0 || pendingRows != 1 {
				t.Fatalf("iteration %d issued state invalid: cache=%d uncleared=%d pending=%d",
					iteration, cacheRows, uncleared, pendingRows)
			}
		case domain.StatusFailed:
			if !errors.Is(markErr, domain.ErrBreakGlassAuthorizationChanged) {
				t.Fatalf("iteration %d failed with mark error %v", iteration, markErr)
			}
			if len(stored.Certificate) != 0 || cacheRows != 0 || pendingRows != 0 {
				t.Fatalf("iteration %d failed state leaked: cert=%s cache=%d pending=%d",
					iteration, stored.Certificate, cacheRows, pendingRows)
			}
		default:
			t.Fatalf("iteration %d unexpected status %s (markErr=%v)", iteration, stored.Status, markErr)
		}
	}
}
