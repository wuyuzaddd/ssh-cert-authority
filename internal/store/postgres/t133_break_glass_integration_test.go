package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

func TestIntegrationBreakGlassEntitlementStoreParity(t *testing.T) {
	store, _ := integrationStore(t)
	mem := memory.New()
	ctx := context.Background()

	// Migration 0016 columns and the entitlement cache index must exist.
	for _, tc := range []struct {
		table  string
		column string
	}{
		{"break_glass_entitlements", "reason"},
		{"break_glass_entitlements", "revocation_reason"},
		{"break_glass_cache", "entitlement_id"},
	} {
		var exists bool
		if err := store.Pool().QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_name = $1 AND column_name = $2
			)`, tc.table, tc.column).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("column %s.%s missing", tc.table, tc.column)
		}
	}
	var indexExists bool
	if err := store.Pool().QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_indexes
			WHERE tablename = 'break_glass_cache'
			  AND indexname = 'break_glass_cache_entitlement_idx'
		)`).Scan(&indexExists); err != nil {
		t.Fatal(err)
	}
	if !indexExists {
		t.Fatal("break_glass_cache_entitlement_idx missing")
	}

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	reqID := "e0000000-0000-4000-8000-000000001333"
	seedRequest := func(store domain.Repository) {
		t.Helper()
		req := integrationRequest()
		req.ID = reqID
		req.Status = domain.StatusIssued
		req.Revision = 1
		req.CreatedAt = now.Add(-time.Hour)
		req.UpdatedAt = now
		req.ExpiresAt = now.Add(time.Hour)
		req.RequestedTTLSeconds = 86400
		req.EffectiveTTLSeconds = 86400
		req.CertificatePurpose = domain.PurposeBreakGlassCache
		req.BreakGlassEntitlementID = "placeholder"
		req.PolicyID = "bg-test"
		req.PolicyDecision = "ALLOW"
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatalf("seed request: %v", err)
		}
	}
	seedRequest(store)
	seedRequest(mem)

	run := func(t *testing.T, store domain.Repository) (domain.BreakGlassEntitlement, *domain.BreakGlassEntitlementRevocationResponse) {
		t.Helper()
		svc := domain.NewBreakGlassService(store, nil).WithClock(func() time.Time { return now })
		input := domain.BreakGlassEntitlementInput{
			SubjectUUID: "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
			TargetUUIDs: []string{
				"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
				"1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d",
			},
			TTLSeconds: 86400,
			NotBefore:  now.Add(-time.Hour),
			NotAfter:   now.Add(5 * 24 * time.Hour),
			ApprovedBy: "alice.admin@corp.example.com",
			Reason:     "Regional CA outage contingency",
		}
		ent, replayed, err := svc.Create(ctx, input, "admin@corp.example.com", "integration-bg-create-0001", "integration-bg-hash-create")
		if err != nil || replayed {
			t.Fatalf("create: replayed=%v err=%v", replayed, err)
		}
		if ent.Status != domain.BreakGlassStatusActive || len(ent.TargetUUIDs) != 2 ||
			ent.TargetUUIDs[0] != input.TargetUUIDs[0] || ent.TargetUUIDs[1] != input.TargetUUIDs[1] {
			t.Fatalf("created entitlement = %+v", ent)
		}
		got, err := svc.GetEntitlement(ctx, ent.EntitlementID)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if got.Reason != input.Reason || got.ApprovedBy != input.ApprovedBy || got.Status != domain.BreakGlassStatusActive {
			t.Fatalf("round-tripped entitlement = %+v", got)
		}

		// Seed active, expired, and duplicate-pending cache rows for this entitlement.
		duplicate := &domain.PendingRevocation{
			ID: "f0000000-0000-4000-8000-000000001601", Serial: "6001", CAKeyID: "ca-2026-01",
			RequestID: reqID, DeviceUUID: "d0000000-0000-4000-8000-000000001333",
			Reason: "already queued", CreatedAt: now.Add(-time.Hour),
		}
		if inserted, err := store.CreatePendingRevocation(ctx, duplicate); err != nil || !inserted {
			t.Fatalf("seed duplicate pending revocation: inserted=%v err=%v", inserted, err)
		}
		entries := []*domain.BreakGlassCacheEntry{
			{ID: "10000000-0000-4000-8000-000000001601", EntitlementID: ent.EntitlementID, DeviceUUID: "d0000000-0000-4000-8000-000000001333", RequestID: reqID, Serial: "6001", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
			{ID: "10000000-0000-4000-8000-000000001602", EntitlementID: ent.EntitlementID, DeviceUUID: "d0000000-0000-4000-8000-000000001333", RequestID: reqID, Serial: "6002", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(2 * time.Hour), CreatedAt: now},
			{ID: "10000000-0000-4000-8000-000000001603", EntitlementID: ent.EntitlementID, DeviceUUID: "d0000000-0000-4000-8000-000000001333", RequestID: reqID, Serial: "6003", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(-time.Second), CreatedAt: now.Add(-time.Hour)},
		}
		for _, entry := range entries {
			if err := store.CreateBreakGlassCacheEntry(ctx, entry); err != nil {
				t.Fatalf("seed cache %s: %v", entry.ID, err)
			}
		}
		active, err := store.ListBreakGlassCacheForEntitlement(ctx, ent.EntitlementID, now)
		if err != nil || len(active) != 2 {
			t.Fatalf("unexpired cache for entitlement = %d, %v; want 2", len(active), err)
		}

		const revokeReason = "Primary CA restored; emergency entitlement no longer needed"
		result, replayed, err := svc.Revoke(ctx, ent.EntitlementID, revokeReason, "admin@corp.example.com", "integration-bg-revoke-0001", "integration-bg-hash-revoke")
		if err != nil || replayed {
			t.Fatalf("revoke: replayed=%v err=%v", replayed, err)
		}
		if result.RevokedCacheCertificates != 1 {
			t.Fatalf("revoked_cache_certificates = %d, want 1 (6002 only; 6001 duplicate, 6003 expired)", result.RevokedCacheCertificates)
		}
		if result.Entitlement.Status != domain.BreakGlassStatusRevoked ||
			result.Entitlement.RevokedAt == nil || !result.Entitlement.RevokedAt.Equal(now) ||
			result.Entitlement.RevocationReason == nil || *result.Entitlement.RevocationReason != revokeReason {
			t.Fatalf("revoked entitlement = %+v", result.Entitlement)
		}
		if _, replayed, err := svc.Revoke(ctx, ent.EntitlementID, revokeReason, "admin@corp.example.com", "integration-bg-revoke-0001", "integration-bg-hash-revoke"); err != nil || !replayed {
			t.Fatalf("replay revoke: replayed=%v err=%v", replayed, err)
		}
		if _, _, err := svc.Revoke(ctx, ent.EntitlementID, "new reason", "admin@corp.example.com", "integration-bg-revoke-0002", "integration-bg-hash-revoke-2"); !errors.Is(err, domain.ErrBreakGlassEntitlementAlreadyRevoked) {
			t.Fatalf("new-key revoke error = %v", err)
		}
		return *ent, result
	}

	pgEnt, pgResult := run(t, store)
	memEnt, memResult := run(t, mem)
	if pgResult.RevokedCacheCertificates != memResult.RevokedCacheCertificates ||
		pgResult.Entitlement.Status != memResult.Entitlement.Status ||
		pgResult.Entitlement.Reason != memResult.Entitlement.Reason {
		t.Fatalf("memory/postgres revocation parity mismatch: pg=%+v mem=%+v", pgResult, memResult)
	}

	pendingSerials := func(store domain.Repository) []string {
		t.Helper()
		rows, err := store.ListPendingRevocations(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		var serials []string
		for _, row := range rows {
			serials = append(serials, row.Serial)
		}
		sort.Strings(serials)
		return serials
	}
	pgSerials := pendingSerials(store)
	memSerials := pendingSerials(mem)
	if len(pgSerials) != 2 || len(memSerials) != 2 || pgSerials[0] != memSerials[0] || pgSerials[1] != memSerials[1] {
		t.Fatalf("pending revocation parity: postgres=%v memory=%v", pgSerials, memSerials)
	}
	if pgSerials[0] != "6001" || pgSerials[1] != "6002" {
		t.Fatalf("pending serials = %v, want [6001 6002]", pgSerials)
	}

	// Soft-clear retains rows (including expired) and stores the revocation
	// reason; no row is DELETEd.
	var total, cleared, expiredCleared int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE cleared_at IS NOT NULL),
		       count(*) FILTER (WHERE expires_at <= $2 AND cleared_at IS NOT NULL)
		FROM break_glass_cache WHERE entitlement_id = $1`, pgEnt.EntitlementID, now).
		Scan(&total, &cleared, &expiredCleared); err != nil {
		t.Fatal(err)
	}
	if total != 3 || cleared != 3 || expiredCleared != 1 {
		t.Fatalf("cache soft-clear counts total=%d cleared=%d expiredCleared=%d, want 3/3/1", total, cleared, expiredCleared)
	}
	var storedReason, storedRevocationReason string
	var revokedAt time.Time
	if err := store.Pool().QueryRow(ctx, `
		SELECT reason, revocation_reason, revoked_at
		FROM break_glass_entitlements WHERE entitlement_id = $1`, pgEnt.EntitlementID).
		Scan(&storedReason, &storedRevocationReason, &revokedAt); err != nil {
		t.Fatal(err)
	}
	if storedReason != pgEnt.Reason || storedRevocationReason != "Primary CA restored; emergency entitlement no longer needed" || !revokedAt.Equal(now) {
		t.Fatalf("stored entitlement fields = %q / %q / %s", storedReason, storedRevocationReason, revokedAt)
	}
	var certAudits int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events WHERE event_type = 'CERTIFICATE_REVOKED'`).Scan(&certAudits); err != nil {
		t.Fatal(err)
	}
	if certAudits != 1 {
		t.Fatalf("CERTIFICATE_REVOKED audit rows = %d, want 1", certAudits)
	}
	var otherAudits int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events WHERE event_type = 'BREAK_GLASS_ACTIVATION'`).Scan(&otherAudits); err != nil {
		t.Fatal(err)
	}
	if otherAudits != 0 {
		t.Fatalf("management endpoints wrote BREAK_GLASS_ACTIVATION rows: %d", otherAudits)
	}

	// Idempotency records are persistent (expiry far in the future).
	var expiresAt time.Time
	if err := store.Pool().QueryRow(ctx, `
		SELECT expires_at FROM idempotency_keys
		WHERE scope = $1 AND idempotency_key = $2`,
		"revokeBreakGlassEntitlement:"+pgEnt.EntitlementID, "integration-bg-revoke-0001").Scan(&expiresAt); err != nil {
		t.Fatal(err)
	}
	if expiresAt.Year() < 9000 {
		t.Fatalf("persistent entitlement idempotency expiry = %s, want non-expiring", expiresAt)
	}

	// Store-level mark-not-found parity.
	if _, err := store.MarkBreakGlassEntitlementRevoked(ctx, "missing-entitlement", now, "x"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("postgres missing mark error = %v", err)
	}
	if _, err := mem.MarkBreakGlassEntitlementRevoked(ctx, "missing-entitlement", now, "x"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("memory missing mark error = %v", err)
	}

	// Sanity check generated response JSON encodes nullable revocation fields.
	raw, err := json.Marshal(pgResult)
	if err != nil || len(raw) == 0 {
		t.Fatalf("marshal revocation response: %v", err)
	}
	_ = memEnt
}

func TestIntegrationBreakGlassRevokeRollsBackOnAuditFailure(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	svc := domain.NewBreakGlassService(store, nil).WithClock(func() time.Time { return now })

	ent, _, err := svc.Create(ctx, domain.BreakGlassEntitlementInput{
		SubjectUUID: "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
		TargetUUIDs: []string{"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"},
		TTLSeconds:  86400,
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		ApprovedBy:  "alice.admin@corp.example.com",
		Reason:      "Regional CA outage contingency",
	}, "admin@corp.example.com", "integration-bg-rollback-create", "integration-bg-rollback-hash")
	if err != nil {
		t.Fatal(err)
	}
	reqID := "e0000000-0000-4000-8000-000000001334"
	req := integrationRequest()
	req.ID = reqID
	req.Status = domain.StatusIssued
	req.CreatedAt = now
	req.UpdatedAt = now
	req.ExpiresAt = now.Add(time.Hour)
	req.RequestedTTLSeconds = 86400
	req.EffectiveTTLSeconds = 86400
	req.CertificatePurpose = domain.PurposeBreakGlassCache
	req.BreakGlassEntitlementID = ent.EntitlementID
	req.PolicyID = "bg-test"
	req.PolicyDecision = "ALLOW"
	if err := store.CreateRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	entries := []*domain.BreakGlassCacheEntry{
		{ID: "10000000-0000-4000-8000-000000001611", EntitlementID: ent.EntitlementID, DeviceUUID: "d0000000-0000-4000-8000-000000001333", RequestID: reqID, Serial: "6101", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
		{ID: "10000000-0000-4000-8000-000000001612", EntitlementID: ent.EntitlementID, DeviceUUID: "d0000000-0000-4000-8000-000000001333", RequestID: "e0000000-0000-4000-8000-000000001999", Serial: "6102", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
	}
	for _, entry := range entries {
		if err := store.CreateBreakGlassCacheEntry(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}

	if _, _, err := svc.Revoke(ctx, ent.EntitlementID, "rollback test", "admin@corp.example.com", "integration-bg-rollback-revoke", "h"); err == nil {
		t.Fatal("revoke should fail because one cache entry references a missing request")
	}
	got, err := store.GetBreakGlassEntitlement(ctx, ent.EntitlementID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RevokedAt != nil || got.RevocationReason != nil {
		t.Fatalf("entitlement revocation committed despite failure: %+v", got)
	}
	var pending, cleared, audits int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM pending_revocations`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM break_glass_cache WHERE entitlement_id = $1 AND cleared_at IS NOT NULL`, ent.EntitlementID).Scan(&cleared); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'CERTIFICATE_REVOKED'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if pending != 0 || cleared != 0 || audits != 0 {
		t.Fatalf("partial effects after rollback: pending=%d cleared=%d audits=%d", pending, cleared, audits)
	}
	var idemCount int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM idempotency_keys WHERE scope = $1`, "revokeBreakGlassEntitlement:"+ent.EntitlementID).Scan(&idemCount); err != nil {
		t.Fatal(err)
	}
	if idemCount != 0 {
		t.Fatalf("failed revoke left idempotency record: %d", idemCount)
	}
}
