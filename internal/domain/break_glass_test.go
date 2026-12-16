package domain_test

import (
	. "github.com/cloudtools/ssh-cert-authority/internal/domain"
)

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const (
	bgSubject = "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f"
	bgTarget1 = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	bgTarget2 = "1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d"
	bgDevice  = "d0000000-0000-4000-8000-000000000133"
)

func bgBaseInput(now time.Time) BreakGlassEntitlementInput {
	return BreakGlassEntitlementInput{
		SubjectUUID: bgSubject,
		TargetUUIDs: []string{bgTarget1},
		TTLSeconds:  86400,
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		ApprovedBy:  "alice.admin@corp.example.com",
		Reason:      "Regional CA outage contingency",
	}
}

func TestBreakGlassEntitlementStatusBoundaries(t *testing.T) {
	notBefore := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	notAfter := notBefore.Add(15 * 24 * time.Hour)
	base := BreakGlassEntitlement{NotBefore: notBefore, NotAfter: notAfter}

	revokedAt := notAfter.Add(time.Hour)
	revokedReason := "restored"
	revoked := base
	revoked.RevokedAt = &revokedAt
	revoked.RevocationReason = &revokedReason

	cases := []struct {
		name string
		ent  BreakGlassEntitlement
		now  time.Time
		want BreakGlassEntitlementStatus
	}{
		{name: "before not_before is scheduled", ent: base, now: notBefore.Add(-time.Nanosecond), want: BreakGlassStatusScheduled},
		{name: "now equals not_before is active", ent: base, now: notBefore, want: BreakGlassStatusActive},
		{name: "inside window is active", ent: base, now: notBefore.Add(time.Second), want: BreakGlassStatusActive},
		{name: "now equals not_after is expired", ent: base, now: notAfter, want: BreakGlassStatusExpired},
		{name: "after not_after is expired", ent: base, now: notAfter.Add(time.Nanosecond), want: BreakGlassStatusExpired},
		{name: "revoked wins inside window", ent: revoked, now: notBefore.Add(time.Hour), want: BreakGlassStatusRevoked},
		{name: "revoked wins at expiry boundary", ent: revoked, now: notAfter, want: BreakGlassStatusRevoked},
		{name: "revoked wins after expiry", ent: revoked, now: notAfter.Add(365 * 24 * time.Hour), want: BreakGlassStatusRevoked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DeriveBreakGlassEntitlementStatus(tc.ent, tc.now); got != tc.want {
				t.Fatalf("status at %s = %s, want %s", tc.now, got, tc.want)
			}
		})
	}
}

func TestBreakGlassEntitlementValidation(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	valid := bgBaseInput(now)

	if _, err := ValidateBreakGlassEntitlementInput(valid); err != nil {
		t.Fatalf("baseline valid input rejected: %v", err)
	}

	fiveTargets := bgBaseInput(now)
	fiveTargets.TargetUUIDs = []string{
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
		"44444444-4444-4444-8444-444444444444",
		"55555555-5555-4555-8555-555555555555",
	}
	if _, err := ValidateBreakGlassEntitlementInput(fiveTargets); err != nil {
		t.Fatalf("5 targets rejected: %v", err)
	}

	exact15Days := bgBaseInput(now)
	exact15Days.NotBefore = now
	exact15Days.NotAfter = now.Add(15 * 24 * time.Hour)
	exact15Days.TTLSeconds = BreakGlassEntitlementMaxTTL
	if _, err := ValidateBreakGlassEntitlementInput(exact15Days); err != nil {
		t.Fatalf("15-day exact window rejected: %v", err)
	}

	over15Days := exact15Days
	over15Days.NotAfter = exact15Days.NotAfter.Add(time.Second)
	if _, err := ValidateBreakGlassEntitlementInput(over15Days); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("15d+1s window error = %v, want ErrBreakGlassValidation", err)
	}

	reversed := bgBaseInput(now)
	reversed.NotBefore, reversed.NotAfter = reversed.NotAfter, reversed.NotBefore
	if _, err := ValidateBreakGlassEntitlementInput(reversed); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("inverted window error = %v, want ErrBreakGlassValidation", err)
	}

	equalWindow := bgBaseInput(now)
	equalWindow.NotAfter = equalWindow.NotBefore
	if _, err := ValidateBreakGlassEntitlementInput(equalWindow); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("equal window error = %v, want ErrBreakGlassValidation", err)
	}

	tooManyTargets := bgBaseInput(now)
	tooManyTargets.TargetUUIDs = append(append([]string(nil), fiveTargets.TargetUUIDs...),
		"66666666-6666-4666-8666-666666666666")
	if _, err := ValidateBreakGlassEntitlementInput(tooManyTargets); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("6 targets error = %v, want ErrBreakGlassValidation", err)
	}

	duplicateTargets := bgBaseInput(now)
	duplicateTargets.TargetUUIDs = []string{bgTarget1, strings.ToUpper(bgTarget1)}
	if _, err := ValidateBreakGlassEntitlementInput(duplicateTargets); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("duplicate target (case-insensitive) error = %v, want ErrBreakGlassValidation", err)
	}

	invalidCases := []struct {
		name   string
		mutate func(*BreakGlassEntitlementInput)
	}{
		{"empty subject", func(in *BreakGlassEntitlementInput) { in.SubjectUUID = "" }},
		{"invalid subject", func(in *BreakGlassEntitlementInput) { in.SubjectUUID = "not-a-uuid" }},
		{"empty targets", func(in *BreakGlassEntitlementInput) { in.TargetUUIDs = nil }},
		{"invalid target", func(in *BreakGlassEntitlementInput) { in.TargetUUIDs = []string{"not-a-uuid"} }},
		{"empty target", func(in *BreakGlassEntitlementInput) { in.TargetUUIDs = []string{""} }},
		{"ttl below min", func(in *BreakGlassEntitlementInput) { in.TTLSeconds = 299 }},
		{"ttl above max", func(in *BreakGlassEntitlementInput) { in.TTLSeconds = 604801 }},
		{"missing not_before", func(in *BreakGlassEntitlementInput) { in.NotBefore = time.Time{} }},
		{"missing not_after", func(in *BreakGlassEntitlementInput) { in.NotAfter = time.Time{} }},
		{"empty approved_by", func(in *BreakGlassEntitlementInput) { in.ApprovedBy = "" }},
		{"approved_by too long", func(in *BreakGlassEntitlementInput) { in.ApprovedBy = strings.Repeat("a", 257) }},
		{"approved_by NUL", func(in *BreakGlassEntitlementInput) { in.ApprovedBy = "alice\x00admin" }},
		{"approved_by CR", func(in *BreakGlassEntitlementInput) { in.ApprovedBy = "alice\radmin" }},
		{"approved_by LF", func(in *BreakGlassEntitlementInput) { in.ApprovedBy = "alice\nadmin" }},
		{"empty reason", func(in *BreakGlassEntitlementInput) { in.Reason = "" }},
		{"reason too long", func(in *BreakGlassEntitlementInput) { in.Reason = strings.Repeat("界", 1025) }},
		{"reason NUL", func(in *BreakGlassEntitlementInput) { in.Reason = "bad\x00reason" }},
		{"reason CR", func(in *BreakGlassEntitlementInput) { in.Reason = "bad\rreason" }},
		{"reason LF", func(in *BreakGlassEntitlementInput) { in.Reason = "bad\nreason" }},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			in := bgBaseInput(now)
			tc.mutate(&in)
			if _, err := ValidateBreakGlassEntitlementInput(in); !errors.Is(err, ErrBreakGlassValidation) {
				t.Fatalf("error = %v, want ErrBreakGlassValidation", err)
			}
		})
	}

	boundaryRunes := bgBaseInput(now)
	boundaryRunes.ApprovedBy = strings.Repeat("a", 256)
	boundaryRunes.Reason = strings.Repeat("界", 1024)
	if _, err := ValidateBreakGlassEntitlementInput(boundaryRunes); err != nil {
		t.Fatalf("exact max rune lengths rejected: %v", err)
	}

	if err := ValidateBreakGlassRevocationReason(""); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("empty revoke reason error = %v", err)
	}
	if err := ValidateBreakGlassRevocationReason(strings.Repeat("r", 1025)); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("overlong revoke reason error = %v", err)
	}
	if err := ValidateBreakGlassRevocationReason("bad\nreason"); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("newline revoke reason error = %v", err)
	}
	if err := ValidateBreakGlassRevocationReason(strings.Repeat("r", 1024)); err != nil {
		t.Fatalf("max revoke reason rejected: %v", err)
	}
}

func TestBreakGlassServiceCreateReplayAndStatusRefetch(t *testing.T) {
	store := memory.New()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var clockNow = now
	var hookEvents []BreakGlassManagementAudit
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	svc := NewBreakGlassService(store, logger).
		WithClock(func() time.Time { return clockNow }).
		WithManagementAuditHook(func(e BreakGlassManagementAudit) { hookEvents = append(hookEvents, e) })

	in := bgBaseInput(now)
	in.NotBefore = now.Add(time.Hour) // initially SCHEDULED
	in.NotAfter = now.Add(3 * 24 * time.Hour)

	ent, replayed, err := svc.Create(context.Background(), in, "admin@corp.example.com", "idem-bg-create-0001", "hash-create-1")
	if err != nil {
		t.Fatal(err)
	}
	if replayed {
		t.Fatal("first create must not be a replay")
	}
	if !ValidBreakGlassEntitlementID(ent.EntitlementID) {
		t.Fatalf("invalid generated entitlement id %q", ent.EntitlementID)
	}
	if ent.Status != BreakGlassStatusScheduled {
		t.Fatalf("initial status = %s, want SCHEDULED", ent.Status)
	}
	if ent.RevokedAt != nil || ent.RevocationReason != nil {
		t.Fatalf("new entitlement must have nil revocation fields: %+v", ent)
	}
	if len(hookEvents) != 1 || hookEvents[0].Actor != "admin@corp.example.com" ||
		hookEvents[0].Action != "CREATE" || hookEvents[0].EntitlementID != ent.EntitlementID ||
		hookEvents[0].ApprovedBy != in.ApprovedBy || hookEvents[0].Reason != in.Reason {
		t.Fatalf("create management audit = %+v", hookEvents)
	}
	if len(store.Events()) != 0 {
		t.Fatalf("entitlement create must not write contract AuditEvent rows: %d", len(store.Events()))
	}
	if logBuf.Len() == 0 || !strings.Contains(logBuf.String(), "break_glass_entitlement_management_audit") ||
		!strings.Contains(logBuf.String(), ent.EntitlementID) || !strings.Contains(logBuf.String(), "admin@corp.example.com") {
		t.Fatalf("structured management log missing expected fields: %s", logBuf.String())
	}

	rec, err := store.GetIdempotency(context.Background(), "createBreakGlassEntitlement", "idem-bg-create-0001")
	if err != nil {
		t.Fatal(err)
	}
	if rec.ExpiresAt.Year() < 9000 {
		t.Fatalf("persistent idempotency record expires too soon: %s", rec.ExpiresAt)
	}

	// More than 24h later: replay succeeds, reuses the record and recomputes
	// status. At now+2h the window is ACTIVE.
	clockNow = now.Add(2 * time.Hour)
	replay, replayed, err := svc.Create(context.Background(), in, "admin@corp.example.com", "idem-bg-create-0001", "hash-create-1")
	if err != nil {
		t.Fatal(err)
	}
	if !replayed || replay.EntitlementID != ent.EntitlementID || replay.Status != BreakGlassStatusActive {
		t.Fatalf("replay = replayed:%v id:%s status:%s, want replay of %s ACTIVE", replayed, replay.EntitlementID, replay.Status, ent.EntitlementID)
	}
	if len(hookEvents) != 1 {
		t.Fatalf("replay must not emit a new management audit: %d", len(hookEvents))
	}

	// Far in the future, still replayed and recomputed EXPIRED.
	clockNow = now.Add(3650 * 24 * time.Hour)
	farReplay, replayed, err := svc.Create(context.Background(), in, "admin@corp.example.com", "idem-bg-create-0001", "hash-create-1")
	if err != nil {
		t.Fatal(err)
	}
	if !replayed || farReplay.EntitlementID != ent.EntitlementID || farReplay.Status != BreakGlassStatusExpired {
		t.Fatalf("far-future replay = replayed:%v id:%s status:%s", replayed, farReplay.EntitlementID, farReplay.Status)
	}

	// Same key + different body is a conflict.
	diff := in
	diff.Reason = "different reason"
	if _, _, err := svc.Create(context.Background(), diff, "admin@corp.example.com", "idem-bg-create-0001", "hash-create-2"); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("same key different body error = %v, want ErrIdempotencyConflict", err)
	}

	clockNow = now
	got, err := svc.GetEntitlement(context.Background(), ent.EntitlementID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != BreakGlassStatusScheduled {
		t.Fatalf("get status = %s, want SCHEDULED", got.Status)
	}
	if _, err := svc.GetEntitlement(context.Background(), "bad id"); !errors.Is(err, ErrBreakGlassEntitlementNotFound) {
		t.Fatalf("invalid id error = %v", err)
	}
	if _, err := svc.GetEntitlement(context.Background(), "unknown-id"); !errors.Is(err, ErrBreakGlassEntitlementNotFound) {
		t.Fatalf("unknown id error = %v", err)
	}
}

func TestBreakGlassRevokeTransactionAndReplay(t *testing.T) {
	store := memory.New()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	clockNow := now
	var hookEvents []BreakGlassManagementAudit
	svc := NewBreakGlassService(store, nil).
		WithClock(func() time.Time { return clockNow }).
		WithManagementAuditHook(func(e BreakGlassManagementAudit) { hookEvents = append(hookEvents, e) })
	ctx := context.Background()

	ent, _, err := svc.Create(ctx, bgBaseInput(now), "admin@corp.example.com", "idem-bg-revoke-create-0001", "hash-create")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := svc.Create(ctx, bgBaseInput(now), "admin@corp.example.com", "idem-bg-revoke-create-0002", "hash-create-other")
	if err != nil {
		t.Fatal(err)
	}

	// Seed the request referenced by cache entries so CERTIFICATE_REVOKED can
	// project the contract-required context.
	reqID := "e0000000-0000-4000-8000-000000000133"
	req := &Request{
		ID:                      reqID,
		Status:                  StatusIssued,
		CreatedAt:               now.Add(-time.Hour),
		UpdatedAt:               now,
		ExpiresAt:               now.Add(time.Hour),
		RequestedTTLSeconds:     86400,
		EffectiveTTLSeconds:     86400,
		CertificatePurpose:      PurposeBreakGlassCache,
		BreakGlassEntitlementID: ent.EntitlementID,
		Principals:              []string{"alice"},
		PublicKey:               "ssh-ed25519 AAAA",
		Audit: AuditContext{
			ConnectionMode:    ConnectionModeDirect,
			SubjectUUID:       bgSubject,
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       SubjectTypeHuman,
			InitiatorUUID:     bgDevice,
			InitiatorHostname: "win-gui-01",
			InitiatorIP:       "10.0.0.1",
			TargetUUID:        bgTarget1,
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.0.2",
			AppContext:        "ssh",
			AppContextSource:  AppContextSourceDeclared,
		},
	}
	if err := store.CreateRequest(ctx, req); err != nil {
		t.Fatal(err)
	}

	// One duplicate serial already queued must not be counted or re-audited.
	if _, err := store.CreatePendingRevocation(ctx, &PendingRevocation{
		ID:         "f0000000-0000-4000-8000-000000000600",
		Serial:     "600",
		CAKeyID:    "ca-2026-01",
		RequestID:  reqID,
		DeviceUUID: bgDevice,
		Reason:     "already queued",
		CreatedAt:  now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	alreadyCleared := now.Add(-time.Hour)
	cacheEntries := []*BreakGlassCacheEntry{
		{ID: "cache-active-1", EntitlementID: ent.EntitlementID, DeviceUUID: bgDevice, RequestID: reqID, Serial: "101", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
		{ID: "cache-active-2", EntitlementID: ent.EntitlementID, DeviceUUID: bgDevice, RequestID: "", Serial: "102", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(2 * time.Hour), CreatedAt: now},
		{ID: "cache-expired", EntitlementID: ent.EntitlementID, DeviceUUID: bgDevice, RequestID: reqID, Serial: "103", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(-time.Second), CreatedAt: now.Add(-2 * time.Hour)},
		{ID: "cache-duplicate", EntitlementID: ent.EntitlementID, DeviceUUID: bgDevice, RequestID: reqID, Serial: "600", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(3 * time.Hour), CreatedAt: now},
		{ID: "cache-already-cleared", EntitlementID: ent.EntitlementID, DeviceUUID: bgDevice, RequestID: reqID, Serial: "104", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now, ClearedAt: &alreadyCleared, ClearReason: "earlier clearance"},
		{ID: "cache-other-entitlement", EntitlementID: other.EntitlementID, DeviceUUID: bgDevice, RequestID: reqID, Serial: "105", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
	}
	for _, entry := range cacheEntries {
		if err := store.CreateBreakGlassCacheEntry(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}

	const revokeReason = "Primary CA restored; emergency entitlement no longer needed"
	result, replayed, err := svc.Revoke(ctx, ent.EntitlementID, revokeReason, "admin@corp.example.com", "idem-bg-revoke-0001", "hash-revoke-1")
	if err != nil {
		t.Fatal(err)
	}
	if replayed {
		t.Fatal("first revoke must not be a replay")
	}
	if result.RevokedCacheCertificates != 2 {
		t.Fatalf("revoked_cache_certificates = %d, want 2 (active 101 + 102 only)", result.RevokedCacheCertificates)
	}
	if result.Entitlement.Status != BreakGlassStatusRevoked || result.Entitlement.RevokedAt == nil ||
		result.Entitlement.RevocationReason == nil || *result.Entitlement.RevocationReason != revokeReason {
		t.Fatalf("revoked entitlement fields wrong: %+v", result.Entitlement)
	}
	if !result.Entitlement.RevokedAt.Equal(now) {
		t.Fatalf("revoked_at = %s, want %s", result.Entitlement.RevokedAt, now)
	}

	pending := store.PendingRevocations()
	queuedSerials := map[string]int{}
	for _, p := range pending {
		queuedSerials[p.Serial]++
	}
	if queuedSerials["101"] != 1 || queuedSerials["102"] != 1 || queuedSerials["600"] != 1 {
		t.Fatalf("unexpected pending revocations: %+v", pending)
	}
	if queuedSerials["103"] != 0 || queuedSerials["104"] != 0 || queuedSerials["105"] != 0 {
		t.Fatalf("expired/already-cleared/other-entitlement serials queued: %+v", pending)
	}

	// Only the inserted cache entry with a request ID emits CERTIFICATE_REVOKED;
	// no management AuditEvent type is added.
	certEvents := 0
	for _, event := range store.Events() {
		if event.EventType == audit.EventTypeCertificateRevoked {
			certEvents++
			var payload map[string]any
			if err := json.Unmarshal(event.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			if payload["Certificate_Serial"] != "101" {
				t.Fatalf("CERTIFICATE_REVOKED serial = %v, want 101", payload["Certificate_Serial"])
			}
			if payload["Reason"] != revokeReason {
				t.Fatalf("CERTIFICATE_REVOKED reason = %v", payload["Reason"])
			}
		} else {
			t.Fatalf("unexpected AuditEvent type %s for entitlement management", event.EventType)
		}
	}
	if certEvents != 1 {
		t.Fatalf("CERTIFICATE_REVOKED events = %d, want 1", certEvents)
	}

	cacheByID := map[string]BreakGlassCacheEntry{}
	for _, entry := range store.BreakGlassCacheEntries() {
		cacheByID[entry.ID] = entry
	}
	for _, id := range []string{"cache-active-1", "cache-active-2", "cache-expired", "cache-duplicate"} {
		entry := cacheByID[id]
		if entry.ClearedAt == nil || entry.ClearReason != revokeReason {
			t.Fatalf("cache row %s not soft-cleared with reason: %+v", id, entry)
		}
	}
	if entry := cacheByID["cache-expired"]; entry.ClearedAt == nil || *entry.ClearedAt != now {
		t.Fatalf("expired cache row should be soft-cleared at revoke time: %+v", entry)
	}
	if entry := cacheByID["cache-already-cleared"]; entry.ClearedAt == nil || !entry.ClearedAt.Equal(alreadyCleared) || entry.ClearReason != "earlier clearance" {
		t.Fatalf("already-cleared cache row was modified: %+v", entry)
	}
	if entry := cacheByID["cache-other-entitlement"]; entry.ClearedAt != nil {
		t.Fatalf("other entitlement's cache row was touched: %+v", entry)
	}

	if len(hookEvents) != 3 {
		t.Fatalf("management audit hooks = %d, want create+other-create+revoke (3): %+v", len(hookEvents), hookEvents)
	}
	revokeAudit := hookEvents[2]
	if revokeAudit.Actor != "admin@corp.example.com" || revokeAudit.Action != "REVOKE" ||
		revokeAudit.EntitlementID != ent.EntitlementID || revokeAudit.RevocationReason != revokeReason ||
		revokeAudit.RevokedCacheCertificates != 2 || revokeAudit.RevokedAt == nil || !revokeAudit.RevokedAt.Equal(now) {
		t.Fatalf("revoke management audit = %+v", revokeAudit)
	}

	// Same key/body far in the future replays the stored 200 result and keeps
	// REVOKED status with no new side effects.
	clockNow = now.Add(3650 * 24 * time.Hour)
	replay, replayed, err := svc.Revoke(ctx, ent.EntitlementID, revokeReason, "admin@corp.example.com", "idem-bg-revoke-0001", "hash-revoke-1")
	if err != nil {
		t.Fatal(err)
	}
	if !replayed || replay.RevokedCacheCertificates != 2 || replay.Entitlement.Status != BreakGlassStatusRevoked ||
		replay.Entitlement.RevokedAt == nil || !replay.Entitlement.RevokedAt.Equal(now) {
		t.Fatalf("revoke far-future replay = replayed:%v %+v", replayed, replay)
	}
	if len(store.PendingRevocations()) != len(pending) {
		t.Fatalf("replay wrote new pending revocations")
	}
	if len(store.Events()) != 1 || len(hookEvents) != 3 {
		t.Fatalf("replay wrote new events/audit: events=%d hooks=%d", len(store.Events()), len(hookEvents))
	}

	// Same key with different body conflicts even after revocation.
	if _, _, err := svc.Revoke(ctx, ent.EntitlementID, "different reason", "admin@corp.example.com", "idem-bg-revoke-0001", "hash-revoke-2"); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("same key different body error = %v, want ErrIdempotencyConflict", err)
	}
	// A new key on an already-revoked entitlement conflicts.
	if _, _, err := svc.Revoke(ctx, ent.EntitlementID, "another reason", "admin@corp.example.com", "idem-bg-revoke-0002", "hash-revoke-3"); !errors.Is(err, ErrBreakGlassEntitlementAlreadyRevoked) {
		t.Fatalf("new key on revoked error = %v, want ErrBreakGlassEntitlementAlreadyRevoked", err)
	}
	// Unknown/invalid IDs and invalid reasons.
	if _, _, err := svc.Revoke(ctx, "unknown-id", "reason", "admin", "idem-bg-revoke-0003", "hash-revoke-4"); !errors.Is(err, ErrBreakGlassEntitlementNotFound) {
		t.Fatalf("unknown revoke error = %v", err)
	}
	if _, _, err := svc.Revoke(ctx, ent.EntitlementID, "", "admin", "idem-bg-revoke-0004", "hash-revoke-5"); !errors.Is(err, ErrBreakGlassValidation) {
		t.Fatalf("invalid reason error = %v", err)
	}
}

func TestBreakGlassRevokeRollsBackOnAuditFailure(t *testing.T) {
	store := memory.New()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var hookEvents []BreakGlassManagementAudit
	svc := NewBreakGlassService(store, nil).
		WithClock(func() time.Time { return now }).
		WithManagementAuditHook(func(e BreakGlassManagementAudit) { hookEvents = append(hookEvents, e) })
	ctx := context.Background()

	ent, _, err := svc.Create(ctx, bgBaseInput(now), "admin@corp.example.com", "idem-bg-rollback-create-0001", "hash-create")
	if err != nil {
		t.Fatal(err)
	}
	reqID := "e0000000-0000-4000-8000-000000000134"
	if err := store.CreateRequest(ctx, &Request{
		ID: reqID, Status: StatusIssued, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour),
		RequestedTTLSeconds: 86400, EffectiveTTLSeconds: 86400,
		CertificatePurpose: PurposeBreakGlassCache, BreakGlassEntitlementID: ent.EntitlementID,
		Principals: []string{"alice"}, PublicKey: "ssh-ed25519 AAAA",
		Audit: AuditContext{
			ConnectionMode: ConnectionModeDirect, SubjectUUID: bgSubject, SubjectAccount: "alice",
			SubjectType: SubjectTypeHuman, InitiatorUUID: bgDevice, InitiatorHostname: "win",
			InitiatorIP: "10.0.0.1", TargetUUID: bgTarget1, TargetHostname: "db", TargetIP: "10.0.0.2",
			AppContext: "ssh", AppContextSource: AppContextSourceDeclared,
		},
	}); err != nil {
		t.Fatal(err)
	}
	entries := []*BreakGlassCacheEntry{
		{ID: "rollback-1", EntitlementID: ent.EntitlementID, DeviceUUID: bgDevice, RequestID: reqID, Serial: "701", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
		// Missing request aggregate makes CERTIFICATE_REVOKED projection fail
		// after the first entry has already been queued inside the tx.
		{ID: "rollback-2", EntitlementID: ent.EntitlementID, DeviceUUID: bgDevice, RequestID: "e0000000-0000-4000-8000-000000000999", Serial: "702", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
	}
	for _, entry := range entries {
		if err := store.CreateBreakGlassCacheEntry(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}

	if _, _, err := svc.Revoke(ctx, ent.EntitlementID, "rollback test", "admin@corp.example.com", "idem-bg-rollback-revoke-0001", "hash-revoke"); err == nil {
		t.Fatal("revoke should fail when a referenced request is missing")
	}
	got, err := svc.GetEntitlement(ctx, ent.EntitlementID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RevokedAt != nil || got.RevocationReason != nil {
		t.Fatalf("entitlement revocation was not rolled back: %+v", got)
	}
	if len(store.PendingRevocations()) != 0 {
		t.Fatalf("pending revocations were partially committed: %+v", store.PendingRevocations())
	}
	if len(store.Events()) != 0 {
		t.Fatalf("audit events were partially committed: %d", len(store.Events()))
	}
	for _, entry := range store.BreakGlassCacheEntries() {
		if entry.ClearedAt != nil {
			t.Fatalf("cache row %s clearance was not rolled back", entry.ID)
		}
	}
	if len(hookEvents) != 1 {
		t.Fatalf("rollback emitted management audit hook: %+v", hookEvents)
	}
}
