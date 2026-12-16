package domain_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/rand"
	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

func t134Entitlement(now time.Time) domain.BreakGlassEntitlement {
	return domain.BreakGlassEntitlement{
		EntitlementID: "bge-2026-12-16-001",
		SubjectUUID:   "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
		TargetUUIDs:   []string{"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"},
		TTLSeconds:    86400,
		NotBefore:     now.Add(-time.Hour),
		NotAfter:      now.Add(24 * time.Hour),
	}
}

func TestT134BreakGlassAuthorizationPrecedence(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	subject := "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f"
	target := "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	base := t134Entitlement(now)

	if err := domain.ValidateBreakGlassCacheAuthorization(nil, subject, target, now); !errors.Is(err, domain.ErrBreakGlassEntitlementInvalid) {
		t.Fatalf("nil entitlement error = %v", err)
	}
	if err := domain.ValidateBreakGlassCacheAuthorization(&base, subject, target, now); err != nil {
		t.Fatalf("active matching entitlement rejected: %v", err)
	}
	if err := domain.ValidateBreakGlassCacheAuthorization(&base, strings.ToUpper(subject), strings.ToUpper(target), now); err != nil {
		t.Fatalf("canonical uppercase subject/target rejected: %v", err)
	}

	scheduled := base
	scheduled.NotBefore = now.Add(time.Hour)
	scheduled.NotAfter = now.Add(2 * time.Hour)
	if err := domain.ValidateBreakGlassCacheAuthorization(&scheduled, subject, target, now); !errors.Is(err, domain.ErrBreakGlassEntitlementInvalid) {
		t.Fatalf("scheduled error = %v", err)
	}
	expired := base
	expired.NotBefore = now.Add(-2 * time.Hour)
	expired.NotAfter = now
	if err := domain.ValidateBreakGlassCacheAuthorization(&expired, "wrong", "wrong", now); !errors.Is(err, domain.ErrBreakGlassEntitlementExpired) {
		t.Fatalf("expired precedence error = %v", err)
	}
	revokedAt := now.Add(-time.Second)
	revoked := expired
	revoked.RevokedAt = &revokedAt
	if err := domain.ValidateBreakGlassCacheAuthorization(&revoked, "wrong", "wrong", now); !errors.Is(err, domain.ErrBreakGlassEntitlementRevoked) {
		t.Fatalf("revoked precedence error = %v", err)
	}
	wrongSubject := base
	wrongSubject.SubjectUUID = "11111111-1111-4111-8111-111111111111"
	if err := domain.ValidateBreakGlassCacheAuthorization(&wrongSubject, subject, "not-a-target", now); !errors.Is(err, domain.ErrBreakGlassEntitlementInvalid) {
		t.Fatalf("subject mismatch precedence error = %v", err)
	}
	wrongTarget := base
	wrongTarget.TargetUUIDs = []string{"1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d"}
	if err := domain.ValidateBreakGlassCacheAuthorization(&wrongTarget, subject, target, now); !errors.Is(err, domain.ErrBreakGlassTargetNotAllowed) {
		t.Fatalf("target mismatch error = %v", err)
	}
}

func TestT134EffectiveBreakGlassCacheTTL(t *testing.T) {
	cases := []struct {
		name      string
		requested int
		policyCap int
		entTTL    int
		remaining time.Duration
		want      int
	}{
		{"requested smallest", 1800, 86400, 86400, 24 * time.Hour, 1800},
		{"policy cap smallest", 21600, 3600, 86400, 24 * time.Hour, 3600},
		{"entitlement ttl smallest", 21600, 86400, 7200, 24 * time.Hour, 7200},
		{"remaining smallest", 21600, 86400, 86400, 7200 * time.Second, 7200},
		{"remaining exactly 300", 300, 86400, 86400, 300 * time.Second, 300},
		{"remaining 299", 300, 86400, 86400, 299 * time.Second, 299},
		{"cap below 300", 300, 299, 86400, 24 * time.Hour, 299},
		{"hard max clamp", 999999, 999999, 999999, 30 * 24 * time.Hour, 604800},
		{"zero cap fails closed", 300, 0, 86400, 24 * time.Hour, 0},
		{"expired remaining", 300, 86400, 86400, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := domain.EffectiveBreakGlassCacheTTL(tc.requested, tc.policyCap, tc.entTTL, tc.remaining); got != tc.want {
				t.Fatalf("effective ttl = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestT134BreakGlassEntitlementIDCanonicalLookup(t *testing.T) {
	store := memory.New()
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	svc := domain.NewBreakGlassService(store, nil).WithClock(func() time.Time { return now })
	ent, _, err := svc.Create(context.Background(), domain.BreakGlassEntitlementInput{
		SubjectUUID: "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
		TargetUUIDs: []string{"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"},
		TTLSeconds:  86400,
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		ApprovedBy:  "alice.admin@corp.example.com",
		Reason:      "Regional CA outage contingency",
	}, "admin@corp.example.com", "t134-canonical-create-0001", "hash-canonical-create")
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.GetEntitlement(context.Background(), strings.ToUpper(ent.EntitlementID))
	if err != nil {
		t.Fatalf("uppercase entitlement lookup failed: %v", err)
	}
	if got.EntitlementID != ent.EntitlementID {
		t.Fatalf("lookup id = %q, want %q", got.EntitlementID, ent.EntitlementID)
	}
}

func t134BGRequest(entID string, now time.Time) *domain.Request {
	req := baseRequest()
	req.RequestedTTLSeconds = 3600
	req.CertificatePurpose = domain.PurposeBreakGlassCache
	req.BreakGlassEntitlementID = entID
	req.RequiredApprovals = 0
	req.EntitlementApproved = true
	req.PolicyID = "t134-policy"
	req.PolicyDecision = "ALLOW"
	req.PolicyReasons = []string{"BREAK_GLASS_ALLOWED"}
	req.PolicyTTLCapSeconds = 3600
	req.CreatedAt = now
	return req
}

func t134BGCertificate(requestID, entID, serial string, validBefore time.Time) []byte {
	raw, err := json.Marshal(map[string]any{
		"certificate":                "ssh-ed25519-cert-v01@openssh.com AAAA",
		"ca_key_id":                  "ca-2026-01",
		"serial":                     serial,
		"key_id":                     "sshca:" + requestID,
		"principals":                 []string{"alice"},
		"valid_after":                validBefore.Add(-time.Hour).Format(time.RFC3339),
		"valid_before":               validBefore.Format(time.RFC3339),
		"fingerprint_sha256":         "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		"certificate_type":           "user",
		"certificate_purpose":        "BREAK_GLASS_CACHE",
		"break_glass_entitlement_id": entID,
		"issued_at":                  validBefore.Add(-time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		panic(err)
	}
	return raw
}

func TestT134BreakGlassMarkIssuedCacheAndAtomicRollback(t *testing.T) {
	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	entID := "bge-2026-12-16-002"

	t.Run("approved entitlement request issues once and inserts cache", func(t *testing.T) {
		h := newHarness(t)
		h.now = now
		req := t134BGRequest(entID, now)
		created, replayed, err := h.svc.CreateRequest(context.Background(), req, "t134-dom-create-0001", "hash-create-1")
		if err != nil || replayed {
			t.Fatalf("create: replayed=%v err=%v", replayed, err)
		}
		if created.Status != domain.StatusApproved || created.Revision != 1 || !created.EntitlementApproved {
			t.Fatalf("created = %s rev=%d approved=%v", created.Status, created.Revision, created.EntitlementApproved)
		}
		if len(h.store.Events()) != 1 || h.store.Events()[0].EventType != audit.EventTypeRequestReceived {
			t.Fatalf("create events = %+v, want only REQUEST_RECEIVED", h.store.Events())
		}
		certJSON := t134BGCertificate(created.ID, entID, "6001", now.Add(time.Hour))
		if err := h.svc.MarkIssued(context.Background(), created.ID, created.Revision, certJSON); err != nil {
			t.Fatalf("mark issued: %v", err)
		}
		issued, err := h.svc.GetRequest(context.Background(), created.ID)
		if err != nil {
			t.Fatal(err)
		}
		if issued.Status != domain.StatusIssued || issued.Revision != 2 {
			t.Fatalf("issued = %s rev=%d", issued.Status, issued.Revision)
		}
		events := h.store.Events()
		if len(events) != 2 || events[1].EventType != audit.EventTypeCertificateIssued {
			t.Fatalf("events = %+v, want REQUEST_RECEIVED + CERTIFICATE_ISSUED", events)
		}
		entries := h.store.BreakGlassCacheEntries()
		if len(entries) != 1 {
			t.Fatalf("cache entries = %d, want 1", len(entries))
		}
		entry := entries[0]
		if entry.EntitlementID != entID || entry.DeviceUUID != initiatorUUID || entry.RequestID != created.ID ||
			entry.Serial != "6001" || entry.CAKeyID != "ca-2026-01" || !entry.ExpiresAt.Equal(now.Add(time.Hour)) ||
			!entry.CreatedAt.Equal(now) {
			t.Fatalf("unexpected cache entry: %+v", entry)
		}
		if err := h.svc.MarkIssued(context.Background(), created.ID, created.Revision, certJSON); !errors.Is(err, domain.ErrRequestNotPending) {
			t.Fatalf("second mark issued error = %v, want ErrRequestNotPending", err)
		}
		if len(h.store.BreakGlassCacheEntries()) != 1 || len(h.store.Events()) != 2 {
			t.Fatalf("replayed mark issued added side effects")
		}
	})

	t.Run("cache insert failure rolls back request and audit", func(t *testing.T) {
		h := newHarness(t)
		h.now = now
		req := t134BGRequest(entID, now)
		created, _, err := h.svc.CreateRequest(context.Background(), req, "t134-dom-rollback-0001", "hash-rollback")
		if err != nil {
			t.Fatal(err)
		}
		seed := &domain.BreakGlassCacheEntry{
			ID: "f0000000-0000-4000-8000-000000001340", EntitlementID: entID,
			DeviceUUID: initiatorUUID, RequestID: "f0000000-0000-4000-8000-000000001341",
			Serial: "6001", CAKeyID: "ca-2026-01", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}
		if err := h.store.CreateBreakGlassCacheEntry(context.Background(), seed); err != nil {
			t.Fatal(err)
		}
		certJSON := t134BGCertificate(created.ID, entID, "6001", now.Add(time.Hour))
		if err := h.svc.MarkIssued(context.Background(), created.ID, created.Revision, certJSON); err == nil {
			t.Fatal("mark issued should fail on duplicate cache serial")
		}
		stored, err := h.svc.GetRequest(context.Background(), created.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Status != domain.StatusApproved || stored.Revision != 1 || len(stored.Certificate) != 0 {
			t.Fatalf("request was not rolled back: %s rev=%d cert=%s", stored.Status, stored.Revision, stored.Certificate)
		}
		if len(h.store.Events()) != 1 || h.store.Events()[0].EventType != audit.EventTypeRequestReceived {
			t.Fatalf("audit not rolled back: %+v", h.store.Events())
		}
		if entries := h.store.BreakGlassCacheEntries(); len(entries) != 1 || entries[0].ID != seed.ID {
			t.Fatalf("cache not rolled back: %+v", entries)
		}
	})

	t.Run("mark failed inserts no cache", func(t *testing.T) {
		h := newHarness(t)
		h.now = now
		req := t134BGRequest(entID, now)
		created, _, err := h.svc.CreateRequest(context.Background(), req, "t134-dom-failed-0001", "hash-failed")
		if err != nil {
			t.Fatal(err)
		}
		if err := h.svc.MarkFailed(context.Background(), created.ID, created.Revision,
			domain.Failure{Code: "KMS_UNAVAILABLE", Message: "down", Retryable: true}); err != nil {
			t.Fatal(err)
		}
		if len(h.store.BreakGlassCacheEntries()) != 0 {
			t.Fatalf("failed issuance wrote cache entries: %+v", h.store.BreakGlassCacheEntries())
		}
	})

	t.Run("standard certificate forbids break_glass_entitlement_id", func(t *testing.T) {
		h := newHarness(t)
		h.now = now
		req := baseRequest()
		req.RequestedTTLSeconds = 300
		created, _, err := h.svc.CreateRequest(context.Background(), req, "t134-dom-std-0001", "hash-std")
		if err != nil {
			t.Fatal(err)
		}
		approved, _, err := h.svc.Decide(context.Background(), created.ID, created.Revision, actor(approver1UUID, "alice"),
			domain.DecisionApprove, "", "t134-dom-std-decide", "hash-std-decide")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{
			"certificate":                "ssh-ed25519-cert-v01@openssh.com AAAA",
			"ca_key_id":                  "ca-2026-01",
			"serial":                     "6002",
			"valid_before":               now.Add(5 * time.Minute).Format(time.RFC3339),
			"certificate_purpose":        "STANDARD",
			"break_glass_entitlement_id": entID,
		})
		before := len(h.store.Events())
		if err := h.svc.MarkIssued(context.Background(), created.ID, approved.Revision, raw); err == nil {
			t.Fatal("standard certificate with break_glass_entitlement_id was accepted")
		}
		stored, _ := h.svc.GetRequest(context.Background(), created.ID)
		if stored.Status != domain.StatusApproved || len(stored.Certificate) != 0 || len(h.store.Events()) != before {
			t.Fatalf("standard invalid certificate was not rolled back: %+v", stored)
		}
	})

	t.Run("break glass certificate missing entitlement id is rejected", func(t *testing.T) {
		h := newHarness(t)
		h.now = now
		req := t134BGRequest(entID, now)
		created, _, err := h.svc.CreateRequest(context.Background(), req, "t134-dom-missing-0001", "hash-missing")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{
			"certificate":         "ssh-ed25519-cert-v01@openssh.com AAAA",
			"ca_key_id":           "ca-2026-01",
			"serial":              "6003",
			"valid_before":        now.Add(time.Hour).Format(time.RFC3339),
			"certificate_purpose": "BREAK_GLASS_CACHE",
		})
		if err := h.svc.MarkIssued(context.Background(), created.ID, created.Revision, raw); err == nil {
			t.Fatal("break glass certificate missing entitlement id was accepted")
		}
		if len(h.store.BreakGlassCacheEntries()) != 0 {
			t.Fatalf("invalid certificate wrote cache entries")
		}
	})

	t.Run("entitlement approved flag requires break glass purpose", func(t *testing.T) {
		h := newHarness(t)
		req := baseRequest()
		req.EntitlementApproved = true
		req.RequiredApprovals = 0
		if _, _, err := h.svc.CreateRequest(context.Background(), req, "t134-dom-flag-0001", "hash-flag"); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Fatalf("standard EntitlementApproved error = %v, want ErrInvalidRequest", err)
		}
	})
}

func TestT134EntitlementRevokeKRLContainsOnlyUnexpiredCacheSerial(t *testing.T) {
	store := memory.New()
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
	if _, err := trust.AddCAKey(context.Background(), domain.AddCAKeyInput{
		KeyID: "ca-2026-01", PublicKey: caLine, Actor: "test", Reason: "bootstrap",
	}); err != nil {
		t.Fatal(err)
	}

	ent, _, err := breakGlass.Create(context.Background(), domain.BreakGlassEntitlementInput{
		SubjectUUID: "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
		TargetUUIDs: []string{"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"},
		TTLSeconds:  86400,
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		ApprovedBy:  "alice.admin@corp.example.com",
		Reason:      "Regional CA outage contingency",
	}, "admin@corp.example.com", "t134-krl-ent-create-0001", "hash-krl-ent-create")
	if err != nil {
		t.Fatal(err)
	}
	req := t134BGRequest(ent.EntitlementID, now)
	created, _, err := requests.CreateRequest(context.Background(), req, "t134-krl-create-0001", "hash-krl-create")
	if err != nil {
		t.Fatal(err)
	}
	certJSON := t134BGCertificate(created.ID, ent.EntitlementID, "6001", now.Add(time.Hour))
	if err := requests.MarkIssued(context.Background(), created.ID, created.Revision, certJSON); err != nil {
		t.Fatal(err)
	}
	// Seed an expired cache row under the same entitlement; it must be cleared
	// but never queued for the KRL.
	if err := store.CreateBreakGlassCacheEntry(context.Background(), &domain.BreakGlassCacheEntry{
		ID: "f0000000-0000-4000-8000-000000001350", EntitlementID: ent.EntitlementID,
		DeviceUUID: initiatorUUID, RequestID: created.ID, Serial: "6002",
		CAKeyID: "ca-2026-01", ExpiresAt: now.Add(-time.Second), CreatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	result, _, err := breakGlass.Revoke(context.Background(), ent.EntitlementID, "restored", "admin@corp.example.com",
		"t134-krl-revoke-0001", "hash-krl-revoke")
	if err != nil {
		t.Fatal(err)
	}
	if result.RevokedCacheCertificates != 1 {
		t.Fatalf("revoked cache certificates = %d, want 1", result.RevokedCacheCertificates)
	}
	pending := store.PendingRevocations()
	if len(pending) != 1 || pending[0].Serial != "6001" {
		t.Fatalf("pending revocations = %+v, want only 6001", pending)
	}
	krl, err := trust.GetKRL(context.Background())
	if err != nil {
		t.Fatalf("generate KRL: %v", err)
	}
	assertKRLSerials(t, krl.KRL, caSigner, []uint64{6001}, []uint64{6002})
}
