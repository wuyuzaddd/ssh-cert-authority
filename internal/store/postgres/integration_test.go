package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

// These tests require a real Postgres. They are skipped unless
// SSHCA_TEST_DATABASE_URL is set, so `go test ./...` still passes in a clean
// checkout. Run locally with:
//
//	SSHCA_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/sshca?sslmode=disable' \
//	  go test ./internal/store/postgres -run Integration -v
func integrationStore(t *testing.T) (*postgres.Store, *domain.Service) {
	t.Helper()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	store, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(store.Close)
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `TRUNCATE audit_events, audit_export_ranges, audit_batches, audit_event_tombstones,
		approvals, certificate_request_secondary_routes, idempotency_keys,
		certificate_requests, devices, subjects, ca_keys, bundles, krl_versions,
		break_glass_entitlements, enrollment_tokens, device_events, pending_revocations,
		break_glass_cache, trust_events, audit_chain RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_chain (id, last_seq, last_hash)
		VALUES (1, 0, repeat('0', 64))
		ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatalf("reset audit chain: %v", err)
	}
	svc := domain.NewService(store, domain.DefaultConfig())
	return store, svc
}

func t163DecodePayload(t *testing.T, legacy, compact []byte, encoding int16) []byte {
	t.Helper()
	raw, err := postgres.DecodeStoredAuditPayload(encoding, compact, legacy)
	if err != nil {
		t.Fatalf("decode stored audit payload: %v", err)
	}
	return raw
}

func t163ReadPayloads(t *testing.T, store *postgres.Store, query string, args ...any) [][]byte {
	t.Helper()
	rows, err := store.Pool().Query(context.Background(), query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var legacy, compact []byte
		var encoding int16
		if err := rows.Scan(&legacy, &compact, &encoding); err != nil {
			t.Fatal(err)
		}
		out = append(out, t163DecodePayload(t, legacy, compact, encoding))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func t163LogicalStateSQL(alias string) string {
	return `COALESCE((SELECT r.state FROM audit_export_ranges r
		WHERE r.start_seq <= ` + alias + `.chain_seq AND r.end_seq >= ` + alias + `.chain_seq LIMIT 1), ` + alias + `.outbox_state)`
}

func integrationRequest() *domain.Request {
	return &domain.Request{
		RequestedTTLSeconds: 300,
		Principals:          []string{"alice"},
		PublicKey:           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		Audit: domain.AuditContext{
			ConnectionMode:    domain.ConnectionModeDirect,
			SubjectUUID:       "11111111-1111-4111-8111-111111111111",
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       domain.SubjectTypeHuman,
			InitiatorUUID:     "22222222-2222-4222-8222-222222222222",
			InitiatorHostname: "win-alice-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: domain.PlatformWindows,
			TargetUUID:        "33333333-3333-4333-8333-333333333333",
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  domain.AppContextSourceDeclared,
		},
		RequiredApprovals: 1,
	}
}

func TestIntegrationMigrationsAreRepeatable(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("third migrate: %v", err)
	}
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read embedded migrations: %v", err)
	}
	var count, distinct int
	if err := store.Pool().QueryRow(ctx,
		`SELECT count(*), count(DISTINCT version) FROM schema_migrations`).Scan(&count, &distinct); err != nil {
		t.Fatal(err)
	}
	if count != distinct {
		t.Fatalf("schema_migrations has duplicate versions: total=%d distinct=%d", count, distinct)
	}
	if count < len(entries) {
		t.Fatalf("schema_migrations rows = %d, want at least %d", count, len(entries))
	}
	// Every embedded migration must be recorded. Extra rows can come from
	// another branch sharing the integration database; the repeatability check
	// does not depend on an exact global count.
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		var applied bool
		if err := store.Pool().QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, entry.Name()).Scan(&applied); err != nil {
			t.Fatal(err)
		}
		if !applied {
			t.Fatalf("migration %s was not recorded", entry.Name())
		}
	}
	for _, table := range []string{
		"certificate_requests", "approvals", "devices", "subjects", "idempotency_keys",
		"audit_events", "ca_keys", "bundles", "krl_versions", "break_glass_entitlements",
		"enrollment_tokens", "device_events", "pending_revocations", "break_glass_cache",
		"trust_events",
	} {
		var exists bool
		if err := store.Pool().QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = $1)`, table).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("table %s missing", table)
		}
	}
}

func TestIntegrationRoundTripPendingRequest(t *testing.T) {
	_, svc := integrationStore(t)
	ctx := context.Background()
	created, _, err := svc.CreateRequest(ctx, integrationRequest(), "create-1", "hash-1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.GetRequest(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.StatusPending || got.Revision != 0 {
		t.Fatalf("got %s/%d, want PENDING/0", got.Status, got.Revision)
	}
	if got.Decision != nil || got.Failure != nil || got.Certificate != nil {
		t.Fatalf("nullable fields should be nil: decision=%+v failure=%+v certificate=%q", got.Decision, got.Failure, got.Certificate)
	}
	if len(got.PolicyReasons) != 0 {
		t.Fatalf("policy reasons = %v, want empty", got.PolicyReasons)
	}
	if got.Principals[0] != "alice" || got.Audit.SubjectUUID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("unexpected round trip: %+v", got)
	}
}

func TestIntegrationS5RequestOptionsAndPendingList(t *testing.T) {
	_, svc := integrationStore(t)
	ctx := context.Background()
	req := integrationRequest()
	req.PolicyID = "policy-test"
	req.PolicyDecision = "ALLOW"
	req.PolicyReasons = []string{"TARGET_GROUP_MATCHED:test"}
	req.PolicyTTLCapSeconds = 300
	req.ApproverFallbackSeconds = 42
	req.ApproverFallbackEnabled = true
	req.Audit.ApproverDeviceUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	req.ApproverDeviceUUIDs = []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
	permitPTY := true
	req.CertificateOptions = &domain.CertificateOptions{PermitPTY: &permitPTY, SourceAddress: []string{"10.0.0.0/8"}}
	created, _, err := svc.CreateRequest(ctx, req, "create-s5", "hash-s5")
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.GetRequest(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PolicyID != "policy-test" || got.PolicyDecision != "ALLOW" || len(got.PolicyReasons) != 1 ||
		got.ApproverFallbackSeconds != 42 || !got.ApproverFallbackEnabled {
		t.Fatalf("policy metadata not persisted: %+v", got)
	}
	if len(got.ApproverDeviceUUIDs) != 2 || got.ApproverDeviceUUIDs[1] != "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" {
		t.Fatalf("routed approvers not persisted: %v", got.ApproverDeviceUUIDs)
	}
	if got.CertificateOptions == nil || len(got.CertificateOptions.SourceAddress) != 1 || got.CertificateOptions.PermitPTY == nil || !*got.CertificateOptions.PermitPTY {
		t.Fatalf("certificate options not persisted: %+v", got.CertificateOptions)
	}
	page, err := svc.ListPendingRequests(ctx, got.Audit.SubjectUUID, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || page[0].ID != got.ID {
		t.Fatalf("unexpected pending page: %+v", page)
	}
	// The optional cursor must work through the same query as the first page:
	// paging past the only request returns an empty page, not the request again.
	past, err := svc.ListPendingRequests(ctx, got.Audit.SubjectUUID, &domain.RequestCursor{CreatedAt: got.CreatedAt, RequestID: got.ID}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(past) != 0 {
		t.Fatalf("cursor page = %+v, want empty", past)
	}
	routed, err := svc.ListPendingRequestsForApprover(ctx, "99999999-9999-4999-8999-999999999999", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(routed) != 1 || routed[0].ID != got.ID {
		t.Fatalf("secondary routed approver inbox = %+v, want request %s", routed, got.ID)
	}
	unrouted, err := svc.ListPendingRequestsForApprover(ctx, "99999999-9999-4999-8999-999999999999", "cccccccc-cccc-4ccc-8ccc-cccccccccccc", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(unrouted) != 0 {
		t.Fatalf("unrouted device inbox = %+v, want empty", unrouted)
	}
}

func TestIntegrationConcurrentDecisions(t *testing.T) {
	_, svc := integrationStore(t)
	ctx := context.Background()
	req, _, err := svc.CreateRequest(ctx, integrationRequest(), "create-1", "hash-1")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	subjects := []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i, subject := range subjects {
		wg.Add(1)
		go func(i int, subject string) {
			defer wg.Done()
			_, _, err := svc.Decide(ctx, req.ID, 0,
				domain.Actor{SubjectUUID: subject, Account: subject, DeviceUUID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", AuthMethod: "WINDOWS_HELLO"},
				domain.DecisionApprove, "", fmt.Sprintf("decision-%d", i), fmt.Sprintf("hash-d%d", i))
			results <- err
		}(i, subject)
	}
	wg.Wait()
	close(results)

	var ok, conflict int
	for err := range results {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, domain.ErrRevisionConflict),
			// If the loser reads after the winner commits it observes the
			// already-APPROVED request; both outcomes prove only one decision won.
			errors.Is(err, domain.ErrRequestNotPending):
			conflict++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("ok=%d conflicts=%d, want 1/1", ok, conflict)
	}
}

func TestIntegrationDuplicateApproval(t *testing.T) {
	_, svc := integrationStore(t)
	ctx := context.Background()
	req := integrationRequest()
	req.RequiredApprovals = 2
	req, _, err := svc.CreateRequest(ctx, req, "create-1", "hash-1")
	if err != nil {
		t.Fatal(err)
	}
	actor := domain.Actor{SubjectUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Account: "alice", DeviceUUID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", AuthMethod: "WINDOWS_HELLO"}
	first, _, err := svc.Decide(ctx, req.ID, 0, actor, domain.DecisionApprove, "", "d1", "h1")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = svc.Decide(ctx, req.ID, first.Revision, actor, domain.DecisionApprove, "", "d2", "h2")
	if !errors.Is(err, domain.ErrDuplicateApproval) {
		t.Fatalf("got %v, want ErrDuplicateApproval", err)
	}
}

func TestIntegrationIdempotencyConflict(t *testing.T) {
	_, svc := integrationStore(t)
	ctx := context.Background()
	if _, _, err := svc.CreateRequest(ctx, integrationRequest(), "same-key", "hash-a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateRequest(ctx, integrationRequest(), "same-key", "hash-a"); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if _, _, err := svc.CreateRequest(ctx, integrationRequest(), "same-key", "hash-b"); !errors.Is(err, domain.ErrIdempotencyConflict) {
		t.Fatalf("got %v, want ErrIdempotencyConflict", err)
	}
}

func TestIntegrationExpiry(t *testing.T) {
	store, svc := integrationStore(t)
	ctx := context.Background()
	req, _, err := svc.CreateRequest(ctx, integrationRequest(), "create-1", "hash-1")
	if err != nil {
		t.Fatal(err)
	}
	// Pull the approval deadline into the past, then let the S1 expiry worker
	// transition the request and write the outbox event.
	if _, err := store.Pool().Exec(ctx,
		`UPDATE certificate_requests SET expires_at = now() - interval '1 second' WHERE request_id = $1`, req.ID); err != nil {
		t.Fatal(err)
	}
	count, err := svc.ExpireDue(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expired %d requests, want 1", count)
	}
	got, err := svc.GetRequest(ctx, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.StatusExpired || got.Revision != 1 {
		t.Fatalf("got %s/%d, want EXPIRED/1", got.Status, got.Revision)
	}
	var auditCount int
	if err := store.Pool().QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE request_id = $1 AND event_type = 'REQUEST_EXPIRED'`, req.ID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("expiry audit events = %d, want 1", auditCount)
	}
}

func TestIntegrationRetentionPurgeAndGone(t *testing.T) {
	store, svc := integrationStore(t)
	ctx := context.Background()
	req, _, err := svc.CreateRequest(ctx, integrationRequest(), "create-purge-1", "hash-purge-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx,
		`UPDATE certificate_requests SET expires_at = now() - interval '1 second' WHERE request_id = $1`, req.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.ExpireDue(ctx, 10); err != nil || n != 1 {
		t.Fatalf("ExpireDue = %d, %v; want 1, nil", n, err)
	}

	// Inside retention the expired request is still readable (EXPIRED, not 410).
	if n, err := svc.PurgeExpired(ctx, time.Hour, 10); err != nil || n != 0 {
		t.Fatalf("purge inside retention = %d, %v; want 0, nil", n, err)
	}
	got, err := svc.GetRequest(ctx, req.ID)
	if err != nil {
		t.Fatalf("expired request should be readable before purge: %v", err)
	}
	if got.Status != domain.StatusExpired || got.PurgedAt != nil {
		t.Fatalf("request before purge = %s/%v, want EXPIRED/nil", got.Status, got.PurgedAt)
	}
	if _, err := svc.GetRequest(ctx, "99999999-9999-4999-8999-999999999999"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown request error = %v, want ErrNotFound", err)
	}

	// Once the retention window elapsed, the tombstone makes polling Gone.
	if _, err := store.Pool().Exec(ctx,
		`UPDATE certificate_requests SET updated_at = now() - interval '2 hours' WHERE request_id = $1`, req.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.PurgeExpired(ctx, time.Hour, 10); err != nil || n != 1 {
		t.Fatalf("PurgeExpired = %d, %v; want 1, nil", n, err)
	}
	if _, err := svc.GetRequest(ctx, req.ID); !errors.Is(err, domain.ErrRequestExpired) {
		t.Fatalf("purged request error = %v, want ErrRequestExpired", err)
	}
	var purged bool
	if err := store.Pool().QueryRow(ctx,
		`SELECT purged_at IS NOT NULL FROM certificate_requests WHERE request_id = $1`, req.ID).Scan(&purged); err != nil {
		t.Fatal(err)
	}
	if !purged {
		t.Fatal("purged_at was not persisted")
	}
}

func TestIntegrationApproverRoutingSnapshot(t *testing.T) {
	_, svc := integrationStore(t)
	ctx := context.Background()

	req := integrationRequest()
	req.PolicyID = "integration-policy"
	req.PolicyDecision = "ALLOW"
	req.PrimaryApproverRoute = domain.ApproverRoute{
		Kind:              domain.ApproverRouteRule,
		RuleName:          "cross-team",
		AllowCrossSubject: true,
	}
	created, _, err := svc.CreateRequest(ctx, req, "create-t20-routing", "hash-t20-routing")
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.GetRequest(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.PrimaryApproverRoute.AllowCrossSubject {
		t.Fatal("allow_cross_subject snapshot was not persisted")
	}
	if got.PrimaryApproverRoute.Reason() != "APPROVER_RULE:cross-team" {
		t.Fatalf("routing reason = %q", got.PrimaryApproverRoute.Reason())
	}
	if !got.PrimaryApproverRoute.PolicyAuthorized() {
		t.Fatal("rule route lost its typed policy authorization on round trip")
	}

	// A policy that predates the switch must round-trip as false.
	legacy := integrationRequest()
	legacy.PolicyID = "integration-policy"
	legacy.PolicyDecision = "ALLOW"
	legacyCreated, _, err := svc.CreateRequest(ctx, legacy, "create-t20-routing-legacy", "hash-t20-routing-legacy")
	if err != nil {
		t.Fatal(err)
	}
	legacyGot, err := svc.GetRequest(ctx, legacyCreated.ID)
	if err != nil {
		t.Fatal(err)
	}
	if legacyGot.PrimaryApproverRoute.AllowCrossSubject || legacyGot.PrimaryApproverRoute.Reason() != "" {
		t.Fatalf("legacy routing route = %+v, want zero value", legacyGot.PrimaryApproverRoute)
	}
}

// T24: a SERVICE request's pending inbox must include the service owner's
// devices, otherwise the owner never sees a request the fallback would allow.
func TestIntegrationServiceOwnerFallbackPendingVisibility(t *testing.T) {
	_, svc := integrationStore(t)
	ctx := context.Background()

	owner := "11111111-1111-4111-8111-111111111111"
	ownerDevice := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	service := "99999999-9999-4999-8999-999999999999"

	req := integrationRequest()
	req.PolicyID = "integration-policy"
	req.PolicyDecision = "ALLOW"
	req.Audit.SubjectUUID = service
	req.Audit.SubjectType = domain.SubjectTypeService
	req.Audit.SubjectOwnerUUID = owner
	created, _, err := svc.CreateRequest(ctx, req, "create-t24-owner-inbox", "hash-t24-owner-inbox")
	if err != nil {
		t.Fatal(err)
	}

	page, err := svc.ListPendingRequestsForApprover(ctx, owner, ownerDevice, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || page[0].ID != created.ID {
		t.Fatalf("owner inbox = %+v, want request %s", page, created.ID)
	}

	// The owner fallback never widens visibility to an unrelated Subject.
	other, err := svc.ListPendingRequestsForApprover(ctx, "22222222-2222-4222-8222-222222222222",
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("unrelated Subject inbox = %+v, want empty", other)
	}

	// The owner must be able to decide the request it can see, and the decision
	// must persist the owner's authenticated Subject/device. This exercises the
	// Postgres create/list/decide path, not only the inbox predicate.
	decided, _, err := svc.Decide(ctx, created.ID, created.Revision, domain.Actor{
		SubjectUUID:       owner,
		Account:           "owner@corp.example.com",
		DeviceUUID:        ownerDevice,
		AuthMethod:        "DEVICE_ASSERTION",
		AssertionVerified: true,
	}, domain.DecisionApprove, "", "decide-t24-owner-inbox", "hash-decide-t24-owner-inbox")
	if err != nil {
		t.Fatalf("owner decide: %v", err)
	}
	if decided.Status != domain.StatusApproved {
		t.Fatalf("decided status = %s, want APPROVED", decided.Status)
	}
	approvals, err := svc.ListApprovals(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(approvals) != 1 || approvals[0].ApproverSubjectUUID != owner || approvals[0].ApproverDeviceUUID != ownerDevice {
		t.Fatalf("owner approval = %+v, want subject %s device %s", approvals, owner, ownerDevice)
	}
	after, err := svc.ListPendingRequestsForApprover(ctx, owner, ownerDevice, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("owner inbox after decision = %+v, want empty", after)
	}
}

func TestIntegrationAuditPersistsObservedIP(t *testing.T) {
	store, svc := integrationStore(t)
	ctx := context.Background()
	req := integrationRequest()
	req.Audit.ObservedSourceIP = "203.0.113.10"
	req.Audit.EffectivePublicIP = "203.0.113.10"
	req.Audit.IPResolution = domain.IPResolutionObservedPublicOverPrivate
	req.Audit.DeclaredIPClass = domain.IPClassPrivate
	req.Audit.ObservedIPClass = domain.IPClassPublic
	req.PolicyID = "integration-policy"
	req.PolicyDecision = "ALLOW"
	req.PolicyReasons = []string{"TARGET_GROUP_MATCHED:integration"}
	req.CertificatePurpose = domain.PurposeStandard
	created, _, err := svc.CreateRequest(ctx, req, "create-ip-1", "hash-ip-1")
	if err != nil {
		t.Fatal(err)
	}
	if created.Audit.ObservedSourceIP != "203.0.113.10" || created.Audit.EffectivePublicIP != "203.0.113.10" {
		t.Fatalf("round-trip audit IP = %+v", created.Audit)
	}

	payloads := t163ReadPayloads(t, store, `
		SELECT payload, payload_compact, payload_encoding
		FROM audit_events
		WHERE request_id = $1 AND event_type = 'REQUEST_RECEIVED'`, created.ID)
	if len(payloads) != 1 {
		t.Fatalf("REQUEST_RECEIVED payloads = %d, want 1", len(payloads))
	}
	var payloadBody map[string]any
	if err := json.Unmarshal(payloads[0], &payloadBody); err != nil {
		t.Fatal(err)
	}
	observed, _ := payloadBody["Observed_Source_IP"].(string)
	declared, _ := payloadBody["Declared_Initiator_IP"].(string)
	effective, _ := payloadBody["Effective_Public_IP"].(string)
	resolution, _ := payloadBody["IP_Resolution"].(string)
	declaredClass, _ := payloadBody["Declared_IP_Class"].(string)
	observedClass, _ := payloadBody["Observed_IP_Class"].(string)
	purpose, _ := payloadBody["Certificate_Purpose"].(string)
	if observed != "203.0.113.10" {
		t.Fatalf("Observed_Source_IP = %q, want observed transport fact", observed)
	}
	if declared != "10.10.20.15" {
		t.Fatalf("Declared_Initiator_IP = %q, want body value preserved", declared)
	}
	if effective != "203.0.113.10" || resolution != string(domain.IPResolutionObservedPublicOverPrivate) {
		t.Fatalf("effective/resolution = %q/%q", effective, resolution)
	}
	if declaredClass != "PRIVATE" || observedClass != "PUBLIC" {
		t.Fatalf("classes = %q/%q", declaredClass, observedClass)
	}
	if purpose != "STANDARD" {
		t.Fatalf("Certificate_Purpose = %q", purpose)
	}
}

// ---------------------------------------------------------------- S2 devices --

func integrationDeviceService(t *testing.T, store *postgres.Store) *domain.DeviceService {
	t.Helper()
	ca, err := deviceca.NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := devicetoken.NewManager([]byte("0123456789abcdef0123456789abcdef"), devicetoken.TTLs{Device: time.Minute, Admin: time.Minute, Approver: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return domain.NewDeviceService(store, domain.DefaultDeviceConfig(), ca, tokens)
}

func integrationCSR(t *testing.T) []byte {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "device"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func deviceSigningDER(t *testing.T, keyPEM string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("device signing key is not a PUBLIC KEY PEM")
	}
	return block.Bytes
}

func TestIntegrationDeviceEnrollmentAndRevocation(t *testing.T) {
	store, svc := integrationStore(t)
	deviceSvc := integrationDeviceService(t, store)
	ctx := context.Background()

	const deviceUUID = "d0000000-0000-4000-8000-000000000101"
	const subjectUUID = "c0000000-0000-4000-8000-000000000101"

	token, err := deviceSvc.IssueEnrollmentToken(ctx, domain.EnrollmentTokenSpec{
		DeviceUUID:     deviceUUID,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjectUUID,
		SubjectAccount: "alice@corp.example.com",
		SubjectType:    domain.SubjectTypeHuman,
	})
	if err != nil {
		t.Fatal(err)
	}
	enrolled, _, err := deviceSvc.Enroll(ctx, domain.EnrollInput{
		DeviceUUID:     deviceUUID,
		Hostname:       "win-gui-01",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjectUUID,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         integrationCSR(t),
	}, token, "integration-enroll-0001", "integration-hash-0001")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if !enrolled.ApprovalCapable {
		t.Fatal("GUI device should be approval capable")
	}

	device, err := store.GetDevice(ctx, deviceUUID)
	if err != nil {
		t.Fatal(err)
	}
	if device.MTLSFingerprintSHA256 == "" || device.MTLSNotAfter == nil {
		t.Fatalf("device mTLS binding missing: %+v", device)
	}
	if device.SigningPublicKeyPEM == "" {
		t.Fatalf("device signing key missing: %+v", device)
	}
	if _, err := x509.ParsePKIXPublicKey(deviceSigningDER(t, device.SigningPublicKeyPEM)); err != nil {
		t.Fatalf("device signing key is not PKIX: %v", err)
	}

	// Create and issue a certificate for this device so revocation has a serial
	// to queue.
	req := integrationRequest()
	req.RequiredApprovals = 0
	req.AutoSignAuthorized = true // fixture: issue without a human approval row
	req.Audit.InitiatorUUID = deviceUUID
	created, _, err := svc.CreateRequest(ctx, req, "integration-cert-0001", "integration-cert-hash-0001")
	if err != nil {
		t.Fatal(err)
	}
	certJSON, _ := json.Marshal(map[string]any{
		"certificate":        "ssh-ed25519-cert-v01@openssh.com AAAA",
		"ca_key_id":          "ca-integration-01",
		"serial":             "12345",
		"key_id":             "sshca:" + created.ID,
		"principals":         []string{"alice"},
		"valid_after":        time.Now().UTC().Format(time.RFC3339),
		"valid_before":       time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339),
		"fingerprint_sha256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		"certificate_type":   "user",
		"issued_at":          time.Now().UTC().Format(time.RFC3339),
	})
	if err := svc.MarkIssued(ctx, created.ID, created.Revision, certJSON); err != nil {
		t.Fatal(err)
	}

	if err := store.CreateBreakGlassCacheEntry(ctx, &domain.BreakGlassCacheEntry{
		ID:         "f0000000-0000-4000-8000-000000000101",
		DeviceUUID: deviceUUID,
		RequestID:  created.ID,
		Serial:     "12346",
		CAKeyID:    "ca-integration-01",
		ExpiresAt:  time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	result, _, err := deviceSvc.Revoke(ctx, deviceUUID, domain.RevokeInput{
		Reason: "integration revocation",
		Actor:  "admin@corp.example.com",
	}, "integration-revoke-0001", "integration-revoke-hash-0001")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if result.CertificatesRevoked != 2 || !result.KRLVersionPending {
		t.Fatalf("unexpected revoke result: %+v", result)
	}

	// Same-key retry replays the first response and writes nothing new.
	replay, replayed, err := deviceSvc.Revoke(ctx, deviceUUID, domain.RevokeInput{
		Reason: "integration revocation",
		Actor:  "admin@corp.example.com",
	}, "integration-revoke-0001", "integration-revoke-hash-0001")
	if err != nil || !replayed {
		t.Fatalf("same-key revoke retry: replayed=%v err=%v", replayed, err)
	}
	if !replay.RevokedAt.Equal(result.RevokedAt) || replay.CertificatesRevoked != result.CertificatesRevoked {
		t.Fatalf("replayed revoke result = %+v, want %+v", replay, result)
	}

	// A new key for an already revoked device is a no-op for the KRL queue and
	// the audit trail.
	repeated, replayed, err := deviceSvc.Revoke(ctx, deviceUUID, domain.RevokeInput{
		Reason: "integration revocation",
		Actor:  "admin@corp.example.com",
	}, "integration-revoke-0002", "integration-revoke-hash-0002")
	if err != nil {
		t.Fatalf("repeat revoke: %v", err)
	}
	if replayed {
		t.Fatal("new Idempotency-Key must not be treated as a replay")
	}
	if repeated.CertificatesRevoked != 0 || repeated.KRLVersionPending {
		t.Fatalf("repeat revocation reported new work: %+v", repeated)
	}
	if !repeated.RevokedAt.Truncate(time.Microsecond).Equal(result.RevokedAt.Truncate(time.Microsecond)) {
		t.Fatalf("repeat revocation changed revoked_at: %s -> %s", result.RevokedAt, repeated.RevokedAt)
	}

	var pending int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM pending_revocations WHERE device_uuid = $1`, deviceUUID).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 2 {
		t.Fatalf("pending_revocations = %d, want 2", pending)
	}

	var cleared int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM break_glass_cache WHERE device_uuid = $1 AND cleared_at IS NOT NULL`, deviceUUID).Scan(&cleared); err != nil {
		t.Fatal(err)
	}
	if cleared != 1 {
		t.Fatalf("cleared break-glass entries = %d, want 1", cleared)
	}

	var certificateAudits int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'CERTIFICATE_REVOKED'`).Scan(&certificateAudits); err != nil {
		t.Fatal(err)
	}
	if certificateAudits != 2 {
		t.Fatalf("CERTIFICATE_REVOKED audit events = %d, want 2", certificateAudits)
	}
	revokedPayloads := t163ReadPayloads(t, store, `
		SELECT payload, payload_compact, payload_encoding
		FROM audit_events WHERE event_type = 'CERTIFICATE_REVOKED'`)
	var serials []string
	for _, raw := range revokedPayloads {
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		if serial, ok := body["Certificate_Serial"].(string); ok {
			serials = append(serials, serial)
		}
	}
	sort.Strings(serials)
	auditedSerials := strings.Join(serials, ",")
	if auditedSerials != "12345,12346" {
		t.Fatalf("audited certificate serials = %q, want 12345,12346", auditedSerials)
	}

	var revokedEvents int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM device_events WHERE device_uuid = $1 AND event_type = 'DEVICE_REVOKED'`, deviceUUID).Scan(&revokedEvents); err != nil {
		t.Fatal(err)
	}
	if revokedEvents != 1 {
		t.Fatalf("DEVICE_REVOKED events = %d, want 1", revokedEvents)
	}
	var auditSubject, auditAccount string
	if err := store.Pool().QueryRow(ctx, `SELECT details->>'subject_uuid', details->>'subject_account'
		FROM device_events WHERE device_uuid = $1 AND event_type = 'DEVICE_REVOKED'`, deviceUUID).Scan(&auditSubject, &auditAccount); err != nil {
		t.Fatal(err)
	}
	if auditSubject != subjectUUID || auditAccount != "alice@corp.example.com" {
		t.Fatalf("revocation audit subject = %s/%s, want %s/alice@corp.example.com", auditSubject, auditAccount, subjectUUID)
	}
}

func TestIntegrationStaleApprovalCapabilitySweep(t *testing.T) {
	store, _ := integrationStore(t)
	deviceSvc := integrationDeviceService(t, store)
	ctx := context.Background()

	const deviceUUID = "d0000000-0000-4000-8000-000000000102"
	const subjectUUID = "c0000000-0000-4000-8000-000000000102"
	token, err := deviceSvc.IssueEnrollmentToken(ctx, domain.EnrollmentTokenSpec{
		DeviceUUID:     deviceUUID,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjectUUID,
		SubjectAccount: "alice@corp.example.com",
		SubjectType:    domain.SubjectTypeHuman,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := deviceSvc.Enroll(ctx, domain.EnrollInput{
		DeviceUUID:     deviceUUID,
		Hostname:       "win-gui-02",
		Platform:       domain.PlatformWindows,
		ClientType:     domain.ClientTypeWindowsGUI,
		SubjectUUID:    subjectUUID,
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         integrationCSR(t),
	}, token, "integration-enroll-0002", "integration-hash-0002"); err != nil {
		t.Fatal(err)
	}

	// Make the device look 31 days stale on heartbeat and keep it approval
	// capable, then run the sweep.
	if _, err := store.Pool().Exec(ctx,
		`UPDATE devices SET created_at = now() - interval '31 days', last_seen_at = NULL, last_approval_at = NULL WHERE device_uuid = $1`,
		deviceUUID); err != nil {
		t.Fatal(err)
	}
	count, err := deviceSvc.RevokeStaleApprovalCapability(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("swept %d devices, want 1", count)
	}
	device, err := store.GetDevice(ctx, deviceUUID)
	if err != nil {
		t.Fatal(err)
	}
	if device.ApprovalCapable || device.ApprovalRevokedAt == nil {
		t.Fatalf("device should have lost approval capability: %+v", device)
	}
}

// TestIntegrationAutoSignAuditRecordsGrant verifies the T11 audit evidence is
// durable: a zero-approval request authorized by a verified LocalGrant records
// the grant id, grant type and auto-sign flag in the same outbox transaction.
func TestIntegrationAutoSignAuditRecordsGrant(t *testing.T) {
	store, svc := integrationStore(t)
	ctx := context.Background()

	req := integrationRequest()
	req.RequiredApprovals = 0
	req.AutoSignAuthorized = true
	req.LocalGrantID = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
	req.LocalGrantVerified = true
	created, _, err := svc.CreateRequest(ctx, req, "integration-auto-sign-0001", "integration-auto-sign-hash-0001")
	if err != nil {
		t.Fatalf("create auto-sign request: %v", err)
	}
	if created.Status != domain.StatusApproved {
		t.Fatalf("status = %s, want APPROVED", created.Status)
	}

	approvalPayloads := t163ReadPayloads(t, store,
		`SELECT payload, payload_compact, payload_encoding FROM audit_events
		WHERE request_id = $1 AND event_type = 'APPROVAL_GRANTED'`, created.ID)
	if len(approvalPayloads) != 1 {
		t.Fatalf("approval audit payloads = %d, want 1", len(approvalPayloads))
	}
	var body map[string]any
	if err := json.Unmarshal(approvalPayloads[0], &body); err != nil {
		t.Fatal(err)
	}
	if body["Grant_ID"] != req.LocalGrantID {
		t.Fatalf("Grant_ID = %v, want %s", body["Grant_ID"], req.LocalGrantID)
	}
	if body["Grant_Type"] != "LOCAL_GRANT" || body["Auto_Sign"] != true {
		t.Fatalf("grant audit fields = %#v", body)
	}
	if body["Local_Grant_Status"] != "VERIFIED" {
		t.Fatalf("Local_Grant_Status = %v, want VERIFIED", body["Local_Grant_Status"])
	}
}
