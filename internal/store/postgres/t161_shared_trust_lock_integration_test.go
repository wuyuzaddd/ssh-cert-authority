package postgres_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	contract "sshca.local/contract"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/trustguard"
)

const (
	t161DeviceUUID    = "d1610000-0000-4000-8000-000000000161"
	t161SubjectUUID   = "11111111-1111-4111-8111-111111111161"
	t161TargetUUID    = "33333333-3333-4333-8333-333333333161"
	t161ApproverUUID  = "a1610000-0000-4000-8000-000000000161"
	t161ApproverAcct  = "approver@corp.example.com"
	t161EntitlementID = "bge-t161-shared-lock"
)

type t161Gate struct {
	ch   chan struct{}
	once sync.Once
}

func newT161Gate() *t161Gate { return &t161Gate{ch: make(chan struct{})} }

func (g *t161Gate) Release() {
	if g == nil {
		return
	}
	g.once.Do(func() { close(g.ch) })
}

func (g *t161Gate) wait(ctx context.Context) error {
	if g == nil {
		return nil
	}
	select {
	case <-g.ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// t161TestSigner is a real ed25519 crypto.Signer plus a deterministic barrier:
// each Sign call announces arrival and waits on its per-call gate (or the
// fallback gate) until released or the context is cancelled.
type t161TestSigner struct {
	keyID   string
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	arrived chan struct{}
	gates   []*t161Gate
	failErr error

	signCalls atomic.Int32
}

func newT161TestSigner(t *testing.T, keyID string, gates ...*t161Gate) *t161TestSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &t161TestSigner{
		keyID: keyID, pub: pub, priv: priv,
		arrived: make(chan struct{}, 64), gates: gates,
	}
}

func (s *t161TestSigner) KeyID() string     { return s.keyID }
func (s *t161TestSigner) Algorithm() string { return ssh.KeyAlgoED25519 }

func (s *t161TestSigner) PublicKey(context.Context) (crypto.PublicKey, error) {
	return s.pub, nil
}

func (s *t161TestSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
	idx := int(s.signCalls.Add(1)) - 1
	if s.arrived != nil {
		s.arrived <- struct{}{}
	}
	if idx < len(s.gates) {
		if err := s.gates[idx].wait(ctx); err != nil {
			return nil, err
		}
	}
	if s.failErr != nil {
		return nil, s.failErr
	}
	return ed25519.Sign(s.priv, data), nil
}

func (s *t161TestSigner) authorizedKeyLine(t *testing.T) string {
	t.Helper()
	sshPub, err := ssh.NewPublicKey(s.pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func t161GuardedIssuer(t *testing.T, repo domain.Repository, s *t161TestSigner, now time.Time) *trustguard.Issuer {
	t.Helper()
	inner, err := signer.NewIssuer(s, signer.IssuerConfig{
		MaxStandardTTL:   time.Hour,
		MaxBreakGlassTTL: 7 * 24 * time.Hour,
		ClockSkew:        30 * time.Second,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	guard := trustguard.New(repo, s, s.keyID).WithClock(func() time.Time { return now })
	return trustguard.NewIssuer(inner, guard)
}

func t161AddKey(t *testing.T, trust *domain.TrustService, s *t161TestSigner, now time.Time) {
	t.Helper()
	if _, err := trust.AddCAKey(context.Background(), domain.AddCAKeyInput{
		KeyID:     s.keyID,
		PublicKey: s.authorizedKeyLine(t),
		NotBefore: now.Add(-time.Minute),
		Actor:     "integration",
	}); err != nil {
		t.Fatalf("add CA key %s: %v", s.keyID, err)
	}
}

func t161IssueRequest(t *testing.T, serial uint64) signer.IssueRequest {
	t.Helper()
	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshUserPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatal(err)
	}
	return signer.IssueRequest{
		RequestID:  fmt.Sprintf("6f9619ff-8b86-4c8f-a3f5-%012d", serial),
		Serial:     serial,
		PublicKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshUserPub))),
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Purpose:    domain.PurposeStandard,
	}
}

type t161IssueOutcome struct {
	issued *signer.IssuedCertificate
	err    error
}

type t161LockCounts struct {
	shared           int
	waitingExclusive int
	exclusive        int
}

func t161ReadLockCounts(t *testing.T, store *postgres.Store) t161LockCounts {
	t.Helper()
	var counts t161LockCounts
	err := store.Pool().QueryRow(context.Background(), `
		SELECT
			count(*) FILTER (WHERE granted AND mode = 'ShareLock')::int,
			count(*) FILTER (WHERE NOT granted AND mode = 'ExclusiveLock')::int,
			count(*) FILTER (WHERE granted AND mode = 'ExclusiveLock')::int
		FROM pg_locks
		WHERE locktype = 'advisory'
		  AND objsubid = 1
		  AND (classid::bigint << 32 | objid::bigint) = 1397966915`).
		Scan(&counts.shared, &counts.waitingExclusive, &counts.exclusive)
	if err != nil {
		t.Fatalf("read trust advisory lock counts: %v", err)
	}
	return counts
}

func t161WaitLocks(t *testing.T, store *postgres.Store, mutationDone <-chan error, want func(t161LockCounts) bool) t161LockCounts {
	t.Helper()
	deadline := time.After(5 * time.Second)
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		counts := t161ReadLockCounts(t, store)
		if want(counts) {
			return counts
		}
		if mutationDone != nil {
			select {
			case err := <-mutationDone:
				t.Fatalf("exclusive trust mutation returned while issuance held the shared lock: err=%v counts=%+v", err, counts)
			default:
			}
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for trust advisory lock state: counts=%+v", counts)
		case <-ticker.C:
		}
	}
}

func t161WaitArrived(t *testing.T, s *t161TestSigner, n int) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for i := 0; i < n; i++ {
		select {
		case <-s.arrived:
		case <-deadline:
			t.Fatalf("only %d of %d issuance transactions reached signer.Sign; shared trust lock did not allow concurrent issuers", i, n)
		}
	}
}

func t161WaitOutcome(t *testing.T, done <-chan t161IssueOutcome) t161IssueOutcome {
	t.Helper()
	select {
	case out := <-done:
		return out
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for guarded issuance result")
		return t161IssueOutcome{}
	}
}

// TestIntegrationT161TrustLockFunctionUsesSharedMode proves migration 0024 is
// applied and the live lock-and-get helper takes the shared lock mode on the
// trust advisory key while keeping the same single-call fresh-snapshot read.
func TestIntegrationT161TrustLockFunctionUsesSharedMode(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	var definition string
	if err := store.Pool().QueryRow(ctx, `
		SELECT pg_get_functiondef('sshca_lock_trust_and_get_ca_key(text)'::regprocedure)`).
		Scan(&definition); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(definition, "pg_advisory_xact_lock_shared(1397966915)") {
		t.Fatalf("live sshca_lock_trust_and_get_ca_key is not shared-locked:\n%s", definition)
	}
	if strings.Contains(definition, "PERFORM pg_advisory_xact_lock(1397966915)") {
		t.Fatalf("live sshca_lock_trust_and_get_ca_key still takes the exclusive lock:\n%s", definition)
	}
	var applied bool
	if err := store.Pool().QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM schema_migrations
			WHERE version = '0024_s13_shared_trust_lock.sql'
		)`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if !applied {
		t.Fatal("migration 0024_s13_shared_trust_lock.sql was not recorded")
	}
	var functions int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = current_schema()
		  AND p.proname = 'sshca_lock_trust_and_get_ca_key'`).Scan(&functions); err != nil {
		t.Fatal(err)
	}
	if functions != 1 {
		t.Fatalf("sshca_lock_trust_and_get_ca_key functions = %d, want 1 replaced function", functions)
	}
}

// TestIntegrationT161SharedTrustLockAllowsConcurrentIssuance blocks two guarded
// issuance transactions in the signer and proves both reach the signer at the
// same time while holding shared trust advisory locks. Under the old exclusive
// helper the second issuer blocks on the lock and this barrier times out.
func TestIntegrationT161SharedTrustLockAllowsConcurrentIssuance(t *testing.T) {
	store, _ := integrationStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
		WithClock(func() time.Time { return now })

	gates := []*t161Gate{newT161Gate(), newT161Gate()}
	s := newT161TestSigner(t, "ca-t161-shared", gates...)
	t161AddKey(t, trust, s, now)
	guarded := t161GuardedIssuer(t, store, s, now)

	done := make(chan t161IssueOutcome, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		req := t161IssueRequest(t, uint64(16101+i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			issued, err := guarded.Issue(ctx, req)
			done <- t161IssueOutcome{issued: issued, err: err}
		}()
	}
	defer wg.Wait()
	defer func() {
		for _, gate := range gates {
			gate.Release()
		}
	}()

	t161WaitArrived(t, s, 2)
	counts := t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
		return c.shared >= 2
	})
	if counts.exclusive != 0 || counts.waitingExclusive != 0 {
		t.Fatalf("expected only shared trust locks during concurrent issuance, got %+v", counts)
	}

	for _, gate := range gates {
		gate.Release()
	}
	for i := 0; i < 2; i++ {
		out := t161WaitOutcome(t, done)
		if out.err != nil || out.issued == nil {
			t.Fatalf("concurrent issuance %d failed: issued=%+v err=%v", i, out.issued, out.err)
		}
		if out.issued.CAKeyID != s.keyID {
			t.Fatalf("issued CA key id = %q, want %q", out.issued.CAKeyID, s.keyID)
		}
	}
	if calls := s.signCalls.Load(); calls != 2 {
		t.Fatalf("signer.Sign calls = %d, want 2", calls)
	}
	t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
		return c.shared == 0 && c.waitingExclusive == 0 && c.exclusive == 0
	})
}

type t161HTTPHarness struct {
	store         *postgres.Store
	svc           *domain.Service
	server        *httptest.Server
	signer        *t161TestSigner
	gates         []*t161Gate
	policy        *t161Policy
	devices       *t161Devices
	now           time.Time
	devicePriv    ed25519.PrivateKey
	userPubLine   string
	userFinger    string
	entitlementID string
}

func t161DevicePublicKeyPEM(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type t161Policy struct {
	decision policy.Decision
}

func (p *t161Policy) Evaluate(context.Context, policy.Input) (policy.Decision, error) {
	return p.decision, nil
}

type t161Devices struct {
	device   *domain.Device
	approver *domain.Device
	subject  *domain.Subject
}

func (d *t161Devices) Enroll(context.Context, domain.EnrollInput, string, string, string) (*domain.EnrollResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (d *t161Devices) Revoke(context.Context, string, domain.RevokeInput, string, string) (*domain.RevokeResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (d *t161Devices) AuthenticateDevice(_ context.Context, token, _ string) (*domain.Device, error) {
	if token != "device-token" {
		return nil, domain.ErrDeviceTokenInvalid
	}
	copy := *d.device
	return &copy, nil
}

func (d *t161Devices) GetSubject(_ context.Context, subjectUUID string) (*domain.Subject, error) {
	if subjectUUID != d.subject.UUID {
		return nil, domain.ErrNotFound
	}
	copy := *d.subject
	return &copy, nil
}

func (d *t161Devices) GetDevice(_ context.Context, deviceUUID string) (*domain.Device, error) {
	if deviceUUID == d.device.UUID {
		copy := *d.device
		return &copy, nil
	}
	if deviceUUID == d.approver.UUID {
		copy := *d.approver
		return &copy, nil
	}
	return nil, domain.ErrDeviceNotFound
}

func (d *t161Devices) AuthorizeApprover(_ context.Context, deviceUUID string) (*domain.Device, error) {
	if deviceUUID != d.approver.UUID {
		return nil, domain.ErrDeviceNotFound
	}
	copy := *d.approver
	return &copy, nil
}

func (d *t161Devices) RecordApprovalActivity(context.Context, string) error { return nil }

func newT161HTTPHarness(t *testing.T, mode string) *t161HTTPHarness {
	t.Helper()
	store, svc := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	// The entitlement fixture has a 24h window around now; keep the request
	// service on the same fixed clock as the API and BreakGlass services so
	// break-glass validation cannot expire when wall-clock time advances.
	svc.WithClock(clock)

	devicePub, devicePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devicePEM := t161DevicePublicKeyPEM(t, devicePub)
	device := &domain.Device{
		UUID:                t161DeviceUUID,
		Hostname:            "win-alice-t161",
		Platform:            domain.PlatformWindows,
		ClientType:          domain.ClientTypeWindowsGUI,
		ApprovalCapable:     true,
		SubjectUUID:         t161SubjectUUID,
		SigningPublicKeyPEM: devicePEM,
		Revision:            1,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	approver := &domain.Device{
		UUID:                t161ApproverUUID,
		Hostname:            "win-approver-t161",
		Platform:            domain.PlatformWindows,
		ClientType:          domain.ClientTypeWindowsGUI,
		ApprovalCapable:     true,
		SubjectUUID:         t161SubjectUUID,
		SigningPublicKeyPEM: devicePEM,
		Revision:            1,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	subject := &domain.Subject{
		UUID:      t161SubjectUUID,
		Account:   "alice@corp.example.com",
		Type:      domain.SubjectTypeHuman,
		CreatedAt: now,
		UpdatedAt: now,
	}

	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshUserPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatal(err)
	}

	decision := policy.Decision{
		Effect:                  policy.EffectAllow,
		PolicyID:                "t161-integration-policy",
		Reasons:                 []string{"TARGET_GROUP_MATCHED:t161"},
		TTLCap:                  5 * time.Minute,
		ApproverFallback:        15 * time.Second,
		ApproverFallbackEnabled: true,
	}
	switch mode {
	case "decision":
		decision.RequiredApprovals = 1
		decision.ApproverDeviceUUID = t161ApproverUUID
		decision.ApproverDeviceUUIDs = []string{t161ApproverUUID}
	case "autosign":
		decision.RequiredApprovals = 0
		decision.AutoSignAllowed = true
	case "breakglass":
		decision.RequiredApprovals = 0
		decision.AutoSignAllowed = false
		decision.BreakGlassAllowed = true
		decision.TTLCap = 24 * time.Hour
	case "failure":
		decision.RequiredApprovals = 0
		decision.AutoSignAllowed = true
	default:
		t.Fatalf("unknown T161 harness mode %q", mode)
	}

	trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).WithClock(clock)
	gates := []*t161Gate{newT161Gate(), newT161Gate()}
	s := newT161TestSigner(t, "ca-t161-http", gates...)
	t161AddKey(t, trust, s, now)
	guarded := t161GuardedIssuer(t, store, s, now)

	bgSvc := domain.NewBreakGlassService(store, nil).WithClock(clock)
	entitlementID := t161EntitlementID
	if mode == "breakglass" {
		ent := &domain.BreakGlassEntitlement{
			EntitlementID: entitlementID,
			SubjectUUID:   t161SubjectUUID,
			TargetUUIDs:   []string{t161TargetUUID},
			TTLSeconds:    86400,
			NotBefore:     now.Add(-time.Hour),
			NotAfter:      now.Add(24 * time.Hour),
			ApprovedBy:    "alice.admin@corp.example.com",
			Reason:        "T161 integration shared lock",
			CreatedAt:     now.Add(-time.Hour),
		}
		if err := store.CreateBreakGlassEntitlement(ctx, ent); err != nil {
			t.Fatalf("seed BreakGlass entitlement: %v", err)
		}
	}

	resolver, err := api.NewSourceIPResolver(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireAssertion := false
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	devices := &t161Devices{device: device, approver: approver, subject: subject}
	pol := &t161Policy{decision: decision}
	handler := api.NewHandlerWithServices(nil, logger, api.DeviceOptions{}, api.CertificateOptions{
		Requests:                 svc,
		Devices:                  devices,
		Policy:                   pol,
		Issuer:                   guarded,
		BreakGlass:               bgSvc,
		RequireApprovalAssertion: &requireAssertion,
		SourceIP:                 resolver,
		Clock:                    fixedClock{now: now},
		Logger:                   logger,
		ApproverAuth: func(token, _ string) (api.ApproverPrincipal, error) {
			if token != "approver-token" {
				return api.ApproverPrincipal{}, errors.New("invalid approver token")
			}
			return api.ApproverPrincipal{
				Account:    t161ApproverAcct,
				DeviceUUID: t161ApproverUUID,
				AuthMethod: "WINDOWS_HELLO",
			}, nil
		},
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	t.Cleanup(func() {
		for _, gate := range gates {
			gate.Release()
		}
	})

	h := &t161HTTPHarness{
		store: store, svc: svc, server: server, signer: s, gates: gates,
		policy: pol, devices: devices,
		now: now, devicePriv: devicePriv,
		userPubLine:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshUserPub))),
		userFinger:    ssh.FingerprintSHA256(sshUserPub),
		entitlementID: entitlementID,
	}
	return h
}

func (h *t161HTTPHarness) standardBody() contract.CertificateRequest {
	return contract.CertificateRequest{
		PublicKey:  h.userPubLine,
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Audit: contract.AuditContext{
			ConnectionMode:    contract.ConnectionModeDirect,
			SubjectUUID:       contract.UUID(t161SubjectUUID),
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       contract.SubjectTypeHuman,
			InitiatorUUID:     contract.UUID(t161DeviceUUID),
			InitiatorHostname: "win-alice-t161",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: contract.PlatformWindows,
			TargetUUID:        contract.UUID(t161TargetUUID),
			TargetHostname:    "prod-db-t161",
			TargetIP:          "10.10.30.8",
			AppContext:        "ssh",
			AppContextSource:  contract.AppContextSourceDeclared,
		},
	}
}

func (h *t161HTTPHarness) breakGlassBody() contract.CertificateRequest {
	body := h.standardBody()
	body.TTLSeconds = 3600
	body.CertificatePurpose = contract.CertificatePurposeBreakGlassCache
	body.BreakGlassEntitlementID = contract.EntitlementID(h.entitlementID)
	return body
}

func (h *t161HTTPHarness) signedLocalGrant(t *testing.T, grantID string) *contract.LocalGrant {
	t.Helper()
	grant := localgrant.Grant{
		GrantID:                    grantID,
		DeviceUUID:                 t161DeviceUUID,
		ProcessIdentity:            "t161-test|4242|2026-12-19T07:55:00Z",
		TargetUUID:                 t161TargetUUID,
		Principal:                  "alice",
		PublicKeyFingerprintSHA256: h.userFinger,
		IssuedAt:                   h.now.Add(-5 * time.Minute),
		ExpiresAt:                  h.now.Add(10 * time.Minute),
	}
	grant.Signature = base64.StdEncoding.EncodeToString(
		ed25519.Sign(h.devicePriv, localgrant.CanonicalPayload(grant)))
	return &contract.LocalGrant{
		GrantID:                    contract.UUID(grant.GrantID),
		DeviceUUID:                 contract.UUID(grant.DeviceUUID),
		ProcessIdentity:            grant.ProcessIdentity,
		TargetUUID:                 contract.UUID(grant.TargetUUID),
		Principal:                  grant.Principal,
		PublicKeyFingerprintSHA256: grant.PublicKeyFingerprintSHA256,
		IssuedAt:                   grant.IssuedAt,
		ExpiresAt:                  grant.ExpiresAt,
		Signature:                  grant.Signature,
	}
}

func (h *t161HTTPHarness) request(ctx context.Context, method, path, token, idempotencyKey string, body any) (int, []byte) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			panic(err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.server.URL+path, reader)
	if err != nil {
		panic(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		panic(err)
	}
	return resp.StatusCode, payload
}

type t161HTTPResult struct {
	status int
	body   []byte
}

func (h *t161HTTPHarness) runBarrier(t *testing.T, start func(ctx context.Context, i int) t161HTTPResult) []t161HTTPResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan t161HTTPResult, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			done <- start(ctx, i)
		}(i)
	}
	t161WaitArrived(t, h.signer, 2)
	counts := t161WaitLocks(t, h.store, nil, func(c t161LockCounts) bool {
		return c.shared >= 2
	})
	if counts.exclusive != 0 || counts.waitingExclusive != 0 {
		t.Fatalf("expected only shared trust locks during HTTP issuance, got %+v", counts)
	}
	for _, gate := range h.gates {
		gate.Release()
	}
	results := make([]t161HTTPResult, 0, 2)
	for i := 0; i < 2; i++ {
		select {
		case result := <-done:
			results = append(results, result)
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatalf("timed out waiting for HTTP issuance %d", i)
		}
	}
	return results
}

func (h *t161HTTPHarness) requestIDFromStatus(t *testing.T, status int, body []byte, wantStatus int) string {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("HTTP status = %d, want %d: %s", status, wantStatus, body)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(body, &receipt); err != nil {
		t.Fatalf("decode request receipt: %v (%s)", err, body)
	}
	return string(receipt.RequestID)
}

func (h *t161HTTPHarness) assertIssued(t *testing.T, requestIDs ...string) {
	t.Helper()
	for _, requestID := range requestIDs {
		var status string
		var certificate []byte
		if err := h.store.Pool().QueryRow(context.Background(), `
			SELECT status, certificate FROM certificate_requests WHERE request_id = $1`, requestID).
			Scan(&status, &certificate); err != nil {
			t.Fatalf("load request %s: %v", requestID, err)
		}
		if status != string(domain.StatusIssued) || len(certificate) == 0 {
			t.Fatalf("request %s status=%s cert_bytes=%d, want ISSUED with certificate", requestID, status, len(certificate))
		}
	}
}

// TestIntegrationT161SharedLockCoversIssuanceEntryPoints exercises the three
// production issuance entry points through the real HTTP handler and Postgres
// store: approval decision, LocalGrant auto-sign, and BreakGlass cache
// issuance. Each starts two requests that must both reach the blocking signer
// concurrently under the shared trust lock.
func TestIntegrationT161SharedLockCoversIssuanceEntryPoints(t *testing.T) {
	t.Run("decision", func(t *testing.T) {
		h := newT161HTTPHarness(t, "decision")
		ctx := context.Background()
		receipts := make([]contract.RequestReceipt, 2)
		for i := 0; i < 2; i++ {
			status, body := h.request(ctx, http.MethodPost, "/v1/certificates", "device-token",
				fmt.Sprintf("t161-decision-create-%04d", i), h.standardBody())
			id := h.requestIDFromStatus(t, status, body, http.StatusAccepted)
			var receipt contract.RequestReceipt
			if err := json.Unmarshal(body, &receipt); err != nil {
				t.Fatal(err)
			}
			if string(receipt.RequestID) != id {
				t.Fatalf("receipt id mismatch: %s vs %s", receipt.RequestID, id)
			}
			receipts[i] = receipt
		}
		results := h.runBarrier(t, func(ctx context.Context, i int) t161HTTPResult {
			req := contract.ApprovalDecisionRequest{
				Decision:         contract.ApprovalDecision("APPROVE"),
				ExpectedRevision: receipts[i].Revision,
				Reason:           "approve T161 decision barrier",
				Approver: contract.ApproverIdentity{
					Account:         t161ApproverAcct,
					DeviceUUID:      contract.UUID(t161ApproverUUID),
					Hostname:        "win-approver-t161",
					IP:              "10.10.20.16",
					AuthMethod:      "WINDOWS_HELLO",
					AuthenticatedAt: h.now,
				},
			}
			status, body := h.request(ctx, http.MethodPost,
				"/v1/approvals/"+string(receipts[i].RequestID)+"/decision",
				"approver-token", fmt.Sprintf("t161-decision-issue-%04d", i), req)
			return t161HTTPResult{status: status, body: body}
		})
		for i, result := range results {
			if result.status != http.StatusOK {
				t.Fatalf("decision %d status=%d body=%s", i, result.status, result.body)
			}
			var decided contract.ApprovalDecisionResponse
			if err := json.Unmarshal(result.body, &decided); err != nil {
				t.Fatalf("decode decision response %d: %v", i, err)
			}
			if decided.Status != "ISSUED" || !decided.CertificateReady {
				t.Fatalf("decision %d response = %+v, want ISSUED ready", i, decided)
			}
		}
		h.assertIssued(t, string(receipts[0].RequestID), string(receipts[1].RequestID))
	})

	t.Run("local_grant_auto_sign", func(t *testing.T) {
		h := newT161HTTPHarness(t, "autosign")
		results := h.runBarrier(t, func(ctx context.Context, i int) t161HTTPResult {
			body := h.standardBody()
			body.LocalGrant = h.signedLocalGrant(t, fmt.Sprintf("f1610000-0000-4000-8000-%012d", i+1))
			status, payload := h.request(ctx, http.MethodPost, "/v1/certificates", "device-token",
				fmt.Sprintf("t161-autosign-issue-%04d", i), body)
			return t161HTTPResult{status: status, body: payload}
		})
		requestIDs := make([]string, 0, len(results))
		for i, result := range results {
			requestIDs = append(requestIDs, h.requestIDFromStatus(t, result.status, result.body, http.StatusAccepted))
			if requestIDs[i] == "" {
				t.Fatalf("auto-sign result %d missing request id", i)
			}
		}
		h.assertIssued(t, requestIDs...)
	})

	t.Run("break_glass_cache", func(t *testing.T) {
		h := newT161HTTPHarness(t, "breakglass")
		results := h.runBarrier(t, func(ctx context.Context, i int) t161HTTPResult {
			status, payload := h.request(ctx, http.MethodPost, "/v1/certificates", "device-token",
				fmt.Sprintf("t161-breakglass-issue-%04d", i), h.breakGlassBody())
			return t161HTTPResult{status: status, body: payload}
		})
		requestIDs := make([]string, 0, len(results))
		for i, result := range results {
			requestIDs = append(requestIDs, h.requestIDFromStatus(t, result.status, result.body, http.StatusAccepted))
			if requestIDs[i] == "" {
				t.Fatalf("break-glass result %d missing request id", i)
			}
		}
		h.assertIssued(t, requestIDs...)
		if calls := h.signer.signCalls.Load(); calls != 2 {
			t.Fatalf("break-glass signer calls = %d, want 2", calls)
		}
	})
}

// TestIntegrationT161ExclusiveMutationWaitsForAllInFlightIssuers proves the
// rotation/revocation ordering invariant with shared issuance locks: the
// exclusive trust mutation waits while both shared signers are in flight, still
// waits after one finishes, commits only after the last signer commits, and
// then new issuance with the old key fails closed without calling the signer.
func TestIntegrationT161ExclusiveMutationWaitsForAllInFlightIssuers(t *testing.T) {
	for _, mutation := range []string{"deprecate", "revoke"} {
		t.Run(mutation, func(t *testing.T) {
			store, _ := integrationStore(t)
			ctx := context.Background()
			now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
			trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
				WithClock(func() time.Time { return now })

			gates := []*t161Gate{newT161Gate(), newT161Gate()}
			oldSigner := newT161TestSigner(t, "ca-t161-old", gates...)
			newSigner := newT161TestSigner(t, "ca-t161-new")
			t161AddKey(t, trust, oldSigner, now)
			t161AddKey(t, trust, newSigner, now)
			guardedOld := t161GuardedIssuer(t, store, oldSigner, now)
			guardedNew := t161GuardedIssuer(t, store, newSigner, now)

			done := make(chan t161IssueOutcome, 2)
			var wg sync.WaitGroup
			for i := 0; i < 2; i++ {
				req := t161IssueRequest(t, uint64(16111+i))
				wg.Add(1)
				go func() {
					defer wg.Done()
					issued, err := guardedOld.Issue(ctx, req)
					done <- t161IssueOutcome{issued: issued, err: err}
				}()
			}
			defer wg.Wait()
			defer func() {
				for _, gate := range gates {
					gate.Release()
				}
			}()

			t161WaitArrived(t, oldSigner, 2)
			t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
				return c.shared >= 2
			})

			mutationCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			mutationDone := make(chan error, 1)
			go func() {
				if mutation == "deprecate" {
					_, err := trust.DeprecateCAKey(mutationCtx, domain.DeprecateCAKeyInput{
						KeyID: oldSigner.keyID, ReplacedByKeyID: newSigner.keyID,
						DeprecatedAt: now, Actor: "integration", Reason: "rotation",
					})
					mutationDone <- err
					return
				}
				_, err := trust.RevokeCAKey(mutationCtx, domain.RevokeCAKeyInput{
					KeyID: oldSigner.keyID, Reason: "compromise", Actor: "integration",
				})
				mutationDone <- err
			}()

			counts := t161WaitLocks(t, store, mutationDone, func(c t161LockCounts) bool {
				return c.waitingExclusive >= 1
			})
			if counts.shared < 2 || counts.exclusive != 0 {
				t.Fatalf("expected two shared holders and waiting exclusive mutation, got %+v", counts)
			}

			// Release only the first signer. The mutation must remain blocked
			// on the second shared holder.
			gates[0].Release()
			first := t161WaitOutcome(t, done)
			if first.err != nil || first.issued == nil {
				t.Fatalf("first in-flight issue failed: issued=%+v err=%v", first.issued, first.err)
			}
			select {
			case out := <-done:
				t.Fatalf("second in-flight issue finished before its gate was released: %+v", out)
			default:
			}
			counts = t161WaitLocks(t, store, mutationDone, func(c t161LockCounts) bool {
				return c.shared >= 1 && c.waitingExclusive >= 1
			})
			if counts.shared != 1 || counts.exclusive != 0 {
				t.Fatalf("expected one shared holder and waiting exclusive mutation after first release, got %+v", counts)
			}

			gates[1].Release()
			second := t161WaitOutcome(t, done)
			if second.err != nil || second.issued == nil {
				t.Fatalf("second in-flight issue failed: issued=%+v err=%v", second.issued, second.err)
			}
			select {
			case err := <-mutationDone:
				if err != nil {
					t.Fatalf("%s after in-flight issuers: %v", mutation, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s did not commit after all shared signers finished", mutation)
			}
			t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
				return c.shared == 0 && c.waitingExclusive == 0 && c.exclusive == 0
			})

			keys, err := trust.ListCAKeys(ctx)
			if err != nil {
				t.Fatal(err)
			}
			wantStatus := domain.CAKeyDeprecated
			if mutation == "revoke" {
				wantStatus = domain.CAKeyRevoked
			}
			found := false
			for _, key := range keys {
				if key.KeyID == oldSigner.keyID && key.Status == wantStatus {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s did not commit %s: %+v", mutation, wantStatus, keys)
			}

			// New issuance with the old key must see the committed mutation
			// and fail closed before signer.Sign.
			callsBefore := oldSigner.signCalls.Load()
			issued, err := guardedOld.Issue(ctx, t161IssueRequest(t, 16119))
			if err == nil || issued != nil {
				t.Fatalf("old-key issuance after %s succeeded: issued=%+v err=%v", mutation, issued, err)
			}
			if signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
				t.Fatalf("old-key issuance after %s err=%v code=%s retryable=%v",
					mutation, err, signer.CodeOf(err), signer.IsRetryable(err))
			}
			if got := oldSigner.signCalls.Load(); got != callsBefore {
				t.Fatalf("old signer.Sign calls after %s = %d, want unchanged %d", mutation, got, callsBefore)
			}

			// The replacement ACTIVE key still signs, proving rotation was not
			// wedged by the waiting exclusive mutation.
			issuedNew, err := guardedNew.Issue(ctx, t161IssueRequest(t, 16120))
			if err != nil || issuedNew == nil {
				t.Fatalf("new-key issuance after %s failed: issued=%+v err=%v", mutation, issuedNew, err)
			}
		})
	}
}

// TestIntegrationT161SharedLockFailClosedErrors proves signer failures,
// cancellation, timeout, unavailable DB and invalid key states reject issuance
// without signing or leaving any partial request/audit state, and that rolling
// back or committing a failed guarded transaction releases the shared lock so
// an exclusive mutation can proceed.
func TestIntegrationT161SharedLockFailClosedErrors(t *testing.T) {
	t.Run("signer failure releases shared lock", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
		trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
			WithClock(func() time.Time { return now })
		s := newT161TestSigner(t, "ca-t161-fail")
		s.failErr = errors.New("mock KMS signing failure")
		keep := newT161TestSigner(t, "ca-t161-keep")
		t161AddKey(t, trust, s, now)
		req := t161IssueRequest(t, 16131)
		t161AddKey(t, trust, keep, now)
		guarded := t161GuardedIssuer(t, store, s, now)

		issued, err := guarded.Issue(ctx, req)
		if err == nil || issued != nil {
			t.Fatalf("signer failure issued=%+v err=%v, want rejection", issued, err)
		}
		if calls := s.signCalls.Load(); calls != 1 {
			t.Fatalf("signer.Sign calls = %d, want 1", calls)
		}
		var requests, audits int
		if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM certificate_requests`).Scan(&requests); err != nil {
			t.Fatal(err)
		}
		if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&audits); err != nil {
			t.Fatal(err)
		}
		if requests != 0 || audits != 0 {
			t.Fatalf("signer failure left state: requests=%d audit_events=%d", requests, audits)
		}
		t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
			return c.shared == 0 && c.waitingExclusive == 0 && c.exclusive == 0
		})
		mutationCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if _, err := trust.DeprecateCAKey(mutationCtx, domain.DeprecateCAKeyInput{
			KeyID: s.keyID, ReplacedByKeyID: keep.keyID,
			DeprecatedAt: now, Actor: "integration", Reason: "after failure",
		}); err != nil {
			t.Fatalf("mutation blocked after signer failure rollback: %v", err)
		}
	})

	for _, tc := range []struct {
		name    string
		timeout bool
	}{
		{name: "context cancel during signer"},
		{name: "context deadline during signer", timeout: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := integrationStore(t)
			ctx := context.Background()
			now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
			trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
				WithClock(func() time.Time { return now })
			gates := []*t161Gate{newT161Gate()}
			defer gates[0].Release()
			s := newT161TestSigner(t, "ca-t161-cancel", gates...)
			keep := newT161TestSigner(t, "ca-t161-cancel-keep")
			t161AddKey(t, trust, s, now)
			t161AddKey(t, trust, keep, now)
			guarded := t161GuardedIssuer(t, store, s, now)

			issueCtx, cancel := context.WithCancel(ctx)
			if tc.timeout {
				issueCtx, cancel = context.WithTimeout(ctx, 150*time.Millisecond)
			}
			defer cancel()
			done := make(chan t161IssueOutcome, 1)
			go func() {
				issued, err := guarded.Issue(issueCtx, t161IssueRequest(t, 16132))
				done <- t161IssueOutcome{issued: issued, err: err}
			}()
			t161WaitArrived(t, s, 1)
			if !tc.timeout {
				cancel()
			}
			var out t161IssueOutcome
			select {
			case out = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("guarded issuance did not return after context cancellation/timeout")
			}
			if out.err == nil || out.issued != nil {
				t.Fatalf("cancelled issuance issued=%+v err=%v, want rejection", out.issued, out.err)
			}
			wantCtxErr := context.Canceled
			if tc.timeout {
				wantCtxErr = context.DeadlineExceeded
			}
			if !errors.Is(out.err, wantCtxErr) {
				t.Fatalf("issuance error = %v, want wrapped %v", out.err, wantCtxErr)
			}
			var requests, audits int
			if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM certificate_requests`).Scan(&requests); err != nil {
				t.Fatal(err)
			}
			if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&audits); err != nil {
				t.Fatal(err)
			}
			if requests != 0 || audits != 0 {
				t.Fatalf("cancelled issuance left state: requests=%d audit_events=%d", requests, audits)
			}
			t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
				return c.shared == 0 && c.waitingExclusive == 0 && c.exclusive == 0
			})
			mutationCtx, mutationCancel := context.WithTimeout(ctx, 3*time.Second)
			defer mutationCancel()
			if _, err := trust.DeprecateCAKey(mutationCtx, domain.DeprecateCAKeyInput{
				KeyID: s.keyID, ReplacedByKeyID: keep.keyID,
				DeprecatedAt: now, Actor: "integration", Reason: "after cancel",
			}); err != nil {
				t.Fatalf("mutation blocked after cancelled issuance rollback: %v", err)
			}
		})
	}

	t.Run("database unavailable fails closed", func(t *testing.T) {
		ctx := context.Background()
		now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
		dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
		if dsn == "" {
			t.Fatal("integrationStore passed but SSHCA_TEST_DATABASE_URL is empty")
		}
		broken, err := postgres.Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		broken.Close()
		s := newT161TestSigner(t, "ca-t161-db-down")
		guarded := t161GuardedIssuer(t, broken, s, now)
		issued, err := guarded.Issue(ctx, t161IssueRequest(t, 16133))
		if err == nil || issued != nil {
			t.Fatalf("DB-unavailable issuance issued=%+v err=%v, want rejection", issued, err)
		}
		if signer.CodeOf(err) != signer.CodeKMSUnavailable || !signer.IsRetryable(err) {
			t.Fatalf("DB-unavailable error code=%s retryable=%v err=%v", signer.CodeOf(err), signer.IsRetryable(err), err)
		}
		if calls := s.signCalls.Load(); calls != 0 {
			t.Fatalf("signer.Sign calls on DB failure = %d, want 0", calls)
		}
	})

	t.Run("invalid key states fail before signing", func(t *testing.T) {
		store, _ := integrationStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
		trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
			WithClock(func() time.Time { return now })
		oldSigner := newT161TestSigner(t, "ca-t161-state-old")
		keepSigner := newT161TestSigner(t, "ca-t161-state-keep")
		t161AddKey(t, trust, oldSigner, now)
		t161AddKey(t, trust, keepSigner, now)

		guardedOld := t161GuardedIssuer(t, store, oldSigner, now)
		if _, err := trust.DeprecateCAKey(ctx, domain.DeprecateCAKeyInput{
			KeyID: oldSigner.keyID, ReplacedByKeyID: keepSigner.keyID,
			DeprecatedAt: now, Actor: "integration", Reason: "state test",
		}); err != nil {
			t.Fatal(err)
		}
		callsBefore := oldSigner.signCalls.Load()
		if issued, err := guardedOld.Issue(ctx, t161IssueRequest(t, 16134)); err == nil || issued != nil ||
			signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
			t.Fatalf("DEPRECATED key issue issued=%+v err=%v code=%s retryable=%v",
				issued, err, signer.CodeOf(err), signer.IsRetryable(err))
		}
		if oldSigner.signCalls.Load() != callsBefore {
			t.Fatal("DEPRECATED key reached signer.Sign")
		}
		if _, err := trust.RevokeCAKey(ctx, domain.RevokeCAKeyInput{
			KeyID: oldSigner.keyID, Reason: "state test", Actor: "integration", Emergency: true,
		}); err != nil {
			t.Fatal(err)
		}
		if issued, err := guardedOld.Issue(ctx, t161IssueRequest(t, 16135)); err == nil || issued != nil ||
			signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
			t.Fatalf("REVOKED key issue issued=%+v err=%v code=%s retryable=%v",
				issued, err, signer.CodeOf(err), signer.IsRetryable(err))
		}
		if oldSigner.signCalls.Load() != callsBefore {
			t.Fatal("REVOKED key reached signer.Sign")
		}

		// Missing key row fails closed before signer.PublicKey/Sign.
		missingSigner := newT161TestSigner(t, "ca-t161-missing")
		guardedMissing := t161GuardedIssuer(t, store, missingSigner, now)
		if issued, err := guardedMissing.Issue(ctx, t161IssueRequest(t, 16136)); err == nil || issued != nil ||
			signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
			t.Fatalf("missing key issue issued=%+v err=%v code=%s retryable=%v",
				issued, err, signer.CodeOf(err), signer.IsRetryable(err))
		}
		if missingSigner.signCalls.Load() != 0 {
			t.Fatal("missing key reached signer.Sign")
		}

		// Fingerprint mismatch fails closed without signing.
		mismatchRow := newT161TestSigner(t, "ca-t161-mismatch-row")
		t161AddKey(t, trust, mismatchRow, now)
		mismatchConfigured := newT161TestSigner(t, "ca-t161-mismatch-row")
		guardedMismatch := t161GuardedIssuer(t, store, mismatchConfigured, now)
		if issued, err := guardedMismatch.Issue(ctx, t161IssueRequest(t, 16137)); err == nil || issued != nil ||
			signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
			t.Fatalf("mismatched key issue issued=%+v err=%v code=%s retryable=%v",
				issued, err, signer.CodeOf(err), signer.IsRetryable(err))
		}
		if mismatchConfigured.signCalls.Load() != 0 {
			t.Fatal("mismatched key reached signer.Sign")
		}

		// Not-yet-valid and expired trust windows fail closed even when the row
		// status is ACTIVE.
		expiredSigner := newT161TestSigner(t, "ca-t161-expired")
		notAfter := now.Add(-time.Minute)
		if _, err := trust.AddCAKey(ctx, domain.AddCAKeyInput{
			KeyID: expiredSigner.keyID, PublicKey: expiredSigner.authorizedKeyLine(t),
			NotBefore: now.Add(-time.Hour), NotAfter: &notAfter, Actor: "integration",
		}); err != nil {
			t.Fatal(err)
		}
		guardedExpired := t161GuardedIssuer(t, store, expiredSigner, now)
		if issued, err := guardedExpired.Issue(ctx, t161IssueRequest(t, 16138)); err == nil || issued != nil ||
			signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
			t.Fatalf("expired key issue issued=%+v err=%v code=%s retryable=%v",
				issued, err, signer.CodeOf(err), signer.IsRetryable(err))
		}
		if expiredSigner.signCalls.Load() != 0 {
			t.Fatal("expired key reached signer.Sign")
		}
		futureSigner := newT161TestSigner(t, "ca-t161-future")
		if _, err := trust.AddCAKey(ctx, domain.AddCAKeyInput{
			KeyID: futureSigner.keyID, PublicKey: futureSigner.authorizedKeyLine(t),
			NotBefore: now.Add(time.Hour), Actor: "integration",
		}); err != nil {
			t.Fatal(err)
		}
		guardedFuture := t161GuardedIssuer(t, store, futureSigner, now)
		if issued, err := guardedFuture.Issue(ctx, t161IssueRequest(t, 16139)); err == nil || issued != nil ||
			signer.CodeOf(err) != signer.CodeSigningFailed || signer.IsRetryable(err) {
			t.Fatalf("future key issue issued=%+v err=%v code=%s retryable=%v",
				issued, err, signer.CodeOf(err), signer.IsRetryable(err))
		}
		if futureSigner.signCalls.Load() != 0 {
			t.Fatal("future key reached signer.Sign")
		}
	})
}

// TestIntegrationT161ConcurrentIssuanceAndMutationsDoNotDeadlock runs several
// shared issuance transactions while exclusive bundle mutations queue, then
// releases everything and requires bounded completion with no leaked locks.
func TestIntegrationT161ConcurrentIssuanceAndMutationsDoNotDeadlock(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	trust := domain.NewTrustService(store, domain.DefaultTrustConfig()).
		WithClock(func() time.Time { return now })
	gates := []*t161Gate{newT161Gate(), newT161Gate(), newT161Gate(), newT161Gate()}
	s := newT161TestSigner(t, "ca-t161-nolock", gates...)
	t161AddKey(t, trust, s, now)
	guarded := t161GuardedIssuer(t, store, s, now)

	issueDone := make(chan t161IssueOutcome, len(gates))
	var issueWG sync.WaitGroup
	for i := range gates {
		req := t161IssueRequest(t, uint64(16151+i))
		issueWG.Add(1)
		go func() {
			defer issueWG.Done()
			issued, err := guarded.Issue(ctx, req)
			issueDone <- t161IssueOutcome{issued: issued, err: err}
		}()
	}
	defer issueWG.Wait()
	defer func() {
		for _, gate := range gates {
			gate.Release()
		}
	}()
	t161WaitArrived(t, s, len(gates))
	t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
		return c.shared >= len(gates)
	})

	mutationCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	const mutationCount = 3
	mutationDone := make(chan error, mutationCount)
	for i := 0; i < mutationCount; i++ {
		go func(i int) {
			_, err := trust.GenerateBundle(mutationCtx, "integration", fmt.Sprintf("concurrent bundle %d", i))
			mutationDone <- err
		}(i)
	}
	t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
		return c.waitingExclusive >= 1
	})
	for _, gate := range gates {
		gate.Release()
	}
	for i := 0; i < len(gates); i++ {
		out := t161WaitOutcome(t, issueDone)
		if out.err != nil || out.issued == nil {
			t.Fatalf("issuance %d failed during concurrent mutation: issued=%+v err=%v", i, out.issued, out.err)
		}
	}
	for i := 0; i < mutationCount; i++ {
		select {
		case err := <-mutationDone:
			if err != nil {
				t.Fatalf("GenerateBundle %d failed: %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("GenerateBundle %d did not complete after shared issuers finished (deadlock?)", i)
		}
	}
	t161WaitLocks(t, store, nil, func(c t161LockCounts) bool {
		return c.shared == 0 && c.waitingExclusive == 0 && c.exclusive == 0
	})
}

// TestIntegrationT161FailureEntryPointHasNoIssuedCertificate checks that an
// auto-sign signer failure through the HTTP path leaves the request terminal
// FAILED with no certificate and no CERTIFICATE_ISSUED audit event.
func TestIntegrationT161FailureEntryPointHasNoIssuedCertificate(t *testing.T) {
	h := newT161HTTPHarness(t, "failure")
	h.signer.failErr = errors.New("mock signer outage")
	for _, gate := range h.gates {
		gate.Release()
	}
	ctx := context.Background()
	body := h.standardBody()
	body.LocalGrant = h.signedLocalGrant(t, "f1610000-0000-4000-8000-000000000099")
	status, payload := h.request(ctx, http.MethodPost, "/v1/certificates", "device-token",
		"t161-failure-autosign-0001", body)
	requestID := h.requestIDFromStatus(t, status, payload, http.StatusAccepted)
	var reqStatus, failureCode string
	var certificate []byte
	if err := h.store.Pool().QueryRow(ctx, `
		SELECT status, coalesce(failure->>'code',''), certificate
		FROM certificate_requests WHERE request_id = $1`, requestID).
		Scan(&reqStatus, &failureCode, &certificate); err != nil {
		t.Fatal(err)
	}
	if reqStatus != string(domain.StatusFailed) || len(certificate) != 0 {
		t.Fatalf("failed issuance status=%s cert_bytes=%d, want FAILED with no certificate", reqStatus, len(certificate))
	}
	if failureCode == "" {
		t.Fatal("failed issuance did not persist a failure code")
	}
	var issuedAudits int
	if err := h.store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE request_id = $1 AND event_type = 'CERTIFICATE_ISSUED'`, requestID).
		Scan(&issuedAudits); err != nil {
		t.Fatal(err)
	}
	if issuedAudits != 0 {
		t.Fatalf("failed issuance wrote %d CERTIFICATE_ISSUED audit events, want 0", issuedAudits)
	}
	// The failed guarded transaction must have released its shared lock.
	mutationCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	trust := domain.NewTrustService(h.store, domain.DefaultTrustConfig()).
		WithClock(func() time.Time { return h.now })
	keep := newT161TestSigner(t, "ca-t161-failure-keep")
	t161AddKey(t, trust, keep, h.now)
	if _, err := trust.DeprecateCAKey(mutationCtx, domain.DeprecateCAKeyInput{
		KeyID: h.signer.keyID, ReplacedByKeyID: keep.keyID,
		DeprecatedAt: h.now, Actor: "integration", Reason: "after failed auto-sign",
	}); err != nil {
		t.Fatalf("mutation blocked after failed HTTP issuance: %v", err)
	}
}
