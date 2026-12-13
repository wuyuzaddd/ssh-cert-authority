package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

func trustIntegrationService(t *testing.T) (*postgres.Store, *domain.TrustService) {
	t.Helper()
	store, _ := integrationStore(t)
	ctx := context.Background()
	if _, err := store.Pool().Exec(ctx, `ALTER SEQUENCE bundle_version_seq RESTART WITH 1`); err != nil {
		t.Fatalf("restart bundle sequence: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `ALTER SEQUENCE krl_version_seq RESTART WITH 1`); err != nil {
		t.Fatalf("restart KRL sequence: %v", err)
	}
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	svc := domain.NewTrustService(store, domain.TrustConfig{
		MaxTTL:    60 * time.Minute,
		ClockSkew: 30 * time.Second,
	}).WithClock(func() time.Time { return now })
	return store, svc
}

func TestIntegrationTrustBundleLifecycleAndEvents(t *testing.T) {
	store, svc := trustIntegrationService(t)
	ctx := context.Background()

	line1 := testCAPublicKey(t)
	if _, err := svc.AddCAKey(ctx, domain.AddCAKeyInput{KeyID: "ca-2026-01", PublicKey: line1, Actor: "admin"}); err != nil {
		t.Fatalf("add first key: %v", err)
	}
	if _, err := svc.AddCAKey(ctx, domain.AddCAKeyInput{KeyID: "ca-2026-02", PublicKey: testCAPublicKey(t), Actor: "admin"}); err != nil {
		t.Fatalf("add second key: %v", err)
	}

	bundle, err := svc.GetBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Version != 2 {
		t.Fatalf("bundle version = %d, want 2", bundle.Version)
	}
	if _, err := svc.DeprecateCAKey(ctx, domain.DeprecateCAKeyInput{
		KeyID:           "ca-2026-01",
		ReplacedByKeyID: "ca-2026-02",
		DeprecatedAt:    time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
		Actor:           "admin",
		Reason:          "rotation",
	}); err != nil {
		t.Fatalf("deprecate: %v", err)
	}
	if _, err := svc.RevokeCAKey(ctx, domain.RevokeCAKeyInput{
		KeyID: "ca-2026-02", Reason: "compromise", Actor: "admin",
	}); !errors.Is(err, domain.ErrCAKeyLastActive) {
		t.Fatalf("revoke last ACTIVE error = %v, want ErrCAKeyLastActive", err)
	}
	if _, err := svc.AddCAKey(ctx, domain.AddCAKeyInput{KeyID: "ca-2026-03", PublicKey: testCAPublicKey(t), Actor: "admin"}); err != nil {
		t.Fatalf("add third key: %v", err)
	}
	if _, err := svc.RevokeCAKey(ctx, domain.RevokeCAKeyInput{
		KeyID: "ca-2026-02", Reason: "compromise", Actor: "admin",
	}); err != nil {
		t.Fatalf("revoke second key: %v", err)
	}

	var caKeys, bundles, trustEvents int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM ca_keys`).Scan(&caKeys); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM bundles`).Scan(&bundles); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM trust_events`).Scan(&trustEvents); err != nil {
		t.Fatal(err)
	}
	if caKeys != 3 || bundles != 5 || trustEvents < 8 {
		t.Fatalf("rows: ca_keys=%d bundles=%d trust_events=%d", caKeys, bundles, trustEvents)
	}

	events, err := svc.ListTrustEvents(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[domain.TrustEventKind]int{}
	for _, event := range events {
		kinds[event.Kind]++
	}
	if kinds[domain.TrustEventCAKeyAdded] != 3 || kinds[domain.TrustEventCAKeyDeprecated] != 1 || kinds[domain.TrustEventCAKeyRevoked] != 1 {
		t.Fatalf("unexpected trust event kinds: %+v", kinds)
	}

	// GET must not allocate a new persisted bundle version.
	if _, err := svc.GetBundle(ctx); err != nil {
		t.Fatal(err)
	}
	var after int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM bundles`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != bundles {
		t.Fatalf("GET persisted another bundle: %d -> %d", bundles, after)
	}
}

func TestIntegrationTrustAdvisoryLockSerializesLastActiveRemoval(t *testing.T) {
	_, svc := trustIntegrationService(t)
	ctx := context.Background()
	for _, keyID := range []string{"ca-2026-01", "ca-2026-02"} {
		if _, err := svc.AddCAKey(ctx, domain.AddCAKeyInput{KeyID: keyID, PublicKey: testCAPublicKey(t), Actor: "admin"}); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, keyID := range []string{"ca-2026-01", "ca-2026-02"} {
		wg.Add(1)
		go func(keyID string) {
			defer wg.Done()
			_, err := svc.RevokeCAKey(ctx, domain.RevokeCAKeyInput{KeyID: keyID, Reason: "race", Actor: "admin"})
			results <- err
		}(keyID)
	}
	wg.Wait()
	close(results)

	success, lastActive := 0, 0
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, domain.ErrCAKeyLastActive):
			lastActive++
		default:
			t.Fatalf("unexpected revoke error: %v", err)
		}
	}
	if success != 1 || lastActive != 1 {
		t.Fatalf("success/lastActive = %d/%d, want 1/1", success, lastActive)
	}
	keys, err := svc.ListCAKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, key := range keys {
		if key.Status == domain.CAKeyActive {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("ACTIVE keys = %d, want 1", active)
	}
}

func TestIntegrationKRLAssignmentCumulativeAndStable(t *testing.T) {
	store, svc := trustIntegrationService(t)
	ctx := context.Background()
	if _, err := svc.AddCAKey(ctx, domain.AddCAKeyInput{KeyID: "ca-2026-01", PublicKey: testCAPublicKey(t), Actor: "admin"}); err != nil {
		t.Fatal(err)
	}

	queue := func(serial string) {
		t.Helper()
		id, err := domain.NewUUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		ok, err := store.CreatePendingRevocation(ctx, &domain.PendingRevocation{
			ID:        id,
			Serial:    serial,
			CAKeyID:   "ca-2026-01",
			Reason:    "integration",
			CreatedAt: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
		})
		if err != nil || !ok {
			t.Fatalf("queue serial %s: ok=%v err=%v", serial, ok, err)
		}
	}
	queue("100")
	queue("2")

	first, err := svc.GetKRL(ctx)
	if err != nil {
		t.Fatalf("get KRL: %v", err)
	}
	if first.Version != 2 {
		t.Fatalf("first KRL version = %d, want 2", first.Version)
	}
	var assigned int
	if err := store.Pool().QueryRow(ctx,
		`SELECT count(*) FROM pending_revocations WHERE krl_version = $1`, first.Version).Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if assigned != 2 {
		t.Fatalf("assigned rows = %d, want 2", assigned)
	}

	// A second GET with no new revocations must not allocate a version.
	stable, err := svc.GetKRL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stable.Version != first.Version || string(stable.KRL) != string(first.KRL) {
		t.Fatalf("stable KRL changed: %d -> %d", first.Version, stable.Version)
	}

	queue("300")
	second, err := svc.GetKRL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.Version != first.Version+1 {
		t.Fatalf("second KRL version = %d, want %d", second.Version, first.Version+1)
	}
	var cumulative int
	if err := store.Pool().QueryRow(ctx,
		`SELECT count(*) FROM pending_revocations WHERE krl_version <= $1`, second.Version).Scan(&cumulative); err != nil {
		t.Fatal(err)
	}
	if cumulative != 3 {
		t.Fatalf("cumulative rows = %d, want 3", cumulative)
	}

	// The bundle must advertise the latest KRL version and have been bumped.
	bundle, err := svc.GetBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Version < 3 {
		t.Fatalf("bundle version = %d, want at least 3", bundle.Version)
	}
	var payload struct {
		Revocation struct {
			KRLVersion int `json:"krl_version"`
		} `json:"revocation"`
	}
	if err := jsonUnmarshal(bundle.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Revocation.KRLVersion != int(second.Version) {
		t.Fatalf("bundle KRL version = %d, want %d", payload.Revocation.KRLVersion, second.Version)
	}
}

func testCAPublicKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// jsonUnmarshal is a tiny indirection that keeps the test readable without
// importing encoding/json in every helper signature.
func jsonUnmarshal(data []byte, out any) error { return json.Unmarshal(data, out) }
