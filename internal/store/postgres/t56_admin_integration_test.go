package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/admin"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestIntegrationAdminDryRunAndRotationWorkflow(t *testing.T) {
	store, trust := trustIntegrationService(t)
	ctx := context.Background()
	svc := admin.NewService(store, trust)
	now := trust.Now()

	publicKey := testCAPublicKey(t)
	planned, err := svc.AddKey(ctx, admin.AddKeyRequest{
		KeyID:     "ca-2026-01",
		PublicKey: publicKey,
		Actor:     "integration-admin",
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("dry-run add: %v", err)
	}
	if !planned.DryRun || planned.BundleVersion != 1 {
		t.Fatalf("planned change = %+v", planned)
	}
	var caKeys, events int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM ca_keys`).Scan(&caKeys); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM trust_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if caKeys != 0 || events != 0 {
		t.Fatalf("dry-run wrote rows: ca_keys=%d trust_events=%d", caKeys, events)
	}

	if _, err := svc.AddKey(ctx, admin.AddKeyRequest{
		KeyID: "ca-2026-01", PublicKey: publicKey, Actor: "integration-admin",
	}); err != nil {
		t.Fatalf("add first key: %v", err)
	}
	if _, err := svc.AddKey(ctx, admin.AddKeyRequest{
		KeyID: "ca-2026-02", PublicKey: testCAPublicKey(t), Actor: "integration-admin",
	}); err != nil {
		t.Fatalf("add second key: %v", err)
	}

	deprecated, err := svc.DeprecateKey(ctx, admin.DeprecateKeyRequest{
		KeyID:             "ca-2026-01",
		ReplacedByKeyID:   "ca-2026-02",
		DeprecatedAt:      now,
		GracePeriodEndsAt: now.Add(61 * time.Minute),
		Actor:             "integration-admin",
		Reason:            "rotation",
	})
	if err != nil {
		t.Fatalf("deprecate: %v", err)
	}
	if deprecated.Key.Status != domain.CAKeyDeprecated {
		t.Fatalf("status = %s", deprecated.Key.Status)
	}
	if _, err := svc.RevokeKey(ctx, admin.RevokeKeyRequest{
		KeyID: "ca-2026-02", Reason: "compromise", Actor: "integration-admin", DryRun: true,
	}); !errors.Is(err, domain.ErrCAKeyLastActive) {
		t.Fatalf("revoke last ACTIVE dry-run error = %v", err)
	}

	if _, err := store.CreatePendingRevocation(ctx, &domain.PendingRevocation{
		ID: "55555555-5555-4555-8555-555555555555", Serial: "42", CAKeyID: "ca-2026-01",
		Reason: "integration", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	krlChange, err := svc.GenerateKRL(ctx, admin.GenerateKRLRequest{
		Actor: "integration-admin", Reason: "integration KRL",
	})
	if err != nil {
		t.Fatalf("generate KRL: %v", err)
	}
	if krlChange.KRL == nil || krlChange.KRLVersion < 2 {
		t.Fatalf("KRL change = %+v", krlChange)
	}
	path := filepath.Join(t.TempDir(), "revoked_keys")
	exported, err := svc.ExportKRL(ctx, path)
	if err != nil {
		t.Fatalf("export KRL: %v", err)
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is unavailable")
	}
	binary, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(binary, exported.KRL) {
		t.Fatal("exported KRL differs from service KRL")
	}
	list, err := exec.Command("ssh-keygen", "-Q", "-l", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen rejected exported KRL: %v\n%s", err, list)
	}
	if !bytes.Contains(list, []byte("serial: 42")) {
		t.Fatalf("KRL listing = %s", list)
	}

	if err := store.Pool().QueryRow(ctx,
		`SELECT count(*) FROM trust_events WHERE kind = 'KRL_GENERATED'`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events == 0 {
		t.Fatal("KRL generation did not write a trust event")
	}
}
