package loadtest

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestIntegrationLoadtestSeedAndCleanup(t *testing.T) {
	baseDSN := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if baseDSN == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	schema := fmt.Sprintf("loadtest_t154_%d", time.Now().UnixNano())
	admin, err := pgxpool.New(ctx, baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		admin.Close()
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanCancel()
		_, _ = admin.Exec(cleanupCtx, `DROP SCHEMA `+schema+` CASCADE`)
		admin.Close()
	})
	dsn, err := withSearchPath(baseDSN, schema)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	profile, _ := ProfileSpec("smoke")
	// The smoke fixture uses 100/1000 counts; the store test only checks the
	// bulk COPY and cleanup path, so use a smaller profile shape that still
	// satisfies dataset validation.
	small := profile
	small.Devices = 1000
	small.Subjects = 100
	small.Targets = 100
	dir := t.TempDir()
	if err := GenerateDeviceCA(dir+"/ca.crt", dir+"/ca.key"); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(dir + "/ca.crt")
	keyPEM, _ := os.ReadFile(dir + "/ca.key")
	ds, err := NewDataset(small, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := SeedDataset(ctx, store.Pool(), ds); err != nil {
		t.Fatalf("SeedDataset: %v", err)
	}
	var subjects, devices int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM subjects`).Scan(&subjects); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&devices); err != nil {
		t.Fatal(err)
	}
	if subjects != small.Subjects || devices != small.Devices {
		t.Fatalf("seeded subjects/devices = %d/%d, want %d/%d", subjects, devices, small.Subjects, small.Devices)
	}
	identity, err := ds.DeviceIdentity(42)
	if err != nil {
		t.Fatal(err)
	}
	var fingerprint, pubkey, clientType string
	var approval bool
	if err := store.Pool().QueryRow(ctx,
		`SELECT mtls_fingerprint_sha256, signing_public_key_pem, client_type, approval_capable FROM devices WHERE device_uuid = $1`,
		identity.UUID).Scan(&fingerprint, &pubkey, &clientType, &approval); err != nil {
		t.Fatal(err)
	}
	if fingerprint != identity.Fingerprint || pubkey != identity.SigningPublicKeyPEM || clientType != identity.ClientType || approval != identity.ApprovalCapable {
		t.Fatalf("seeded device row mismatch")
	}
	layout := NewWorkloadLayout(ds)
	nonce := []byte("integration-nonce")
	now := time.Now().UTC()
	if err := SeedPendingRequests(ctx, store.Pool(), ds, layout, nonce, 20, 5, now); err != nil {
		t.Fatalf("SeedPendingRequests: %v", err)
	}
	var pending int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM certificate_requests WHERE status = 'PENDING'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 25 {
		t.Fatalf("pending requests = %d, want 25", pending)
	}
	removed, err := CleanupTransient(ctx, store.Pool())
	if err != nil {
		t.Fatalf("CleanupTransient: %v", err)
	}
	if removed < 0 {
		t.Fatalf("unexpected rows removed %d", removed)
	}
	if err := VacuumTransient(ctx, store.Pool()); err != nil {
		t.Fatalf("VacuumTransient: %v", err)
	}
	var remainingDevices, remainingReq int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&remainingDevices); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM certificate_requests`).Scan(&remainingReq); err != nil {
		t.Fatal(err)
	}
	if remainingDevices != small.Devices || remainingReq != 0 {
		t.Fatalf("post-cleanup devices/requests = %d/%d", remainingDevices, remainingReq)
	}
	var lastSeq int64
	var lastHash string
	if err := store.Pool().QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).Scan(&lastSeq, &lastHash); err != nil {
		t.Fatal(err)
	}
	if lastSeq != 0 || lastHash != strings.Repeat("0", 64) {
		t.Fatalf("audit chain not reset: %d %s", lastSeq, lastHash)
	}
}

func withSearchPath(dsn, schema string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	q := u.Query()
	opts := q.Get("options")
	addition := "-c search_path=" + schema
	if opts != "" {
		opts += " " + addition
	} else {
		opts = addition
	}
	q.Set("options", opts)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
