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

	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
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

// T166 LOW-1/MED-1: the external harness store must not start a background
// audit-chain linker or accumulate hints; its chain waits only poll until the
// CA service's linker/periodic sweep (represented here by another handle)
// links the durable outbox row.
func TestIntegrationT166HarnessStoreDoesNotStartBackgroundLinker(t *testing.T) {
	baseDSN := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if baseDSN == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	schema := fmt.Sprintf("loadtest_t166_%d", time.Now().UnixNano())
	admin, err := pgxpool.New(ctx, baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		admin.Close()
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_, _ = admin.Exec(cleanupCtx, `DROP SCHEMA `+schema+` CASCADE`)
		admin.Close()
	})
	dsn, err := withSearchPath(baseDSN, schema)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenHarnessStore(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenHarnessStore: %v", err)
	}
	defer store.Close()

	eventID := "f1660000-0000-4000-8000-000000000001"
	payload := `{"Subject_UUID":"22222222-2222-4222-8222-222222222222",` +
		`"Subject_Account":"alice@example.com","Subject_Type":"HUMAN",` +
		`"ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
		`"Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10",` +
		`"Target_UUID":"80000000-0000-4000-8000-000000000001",` +
		`"Target_Hostname":"prod-db","Target_IP":"10.0.0.20",` +
		`"App_Context":"ssh","App_Context_Source":"DECLARED",` +
		`"Principals":["alice"],"TTL_Seconds":300,"Request_Origin":"CLI"}`
	at := time.Now().UTC()
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_chain (id, last_seq, last_hash, start_seq, start_hash)
		VALUES (1, 0, repeat('0', 64), 1, repeat('0', 64))
		ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatalf("seed audit_chain: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source,
			 projection_version, append_seq, append_pos, export_tracked)
		VALUES ($1,'1.0','11111111-1111-4111-8111-111111111111','REQUEST_RECEIVED',
		        $2,$2,$3::jsonb,0,'','','PENDING','CA',3,1,0,true)`,
		eventID, at, payload); err != nil {
		t.Fatalf("insert unlinked audit row: %v", err)
	}

	// A started background linker (window 5-250ms, or the old 5ms default)
	// would link the row on its own; the harness handle must leave it pending.
	time.Sleep(700 * time.Millisecond)
	var chainSeq int64
	if err := store.Pool().QueryRow(ctx,
		`SELECT chain_seq FROM audit_events WHERE event_id = $1`, eventID).Scan(&chainSeq); err != nil {
		t.Fatal(err)
	}
	if chainSeq != 0 {
		t.Fatalf("harness store linked audit row to chain_seq=%d; background linker must not start", chainSeq)
	}
	// The harness wait on an unlinked row only polls (it does not link) and
	// returns once another process (here a CA-style Open handle) links it.
	waitCtx, waitCancel := context.WithTimeout(ctx, 250*time.Millisecond)
	err = store.WaitForAuditChainLinked(waitCtx)
	waitCancel()
	if err == nil {
		t.Fatal("harness WaitForAuditChainLinked returned while row was still unlinked")
	}
	external, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open external CA-style store: %v", err)
	}
	defer external.Close()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := store.Pool().QueryRow(ctx,
			`SELECT chain_seq FROM audit_events WHERE event_id = $1`, eventID).Scan(&chainSeq); err != nil {
			t.Fatal(err)
		}
		if chainSeq > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("external CA-style linker did not link the pending row")
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitCtx, waitCancel = context.WithTimeout(ctx, 5*time.Second)
	err = store.WaitForAuditChainLinked(waitCtx)
	waitCancel()
	if err != nil {
		t.Fatalf("harness WaitForAuditChainLinked after external link: %v", err)
	}
}
