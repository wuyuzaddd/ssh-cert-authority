package postgres_test

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// t121ScratchBeforeProjection creates an isolated schema at migration 0014 so
// the real 0015 migration + Migrate backfill can be exercised against seeded
// pre-upgrade rows.
func t121ScratchBeforeProjection(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	store, _ := integrationStore(t)
	ctx := context.Background()

	schema := fmt.Sprintf("t121_proj_%d", time.Now().UnixNano())
	if _, err := store.Pool().Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = store.Pool().Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	})

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(ctx, `
		CREATE TABLE schema_migrations (
			version    text PRIMARY KEY,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		t.Fatalf("create scratch schema_migrations: %v", err)
	}
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && entry.Name() < "0015" {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		body, err := os.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name); err != nil {
			t.Fatalf("record %s: %v", name, err)
		}
	}
	return pool, schema
}

func t121ScratchStore(t *testing.T, schema string) *postgres.Store {
	t.Helper()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	store, err := postgres.Open(context.Background(), dsn+sep+"search_path="+url.QueryEscape(schema))
	if err != nil {
		t.Fatalf("open scratch store: %v", err)
	}
	t.Cleanup(store.Close)
	return store
}

func t121Event(seq int, projectionVersion int, payload string) audit.Event {
	at := time.Date(2026, 12, 15, 8, 0, seq, 0, time.UTC)
	return audit.Event{
		EventID:           fmt.Sprintf("c1210000-0000-4000-8000-%012d", seq),
		SchemaVersion:     audit.SchemaVersion,
		RequestID:         "11111111-1111-4111-8111-111111111111",
		EventType:         audit.EventTypeIssuanceFailed,
		EventTime:         at,
		RecordedAt:        at,
		Payload:           []byte(payload),
		ProjectionVersion: projectionVersion,
	}
}

func t121InsertChainedRow(t *testing.T, pool *pgxpool.Pool, event *audit.Event, seq int64, prev string) string {
	t.Helper()
	projected, err := audit.ProjectEvent(*event)
	if err != nil {
		t.Fatalf("project seed row %d: %v", seq, err)
	}
	hash, err := audit.RecordHash(projected, prev)
	if err != nil {
		t.Fatalf("hash seed row %d: %v", seq, err)
	}
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'PENDING')`,
		event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
		event.EventTime, event.RecordedAt, event.Payload, seq, prev, hash); err != nil {
		t.Fatalf("insert seed row %d: %v", seq, err)
	}
	if _, err := pool.Exec(context.Background(), `
		UPDATE audit_chain SET last_seq = $1, last_hash = $2 WHERE id = 1`, seq, hash); err != nil {
		t.Fatalf("seed chain head %d: %v", seq, err)
	}
	return hash
}

// T121: a database with pre-T115 v1 rows upgrades cleanly, keeps their hashes,
// backfills/verifies them under v1 projection, accepts new current (v3) rows and
// exports a continuous WORM chain.
func TestIntegrationT121UpgradeBackfillNewV2AndWormContinuity(t *testing.T) {
	pool, schema := t121ScratchBeforeProjection(t)
	ctx := context.Background()

	common := `"Subject_UUID":"22222222-2222-4222-8222-222222222222","Subject_Account":"alice@example.com","Subject_Type":"HUMAN","ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001","Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10","Target_UUID":"80000000-0000-4000-8000-000000000001","Target_Hostname":"prod-db","Target_IP":"10.0.0.20","App_Context":"ssh","App_Context_Source":"DECLARED","Principals":["alice"],"TTL_Seconds":300,"Request_Origin":"CLI"`
	legacyPayloads := []string{
		`{` + common + `,"Grant_ID":"not-a-uuid","Grant_Type":"BOGUS","Local_Grant_Status":"REJECTED:bad reason","Auto_Sign":true,"Approval_Assertion_Verified":"not-bool"}`,
		`{` + common + `,"Grant_ID":"f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b","Grant_Type":"LOCAL_GRANT","Local_Grant_Status":"VERIFIED","Auto_Sign":true,"Approval_Authenticated_At":"not-a-time"}`,
	}
	prev := audit.GenesisHash
	wantHashes := make([]string, 0, len(legacyPayloads))
	for i, payload := range legacyPayloads {
		event := t121Event(i+1, audit.ProjectionVersionLegacy, payload)
		prev = t121InsertChainedRow(t, pool, &event, int64(i+1), prev)
		wantHashes = append(wantHashes, prev)
	}

	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate with pre-T115 v1 rows: %v", err)
	}
	var indexDef string
	if err := pool.QueryRow(ctx, `
		SELECT indexdef FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND tablename = 'device_events'
		  AND indexname = 'device_events_device_cursor_idx'`).Scan(&indexDef); err != nil {
		t.Fatalf("device events cursor index missing: %v", err)
	}
	if !strings.Contains(indexDef, "(device_uuid, created_at DESC, event_id DESC)") {
		t.Fatalf("device events cursor index = %q, want keyset columns", indexDef)
	}
	rows, err := pool.Query(ctx, `SELECT chain_seq, record_hash, projection_version FROM audit_events ORDER BY chain_seq`)
	if err != nil {
		t.Fatal(err)
	}
	var gotVersions []int
	var gotHashes []string
	for rows.Next() {
		var seq int64
		var hash string
		var version int
		if err := rows.Scan(&seq, &hash, &version); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		gotVersions = append(gotVersions, version)
		gotHashes = append(gotHashes, hash)
	}
	rows.Close()
	if len(gotVersions) != 2 || gotVersions[0] != 1 || gotVersions[1] != 1 {
		t.Fatalf("legacy projection_version after migration = %v, want [1 1]", gotVersions)
	}
	if strings.Join(gotHashes, ",") != strings.Join(wantHashes, ",") {
		t.Fatalf("migration rewrote legacy hashes: got %v want %v", gotHashes, wantHashes)
	}
	// Idempotent backfill over the mixed-version read path.
	if err := postgres.BackfillAuditChain(ctx, pool); err != nil {
		t.Fatalf("second backfill after upgrade: %v", err)
	}

	store := t121ScratchStore(t, schema)
	newEvent := audit.Event{
		EventID:       "c1210000-0000-4000-8000-000000000099",
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "11111111-1111-4111-8111-111111111111",
		EventType:     audit.EventTypeIssuanceFailed,
		EventTime:     time.Date(2026, 12, 15, 8, 1, 0, 0, time.UTC),
		RecordedAt:    time.Date(2026, 12, 15, 8, 1, 0, 0, time.UTC),
		Payload: []byte(`{` + common + `,` +
			`"Grant_ID":"f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b","Grant_Type":"LOCAL_GRANT",` +
			`"Local_Grant_Status":"REJECTED:EXPIRED"}`),
	}
	if err := store.WithTx(ctx, func(repo domain.Repository) error {
		return repo.AppendAudit(ctx, newEvent)
	}); err != nil {
		t.Fatalf("append new v2 row after upgrade: %v", err)
	}
	var newVersion int
	if err := pool.QueryRow(ctx,
		`SELECT projection_version FROM audit_events WHERE event_id = $1`, newEvent.EventID).
		Scan(&newVersion); err != nil {
		t.Fatal(err)
	}
	if newVersion != audit.ProjectionVersionCurrent {
		t.Fatalf("new row projection_version = %d, want %d", newVersion, audit.ProjectionVersionCurrent)
	}

	// Every read path must carry projection_version: GetAuditEvent sees v1 on
	// the old row and current (v3) on the new row.
	oldStored, _, err := store.GetAuditEvent(ctx, t121Event(1, 0, legacyPayloads[0]).EventID)
	if err != nil {
		t.Fatalf("GetAuditEvent old: %v", err)
	}
	if oldStored.ProjectionVersion != audit.ProjectionVersionLegacy {
		t.Fatalf("GetAuditEvent old projection_version = %d, want 1", oldStored.ProjectionVersion)
	}
	newStored, _, err := store.GetAuditEvent(ctx, newEvent.EventID)
	if err != nil {
		t.Fatalf("GetAuditEvent new: %v", err)
	}
	if newStored.ProjectionVersion != audit.ProjectionVersionCurrent {
		t.Fatalf("GetAuditEvent new projection_version = %d, want %d",
			newStored.ProjectionVersion, audit.ProjectionVersionCurrent)
	}

	events := t57ReadEvents(t, pool)
	if len(events) != 3 {
		t.Fatalf("events after append = %d, want 3", len(events))
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("mixed-version chain failed verification: %v", issue)
	}

	dir := t.TempDir()
	exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
		WithClock(func() time.Time { return time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("export after upgrade: %v", err)
	}
	if result.Exported != 3 || result.Files != 1 {
		t.Fatalf("export result = %+v, want 3 events in one CA file", result)
	}
	if _, err := worm.VerifyDirectory(dir, ""); err != nil {
		t.Fatalf("verify exported mixed-version WORM chain: %v", err)
	}
}

// T121: an unreleased T115 database already contains v2-hash rows that the
// migration would label v1. Migrate must fail closed with an explicit error
// instead of silently corrupting/relabelling the chain.
func TestIntegrationT121MigrationRejectsPreReleaseT115Rows(t *testing.T) {
	pool, _ := t121ScratchBeforeProjection(t)
	event := t121Event(1, audit.ProjectionVersionV14,
		`{"Subject_UUID":"22222222-2222-4222-8222-222222222222","Grant_ID":"f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b","Grant_Type":"LOCAL_GRANT","Local_Grant_Status":"REJECTED:EXPIRED"}`)
	hash := t121InsertChainedRow(t, pool, &event, 1, audit.GenesisHash)
	err := postgres.Migrate(context.Background(), pool)
	if err == nil || !strings.Contains(err.Error(), "pre-release T115") {
		t.Fatalf("Migrate error = %v, want explicit pre-release T115 failure", err)
	}
	var stored string
	if err := pool.QueryRow(context.Background(),
		`SELECT record_hash FROM audit_events WHERE event_id = $1`, event.EventID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != hash {
		t.Fatalf("record_hash changed after failed migration: got %s want %s", stored, hash)
	}
}

// T121: a v1 row whose hash matches neither the v1 nor v2 projection must also
// fail closed with an explicit error.
func TestIntegrationT121MigrationRejectsHashMatchingNeitherProjection(t *testing.T) {
	pool, _ := t121ScratchBeforeProjection(t)
	event := t121Event(1, audit.ProjectionVersionLegacy,
		`{"Subject_UUID":"22222222-2222-4222-8222-222222222222","Grant_ID":"f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b","Grant_Type":"LOCAL_GRANT","Local_Grant_Status":"REJECTED:EXPIRED"}`)
	bogus := strings.Repeat("b", 64)
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state)
		VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,'PENDING')`,
		event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
		event.EventTime, event.RecordedAt, event.Payload, audit.GenesisHash, bogus); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(context.Background(),
		`UPDATE audit_chain SET last_seq = 1, last_hash = $1 WHERE id = 1`, bogus); err != nil {
		t.Fatal(err)
	}
	err := postgres.Migrate(context.Background(), pool)
	if err == nil || !strings.Contains(err.Error(), "matches neither v1") {
		t.Fatalf("Migrate error = %v, want explicit v1/v2 mismatch failure", err)
	}
	var stored string
	if err := pool.QueryRow(context.Background(),
		`SELECT record_hash FROM audit_events WHERE event_id = $1`, event.EventID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != bogus {
		t.Fatalf("record_hash changed after failed migration: got %s want %s", stored, bogus)
	}
}
