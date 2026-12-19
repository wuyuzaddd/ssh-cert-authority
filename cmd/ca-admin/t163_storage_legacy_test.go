package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

func t163ScratchDSN(base, schema string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("options", "-c search_path="+schema)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func TestT163StorageLegacyDryRunSideEffectFreeAndConversion(t *testing.T) {
	baseDSN := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if baseDSN == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("t163_cli_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
	})
	dsn, err := t163ScratchDSN(baseDSN, schema)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate scratch schema: %v", err)
	}
	// An unlinked row would be linked by postgres.Open's background linker;
	// dry-run uses a conversion-only pool and must leave it untouched.
	at := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_id, schema_version, request_id, event_type, event_time, recorded_at,
			 payload, chain_seq, prev_record_hash, record_hash, outbox_state, source, projection_version)
		VALUES ('e1630000-0000-4000-8000-000000000001','1.0',
		        '71111111-1111-4111-8111-111111111111','REQUEST_RECEIVED',$1,$1,
		        '{"Subject_UUID":"a0000000-0000-4000-8000-000000000001"}'::jsonb,
		        0,'','','PENDING','CA',3)`, at); err != nil {
		t.Fatal(err)
	}
	if err := runStorageLegacy([]string{"--database-url", dsn}, commonFlags{dryRun: true}); err != nil {
		t.Fatalf("storage-legacy dry-run: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	var chainSeq int64
	var encoding int16
	if err := pool.QueryRow(ctx, `
		SELECT chain_seq, payload_encoding FROM audit_events
		WHERE event_id = 'e1630000-0000-4000-8000-000000000001'`).
		Scan(&chainSeq, &encoding); err != nil {
		t.Fatal(err)
	}
	if chainSeq != 0 || encoding != 0 {
		t.Fatalf("dry-run mutated row: chain_seq=%d payload_encoding=%d", chainSeq, encoding)
	}
	// Real conversion refuses to run with unlinked rows.
	if err := runStorageLegacy([]string{"--database-url", dsn}, commonFlags{}); err == nil {
		t.Fatal("storage-legacy accepted unlinked audit rows")
	}

	// Linked compact row converts back to legacy payload/outbox columns.
	raw := []byte(`{"Subject_UUID":"a0000000-0000-4000-8000-000000000001","TTL_Seconds":300}`)
	compact, enc, err := postgres.EncodeStoredAuditPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE audit_events
		SET chain_seq = 1, prev_record_hash = repeat('0',64), record_hash = repeat('a',64),
		    payload = NULL, payload_compact = $1, payload_encoding = $2, export_tracked = true
		WHERE event_id = 'e1630000-0000-4000-8000-000000000001'`, compact, enc); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_export_ranges
			(start_seq, end_seq, state, published_at, attempts, last_error)
		VALUES (1, 1, 'PUBLISHED', $1, 1, '')`, at); err != nil {
		t.Fatal(err)
	}
	if err := runStorageLegacy([]string{"--database-url", dsn}, commonFlags{}); err != nil {
		t.Fatalf("storage-legacy conversion: %v", err)
	}
	var payloadJSON, outboxState string
	var publishedAt *time.Time
	var legacyPayload []byte
	if err := pool.QueryRow(ctx, `
		SELECT payload::text, outbox_state, published_at, payload_encoding
		FROM audit_events WHERE event_id = 'e1630000-0000-4000-8000-000000000001'`).
		Scan(&payloadJSON, &outboxState, &publishedAt, &encoding); err != nil {
		t.Fatal(err)
	}
	_ = legacyPayload
	if encoding != 0 || outboxState != "PUBLISHED" || publishedAt == nil {
		t.Fatalf("converted row encoding=%d state=%s published=%v", encoding, outboxState, publishedAt)
	}
	if payloadJSON == "" {
		t.Fatal("converted row payload is empty")
	}
}
