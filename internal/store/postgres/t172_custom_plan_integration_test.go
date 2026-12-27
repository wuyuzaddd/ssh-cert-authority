package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// T172 regression: every pooled session opened by openStore must run with
// PostgreSQL plan_cache_mode=force_custom_plan so cached named prepared
// statements (pgx default QueryExecModeCacheStatement) keep being planned with
// current table state and bound parameters. With plan_cache_mode=auto,
// PostgreSQL promotes a statement after 5 custom executions to a generic plan
// built on empty/small-table statistics; after tables grow without ANALYZE
// (autovacuum is off in the load harness) that cached generic Seq Scan remains
// stale on long-lived pool sessions.
//
// On the T171-merged base bb887e0 without the RuntimeParams setting, after 6
// empty-table executions PostgreSQL reports generic_plans>=1 and the grown-table
// EXPLAIN/EXECUTE shows a Seq Scan; with the fix it reports generic_plans=0,
// custom_plans>=6 and uses the primary-key/partial indexes.
func TestIntegrationT172PooledSessionForceCustomPlan(t *testing.T) {
	ctx := context.Background()
	store := t172OpenInternalStore(t)
	if got := store.Pool().Config().MaxConns; got != 1 {
		t.Fatalf("pool max_conns = %d, want 1", got)
	}
	t172CleanupProbeTables(t, ctx, store)
	if _, err := store.Pool().Exec(ctx, `
		CREATE TABLE t172_pending_probe (
			event_id uuid PRIMARY KEY,
			schema_version text NOT NULL,
			request_id uuid NOT NULL,
			event_type text NOT NULL,
			event_time timestamptz NOT NULL,
			recorded_at timestamptz NOT NULL,
			payload jsonb NOT NULL,
			payload_compact bytea,
			payload_encoding smallint NOT NULL DEFAULT 0,
			batch_id uuid NULL,
			source text NOT NULL,
			projection_version integer NOT NULL DEFAULT 0,
			outbox_state text NOT NULL DEFAULT 'PENDING',
			published_at timestamptz NULL,
			worm_attempts integer NOT NULL DEFAULT 0,
			next_attempt_at timestamptz NULL,
			last_error text NOT NULL DEFAULT '',
			chain_seq bigint NOT NULL DEFAULT 0,
			append_seq bigint NOT NULL,
			append_pos integer NOT NULL DEFAULT 0
		) WITH (autovacuum_enabled = false)`); err != nil {
		t.Fatalf("create pending probe table: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		CREATE INDEX t172_pending_probe_unlinked_idx
		ON t172_pending_probe (append_seq, append_pos)
		WHERE chain_seq = 0`); err != nil {
		t.Fatalf("create pending probe partial index: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		CREATE TABLE t172_idempotency_probe (
			scope text NOT NULL,
			idempotency_key text NOT NULL,
			request_hash text NOT NULL,
			status_code integer NOT NULL,
			response jsonb NOT NULL,
			created_at timestamptz NOT NULL,
			expires_at timestamptz NOT NULL,
			response_compact bytea NOT NULL,
			response_encoding smallint NOT NULL DEFAULT 0,
			PRIMARY KEY (scope, idempotency_key)
		) WITH (autovacuum_enabled = false)`); err != nil {
		t.Fatalf("create idempotency probe table: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		CREATE TABLE t172_request_probe (
			request_id text PRIMARY KEY,
			status text NOT NULL
		) WITH (autovacuum_enabled = false)`); err != nil {
		t.Fatalf("create request probe table: %v", err)
	}
	t.Cleanup(func() {
		t172DropProbeTables(t, context.Background(), store)
	})
	if _, err := store.Pool().Exec(ctx, `
		VACUUM (ANALYZE) t172_pending_probe, t172_idempotency_probe, t172_request_probe`); err != nil {
		t.Fatalf("vacuum analyze probe tables: %v", err)
	}

	// Query shapes mirror the production stale-plan statements on the full
	// production column lists (including compact payload/response columns),
	// isolated on scratch tables so no production audit/idempotency/request rows
	// or linker are involved (openStore was called with startLinker=false).
	const (
		pendingSQL = `SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
			payload, payload_compact, payload_encoding, batch_id, source, projection_version,
			outbox_state, published_at, worm_attempts, next_attempt_at, last_error, append_seq, append_pos
			FROM t172_pending_probe
			WHERE chain_seq = 0
			ORDER BY append_seq, append_pos, event_id
			LIMIT $1`
		idempotencySQL = `SELECT scope, idempotency_key, request_hash, status_code, response, created_at, expires_at,
			response_compact, response_encoding
			FROM t172_idempotency_probe
			WHERE scope = $1 AND idempotency_key = $2`
		requestSQL = `SELECT request_id, status FROM t172_request_probe WHERE request_id = $1`
	)
	probes := []struct {
		name        string
		like        string
		warmup      func(round int)
		grownLookup func()
		explainSQL  func(preparedName string) string
		expectedIdx string
	}{
		{
			name: "pending-link full sweep",
			like: "%FROM t172_pending_probe%",
			warmup: func(round int) {
				t172DrainRows(t, ctx, store, pendingSQL, int64(1001))
			},
			grownLookup: func() {
				rows, err := store.Pool().Query(ctx, pendingSQL, int64(1001))
				if err != nil {
					t.Fatalf("grown pending-link lookup: %v", err)
				}
				defer rows.Close()
				count := 0
				for rows.Next() {
					var (
						eventID                             string
						schemaVersion, requestID, eventType string
						eventTime, recordedAt               time.Time
						payload, payloadCompact             []byte
						payloadEncoding                     int16
						batchID                             *string
						source                              string
						projectionVersion, wormAttempts     int32
						outboxState, lastError              string
						publishedAt, nextAttemptAt          *time.Time
						appendSeq                           int64
						appendPos                           int32
					)
					if err := rows.Scan(
						&eventID, &schemaVersion, &requestID, &eventType, &eventTime, &recordedAt,
						&payload, &payloadCompact, &payloadEncoding, &batchID, &source, &projectionVersion,
						&outboxState, &publishedAt, &wormAttempts, &nextAttemptAt, &lastError,
						&appendSeq, &appendPos,
					); err != nil {
						t.Fatalf("scan grown pending-link row: %v", err)
					}
					if eventID == "" || schemaVersion == "" || requestID == "" || eventType == "" ||
						len(payload) == 0 || len(payloadCompact) == 0 || payloadEncoding != 0 ||
						batchID != nil || source == "" || projectionVersion != 1 ||
						outboxState != "PENDING" || publishedAt != nil || wormAttempts != 0 ||
						nextAttemptAt != nil || lastError != "" || appendSeq == 0 || appendPos != 0 {
						t.Fatalf("unexpected grown pending-link row event=%q schema=%q req=%q type=%q payload=%d compact=%d enc=%d src=%q proj=%d state=%q attempts=%d seq=%d pos=%d",
							eventID, schemaVersion, requestID, eventType, len(payload), len(payloadCompact),
							payloadEncoding, source, projectionVersion, outboxState, wormAttempts, appendSeq, appendPos)
					}
					count++
				}
				if err := rows.Err(); err != nil {
					t.Fatalf("read grown pending-link rows: %v", err)
				}
				if count != 5 {
					t.Fatalf("grown pending-link lookup returned %d unlinked rows, want 5", count)
				}
			},
			explainSQL: func(name string) string {
				return `EXPLAIN (FORMAT JSON) EXECUTE ` + pgx.Identifier{name}.Sanitize() + `(1001)`
			},
			expectedIdx: "t172_pending_probe_unlinked_idx",
		},
		{
			name: "idempotency lookup",
			like: "%FROM t172_idempotency_probe%",
			warmup: func(round int) {
				var (
					scope, key, requestHash string
					statusCode              int32
					response                []byte
					createdAt, expiresAt    time.Time
					responseCompact         []byte
					responseEncoding        int16
				)
				err := store.Pool().QueryRow(ctx, idempotencySQL,
					"missing-scope", fmt.Sprintf("missing-%d", round)).Scan(
					&scope, &key, &requestHash, &statusCode, &response, &createdAt, &expiresAt,
					&responseCompact, &responseEncoding)
				if !errors.Is(err, pgx.ErrNoRows) {
					t.Fatalf("warmup idempotency lookup error = %v, want pgx.ErrNoRows", err)
				}
			},
			grownLookup: func() {
				var (
					scope, key, requestHash string
					statusCode              int32
					response                []byte
					createdAt, expiresAt    time.Time
					responseCompact         []byte
					responseEncoding        int16
				)
				if err := store.Pool().QueryRow(ctx, idempotencySQL,
					"seed-scope", "seed-key-50000").Scan(
					&scope, &key, &requestHash, &statusCode, &response, &createdAt, &expiresAt,
					&responseCompact, &responseEncoding); err != nil {
					t.Fatalf("grown idempotency lookup: %v", err)
				}
				if scope != "seed-scope" || key != "seed-key-50000" ||
					requestHash != "hash-50000" || statusCode != 200 ||
					len(response) == 0 || createdAt.IsZero() || expiresAt.IsZero() ||
					len(responseCompact) != 1 || responseCompact[0] != 0 ||
					responseEncoding != 0 {
					t.Fatalf("grown idempotency lookup got (%q,%q,%q,%d,%d bytes,%d bytes,enc=%d)",
						scope, key, requestHash, statusCode, len(response),
						len(responseCompact), responseEncoding)
				}
			},
			explainSQL: func(name string) string {
				return `EXPLAIN (FORMAT JSON) EXECUTE ` + pgx.Identifier{name}.Sanitize() +
					`('seed-scope', 'seed-key-50000')`
			},
			expectedIdx: "t172_idempotency_probe_pkey",
		},
		{
			name: "representative request lookup",
			like: "%FROM t172_request_probe%",
			warmup: func(round int) {
				var status string
				err := store.Pool().QueryRow(ctx, requestSQL,
					fmt.Sprintf("missing-req-%d", round)).Scan(&status)
				if !errors.Is(err, pgx.ErrNoRows) {
					t.Fatalf("warmup request lookup error = %v, want pgx.ErrNoRows", err)
				}
			},
			grownLookup: func() {
				var requestID, status string
				if err := store.Pool().QueryRow(ctx, requestSQL, "req-50000").Scan(&requestID, &status); err != nil {
					t.Fatalf("grown request lookup: %v", err)
				}
				if requestID != "req-50000" || status != "PENDING" {
					t.Fatalf("grown request lookup got (%q,%q)", requestID, status)
				}
			},
			explainSQL: func(name string) string {
				return `EXPLAIN (FORMAT JSON) EXECUTE ` + pgx.Identifier{name}.Sanitize() + `('req-50000')`
			},
			expectedIdx: "t172_request_probe_pkey",
		},
	}

	for _, probe := range probes {
		for round := 0; round < 6; round++ {
			probe.warmup(round)
		}
		prepared := t172PreparedStatement(t, ctx, store, probe.like)
		if prepared.Generic != 0 || prepared.Custom < 6 {
			t.Fatalf("%s: after 6 empty-table executions pg_prepared_statements generic_plans=%d custom_plans=%d, want generic_plans=0 custom_plans>=6",
				probe.name, prepared.Generic, prepared.Custom)
		}
		t.Logf("%s: empty-table warmup prepared=%s generic_plans=%d custom_plans=%d",
			probe.name, prepared.Name, prepared.Generic, prepared.Custom)
	}

	// Grow every probe table after warmup without ANALYZE (autovacuum is off on
	// the probe tables), reproducing the round-start empty-stats stale-plan
	// hazard deterministically.
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO t172_pending_probe (
			event_id, schema_version, request_id, event_type, event_time, recorded_at,
			payload, payload_compact, payload_encoding, batch_id, source, projection_version,
			outbox_state, published_at, worm_attempts, next_attempt_at, last_error,
			chain_seq, append_seq, append_pos)
		SELECT md5(g::text)::uuid, '1.0', md5('req-' || g)::uuid, 'TEST', now(), now(),
		       '{}'::jsonb, decode('00', 'hex'), 0, NULL, 'test', 1,
		       'PENDING', NULL, 0, NULL, '',
		       CASE WHEN g <= 5 THEN 0 ELSE g END, g, 0
		FROM generate_series(1, 60000) AS g`); err != nil {
		t.Fatalf("grow pending probe table: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO t172_idempotency_probe (
			scope, idempotency_key, request_hash, status_code, response, created_at,
			expires_at, response_compact, response_encoding)
		SELECT 'seed-scope', 'seed-key-' || g, 'hash-' || g, 200, '{}'::jsonb, now(),
		       now() + interval '1 hour', decode('00', 'hex'), 0
		FROM generate_series(1, 60000) AS g`); err != nil {
		t.Fatalf("grow idempotency probe table: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO t172_request_probe (request_id, status)
		SELECT 'req-' || g, 'PENDING'
		FROM generate_series(1, 60000) AS g`); err != nil {
		t.Fatalf("grow request probe table: %v", err)
	}

	for _, probe := range probes {
		probe.grownLookup()
		prepared := t172PreparedStatement(t, ctx, store, probe.like)
		if prepared.Generic != 0 || prepared.Custom < 7 {
			t.Fatalf("%s: after grown-table lookup pg_prepared_statements generic_plans=%d custom_plans=%d, want generic_plans=0 custom_plans>=7",
				probe.name, prepared.Generic, prepared.Custom)
		}
		var raw []byte
		if err := store.Pool().QueryRow(ctx, probe.explainSQL(prepared.Name),
			pgx.QueryExecModeSimpleProtocol).Scan(&raw); err != nil {
			t.Fatalf("%s: EXPLAIN EXECUTE: %v", probe.name, err)
		}
		nodes, indexes := t172PlanNodes(t, raw)
		if !t172ContainsString(indexes, probe.expectedIdx) {
			t.Fatalf("%s: grown-table EXPLAIN/EXECUTE indexes=%v nodes=%v, want index %q (plan=%s)",
				probe.name, indexes, nodes, probe.expectedIdx, string(raw))
		}
		if t172ContainsString(nodes, "Seq Scan") {
			t.Fatalf("%s: grown-table EXPLAIN/EXECUTE still has Seq Scan nodes=%v indexes=%v (plan=%s)",
				probe.name, nodes, indexes, string(raw))
		}
		prepared = t172PreparedStatement(t, ctx, store, probe.like)
		if prepared.Generic != 0 || prepared.Custom < 7 {
			t.Fatalf("%s: after EXPLAIN pg_prepared_statements generic_plans=%d custom_plans=%d, want generic_plans=0 custom_plans>=7",
				probe.name, prepared.Generic, prepared.Custom)
		}
		t.Logf("%s: grown-table lookup uses %s nodes=%v generic_plans=%d custom_plans=%d",
			probe.name, probe.expectedIdx, nodes, prepared.Generic, prepared.Custom)
	}

	// The simple-protocol observer must not create a prepared statement of its
	// own (no observer self-leak into the pg_prepared_statements it counts).
	var observerStatements int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM pg_prepared_statements
		WHERE statement LIKE '%pg_prepared_statements%'`,
		pgx.QueryExecModeSimpleProtocol).Scan(&observerStatements); err != nil {
		t.Fatalf("count observer prepared statements: %v", err)
	}
	if observerStatements != 0 {
		t.Fatalf("simple-protocol observer leaked %d prepared statement(s)", observerStatements)
	}
}

func TestIntegrationT172PublicOpenPathsPlanCacheMode(t *testing.T) {
	ctx := context.Background()
	dsn := t172DSN(t)
	cases := []struct {
		name string
		open func() (*Store, error)
	}{
		{
			name: "Open",
			open: func() (*Store, error) { return Open(ctx, dsn) },
		},
		{
			name: "OpenWithMaxConns",
			open: func() (*Store, error) { return OpenWithMaxConns(ctx, dsn, 1) },
		},
		{
			name: "OpenWithoutBackgroundLinker",
			open: func() (*Store, error) { return OpenWithoutBackgroundLinker(ctx, dsn) },
		},
	}
	for _, tc := range cases {
		store, err := tc.open()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got := t172ShowPlanCacheMode(t, ctx, store.Pool())
		store.Close()
		if got != "force_custom_plan" {
			t.Fatalf("%s: SHOW plan_cache_mode = %q, want force_custom_plan", tc.name, got)
		}
		t.Logf("%s: pooled session plan_cache_mode=%s", tc.name, got)
	}
}

func t172DSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("SSHCA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSHCA_TEST_DATABASE_URL not set")
	}
	return dsn
}

func t172OpenInternalStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	store, err := openStore(ctx, t172DSN(t), 1, false)
	if err != nil {
		t.Fatalf("open max_conns=1 store without background linker: %v", err)
	}
	t.Cleanup(store.Close)
	return store
}

func t172ShowPlanCacheMode(t *testing.T, ctx context.Context, pool interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var mode string
	if err := pool.QueryRow(ctx, `SHOW plan_cache_mode`, pgx.QueryExecModeSimpleProtocol).Scan(&mode); err != nil {
		t.Fatalf("SHOW plan_cache_mode: %v", err)
	}
	return mode
}

func t172CleanupProbeTables(t *testing.T, ctx context.Context, store *Store) {
	t.Helper()
	t172DropProbeTables(t, ctx, store)
}

func t172DropProbeTables(t *testing.T, ctx context.Context, store *Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := store.Pool().Exec(ctx, `
		DROP TABLE IF EXISTS t172_pending_probe, t172_idempotency_probe, t172_request_probe`); err != nil {
		t.Errorf("drop T172 probe tables: %v", err)
		return
	}
	var remaining int
	if err := store.Pool().QueryRow(ctx, `
		SELECT count(*) FROM (VALUES
			('t172_pending_probe'), ('t172_idempotency_probe'), ('t172_request_probe')) AS v(name)
		WHERE to_regclass(v.name) IS NOT NULL`,
		pgx.QueryExecModeSimpleProtocol).Scan(&remaining); err != nil {
		t.Errorf("verify T172 probe tables dropped: %v", err)
		return
	}
	if remaining != 0 {
		t.Errorf("T172 probe tables still present after cleanup: %d", remaining)
	}
}

func t172DrainRows(t *testing.T, ctx context.Context, store *Store, sql string, args ...any) {
	t.Helper()
	rows, err := store.Pool().Query(ctx, sql, args...)
	if err != nil {
		t.Fatalf("query %q: %v", sql, err)
	}
	defer rows.Close()
	for rows.Next() {
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read rows for %q: %v", sql, err)
	}
}

type t172Prepared struct {
	Name    string
	Generic int64
	Custom  int64
}

func t172PreparedStatement(t *testing.T, ctx context.Context, store *Store, like string) t172Prepared {
	t.Helper()
	// The observer uses the simple protocol so it never adds a prepared
	// statement to the shared max_conns=1 session it is inspecting.
	rows, err := store.Pool().Query(ctx, `
		SELECT name, generic_plans, custom_plans
		FROM pg_prepared_statements
		WHERE statement LIKE '`+like+`'
		ORDER BY name`, pgx.QueryExecModeSimpleProtocol)
	if err != nil {
		t.Fatalf("observe pg_prepared_statements: %v", err)
	}
	defer rows.Close()
	var found []t172Prepared
	for rows.Next() {
		var p t172Prepared
		if err := rows.Scan(&p.Name, &p.Generic, &p.Custom); err != nil {
			t.Fatalf("scan pg_prepared_statements: %v", err)
		}
		found = append(found, p)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read pg_prepared_statements: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("pg_prepared_statements LIKE %q matched %d rows, want exactly 1: %+v",
			like, len(found), found)
	}
	return found[0]
}

func t172PlanNodes(t *testing.T, raw []byte) ([]string, []string) {
	t.Helper()
	var plans []struct {
		Plan any `json:"Plan"`
	}
	if err := json.Unmarshal(raw, &plans); err != nil {
		t.Fatalf("decode EXPLAIN JSON: %v (%s)", err, string(raw))
	}
	var nodes, indexes []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if node, ok := x["Node Type"].(string); ok {
				nodes = append(nodes, node)
			}
			if idx, ok := x["Index Name"].(string); ok {
				indexes = append(indexes, idx)
			}
			for _, child := range x {
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	for _, p := range plans {
		walk(p.Plan)
	}
	return nodes, indexes
}

func t172ContainsString(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}
