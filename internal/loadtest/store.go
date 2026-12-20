package loadtest

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

// OpenStore connects to Postgres and runs the embedded CA migrations.
func OpenStore(ctx context.Context, dsn string) (*postgres.Store, error) {
	return openStore(ctx, dsn, true)
}

// OpenHarnessStore opens the external load-harness database handle without a
// local background audit-chain linker or hint queue. The CA service owns the
// single chain writer; the harness only seeds/verifies/cleans up, and its
// chain waits/exports only poll for linkage by the CA linker/periodic sweep.
// A competing harness linker would duplicate link attempts, retries and WAL
// under measurement.
func OpenHarnessStore(ctx context.Context, dsn string) (*postgres.Store, error) {
	return openStore(ctx, dsn, false)
}

func openStore(ctx context.Context, dsn string, startLinker bool) (*postgres.Store, error) {
	var (
		store *postgres.Store
		err   error
	)
	if startLinker {
		store, err = postgres.Open(ctx, dsn)
	} else {
		store, err = postgres.OpenWithoutBackgroundLinker(ctx, dsn)
	}
	if err != nil {
		return nil, err
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		store.Close()
		return nil, fmt.Errorf("apply migrations: %w", err)
	}
	return store, nil
}

// ResetAllData clears all device/request/audit data (profile-sized dataset,
// up to 200k devices for legacy full) and resets the audit chain to genesis. Trust tables (CA keys,
// bundles, KRL) are retained: the runbook bootstraps the CA key before seeding
// and multi-round runs reuse the trust state. The target database must be a
// dedicated load-test database.
func ResetAllData(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := pool.Exec(ctx, `TRUNCATE TABLE
		approvals,
		certificate_request_secondary_routes,
		certificate_requests,
		idempotency_keys,
		audit_batches,
		audit_events,
		audit_export_ranges,
		audit_event_tombstones,
		device_events,
		enrollment_tokens,
		break_glass_cache,
		break_glass_entitlements,
		devices,
		subjects
		RESTART IDENTITY`); err != nil {
		return fmt.Errorf("reset loadtest data tables: %w", err)
	}
	return resetAuditChain(ctx, pool)
}

// CleanupTransient clears per-round request/audit/transient rows and resets the
// audit chain while keeping the seeded devices, Subiects and trust state.
func CleanupTransient(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	tag, err := pool.Exec(ctx, `TRUNCATE TABLE
		approvals,
		certificate_request_secondary_routes,
		certificate_requests,
		idempotency_keys,
		audit_batches,
		audit_events,
		audit_export_ranges,
		audit_event_tombstones,
		device_events,
		enrollment_tokens,
		break_glass_cache,
		break_glass_entitlements
		RESTART IDENTITY`)
	if err != nil {
		return 0, fmt.Errorf("cleanup transient tables: %w", err)
	}
	if err := resetAuditChain(ctx, pool); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func resetAuditChain(ctx context.Context, pool *pgxpool.Pool) error {
	const zeros = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_chain (id, last_seq, last_hash, start_seq, start_hash, updated_at)
		VALUES (1, 0, $1, 1, $1, now())
		ON CONFLICT (id) DO UPDATE
		SET last_seq = 0, last_hash = EXCLUDED.last_hash,
		    start_seq = 1, start_hash = EXCLUDED.start_hash, updated_at = now()`, zeros); err != nil {
		return fmt.Errorf("reset audit chain: %w", err)
	}
	return nil
}

// SeedDataset bulk-loads subjects and devices. It uses pgx COPY from streaming
// rows so the profile-sized (up to 200k-device) dataset stays within the memory budget and no SQL
// dump is written anywhere.
func SeedDataset(ctx context.Context, pool *pgxpool.Pool, ds *Dataset) error {
	now := time.Now().UTC()
	subjectCols := []string{
		"subject_uuid", "subject_account", "subject_type", "owner_subject_uuid",
		"display_name", "created_at", "updated_at",
	}
	subjectRows := func(i int) ([]any, error) {
		return []any{
			ds.SubjectUUID(i), ds.SubjectAccount(i), "HUMAN", nil,
			"", now, now,
		}, nil
	}
	if _, err := pool.CopyFrom(ctx, pgx.Identifier{"subjects"}, subjectCols,
		pgx.CopyFromSlice(ds.SubjectCount(), subjectRows)); err != nil {
		return fmt.Errorf("copy subjects: %w", err)
	}

	deviceCols := []string{
		"device_uuid", "hostname", "platform", "client_type", "approval_capable",
		"subject_uuid", "last_seen_at", "last_approval_at", "approval_revoked_at",
		"revoked_at", "revocation_reason", "revoked_by", "mtls_fingerprint_sha256",
		"mtls_not_after", "signing_public_key_pem", "revision", "created_at", "updated_at",
	}
	deviceRowFor := func(i int) ([]any, error) {
		identity, err := ds.DeviceIdentity(i)
		if err != nil {
			return nil, err
		}
		desc := identity.DeviceDescriptor
		return []any{
			desc.UUID, desc.Hostname, desc.Platform, desc.ClientType, desc.ApprovalCapable,
			desc.SubjectUUID, nil, nil, nil, nil, "", "",
			identity.Fingerprint, deviceCertNotAfter, identity.SigningPublicKeyPEM,
			int64(0), now, now,
		}, nil
	}
	// Generate certificates in bounded batches with a small worker pool so the
	// 200k-device seed uses both harness CPUs without holding all key material
	// in memory; each batch is streamed to COPY and released.
	workers := runtime.GOMAXPROCS(0)
	if workers > 4 {
		workers = 4
	}
	if workers < 1 {
		workers = 1
	}
	const batchSize = 1000
	for start := 0; start < ds.DeviceCount(); start += batchSize {
		end := start + batchSize
		if end > ds.DeviceCount() {
			end = ds.DeviceCount()
		}
		n := end - start
		rows := make([][]any, n)
		errs := make([]error, n)
		jobs := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < workers && w < n; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					row, err := deviceRowFor(idx)
					rows[idx-start] = row
					errs[idx-start] = err
				}
			}()
		}
		for i := start; i < end; i++ {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				return fmt.Errorf("prepare device row %d: %w", start+i, err)
			}
		}
		batchRows := rows
		if _, err := pool.CopyFrom(ctx, pgx.Identifier{"devices"}, deviceCols,
			pgx.CopyFromSlice(n, func(i int) ([]any, error) { return batchRows[i], nil })); err != nil {
			return fmt.Errorf("copy devices batch %d: %w", start, err)
		}
	}
	return nil
}

// SeedPendingRequests bulk-loads the pre-seeded PENDING decision pool and the
// stable status-poll pool in one COPY per pool.
func SeedPendingRequests(ctx context.Context, pool *pgxpool.Pool, ds *Dataset, layout WorkloadLayout,
	nonce []byte, decisionCount, pollCount int, now time.Time) error {
	cols := []string{
		"request_id", "status", "revision", "created_at", "updated_at", "expires_at",
		"requested_ttl_seconds", "effective_ttl_seconds", "certificate_purpose", "break_glass_entitlement_id",
		"principals", "public_key", "public_key_fingerprint_sha256",
		"subject_uuid", "subject_account", "subject_type", "subject_owner_uuid", "approver_device_uuid",
		"initiator_uuid", "initiator_hostname", "initiator_ip", "initiator_platform", "initiator_account",
		"target_uuid", "target_hostname", "target_ip",
		"connection_mode", "app_context", "app_context_source",
		"transport_hop_uuid", "transport_hop_hostname", "transport_hop_ip", "transport_hop_session_id",
		"required_approvals", "single_device_mode", "approver_fallback_seconds", "approver_fallback_enabled", "approver_device_uuids",
		"allow_cross_subject_approver", "approver_routing_reason",
		"policy_id", "policy_reasons", "policy_decision", "policy_denied",
		"certificate_options", "decision", "failure", "certificate", "purged_at",
		"observed_source_ip", "effective_public_ip", "ip_resolution", "declared_ip_class", "observed_ip_class",
	}
	rowFor := func(spec RequestSpec) ([]any, error) {
		approverUUIDs, err := json.Marshal([]string{spec.ApproverUUID})
		if err != nil {
			return nil, err
		}
		reasons, err := json.Marshal([]string{"TARGET_GROUP_MATCHED:compose-dev-targets", "APPROVER_EXPLICIT"})
		if err != nil {
			return nil, err
		}
		var hopUUID any
		if spec.TransportHopUUID != "" {
			hopUUID = spec.TransportHopUUID
		}
		return []any{
			spec.RequestID, "PENDING", int64(0), spec.CreatedAt, spec.CreatedAt, spec.ExpiresAt,
			spec.TTLSeconds, spec.TTLSeconds, "STANDARD", "",
			[]string{spec.Principal}, spec.PublicKey, spec.PublicKeyFingerprint,
			spec.SubjectUUID, spec.SubjectAccount, "HUMAN", nil, spec.ApproverUUID,
			spec.InitiatorUUID, spec.InitiatorHostname, spec.InitiatorIP, "LINUX", spec.SubjectAccount,
			spec.TargetUUID, spec.TargetHostname, spec.TargetIP,
			spec.ConnectionMode, "ssh", "DECLARED",
			hopUUID, spec.TransportHopHostname, spec.TransportHopIP, spec.TransportHopSessionID,
			int64(1), false, int64(15), true, string(approverUUIDs),
			false, "APPROVER_EXPLICIT",
			DefaultPolicyID, string(reasons), "ALLOW", false,
			nil, nil, nil, nil, nil,
			"", "", "", "", "",
		}, nil
	}
	if decisionCount > 0 {
		decisionCopy := func(i int) ([]any, error) {
			spec, err := PendingRequestSpec(ds, layout, nonce, i, now)
			if err != nil {
				return nil, err
			}
			return rowFor(spec)
		}
		if _, err := pool.CopyFrom(ctx, pgx.Identifier{"certificate_requests"}, cols,
			pgx.CopyFromSlice(decisionCount, decisionCopy)); err != nil {
			return fmt.Errorf("copy pending decision requests: %w", err)
		}
	}
	if pollCount > 0 {
		pollCopy := func(i int) ([]any, error) {
			spec, err := PollRequestSpec(ds, layout, nonce, i, now)
			if err != nil {
				return nil, err
			}
			return rowFor(spec)
		}
		if _, err := pool.CopyFrom(ctx, pgx.Identifier{"certificate_requests"}, cols,
			pgx.CopyFromSlice(pollCount, pollCopy)); err != nil {
			return fmt.Errorf("copy poll requests: %w", err)
		}
	}
	return nil
}

// DefaultPolicyID matches deploy/compose/policy.yaml.
const DefaultPolicyID = "compose-dev-v1"

// DatabaseSize returns pg_database_size(current_database()) in bytes.
func DatabaseSize(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	var size int64
	if err := pool.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&size); err != nil {
		return 0, err
	}
	return size, nil
}

// AnalyzeLoadTables refreshes planner statistics after seeding the 200k device
// dataset and each round's pending-request pools. The dedicated harness
// disables background autovacuum so deterministic explicit ANALYZE is required
// before measured queries plan against fresh tables.
func AnalyzeLoadTables(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `ANALYZE
		subjects, devices, certificate_requests, approvals,
		certificate_request_secondary_routes, idempotency_keys,
		audit_batches, audit_events, audit_export_ranges, audit_event_tombstones,
		ca_keys, bundles, krl_versions, trust_events`)
	if err != nil {
		return fmt.Errorf("analyze loadtest tables: %w", err)
	}
	return nil
}

// VacuumTransient runs VACUUM (ANALYZE) on the transient tables after cleanup
// so freed pages are reusable and the planner stays current. Plain VACUUM (not
// FULL) is used so the cleanup stays bounded on a 1.5M-event round.
func VacuumTransient(ctx context.Context, pool *pgxpool.Pool) error {
	tables := []string{
		"approvals", "certificate_requests", "idempotency_keys",
		"audit_batches", "audit_events", "audit_export_ranges", "audit_event_tombstones", "device_events",
	}
	_, err := pool.Exec(ctx, `VACUUM (ANALYZE) `+strings.Join(tables, ", "))
	if err != nil {
		return fmt.Errorf("vacuum transient tables: %w", err)
	}
	return nil
}
