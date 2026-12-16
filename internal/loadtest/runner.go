package loadtest

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// RunConfig configures one harness invocation. All secret material is passed
// in memory from repository-external runtime files and never written to the
// evidence directory.
type RunConfig struct {
	ProfileName     string
	RoundsOverride  int
	DatabaseURL     string
	CAURL           string
	ServerCAPEM     []byte
	DeviceCACertPEM []byte
	DeviceCAKeyPEM  []byte
	TokenSecret     []byte
	EvidenceDir     string
	WorkDir         string
	Components      []ComponentSpec
	Storage         StorageConfig
	GitCommit       string
	ContractTag     string
	Progress        func(format string, args ...any)
}

func progress(cfg *RunConfig, format string, args ...any) {
	if cfg != nil && cfg.Progress != nil {
		cfg.Progress(format, args...)
	}
}

// Run executes the complete repeatable load harness: reset/seed the dataset,
// run each measured round against the real CA over HTTPS+mTLS, export/verify
// audit integrity, clean transient state, and write machine-readable reports.
// Assertion failures are returned in the report (Passed=false) with nil error;
// setup/IO errors return an error.
func Run(ctx context.Context, cfg *RunConfig) (*Report, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil run config")
	}
	if cfg.EvidenceDir == "" {
		return nil, fmt.Errorf("evidence directory is required")
	}
	spec, err := ProfileSpec(cfg.ProfileName)
	if err != nil {
		return nil, err
	}
	if len(cfg.TokenSecret) == 0 || len(cfg.ServerCAPEM) == 0 || len(cfg.DeviceCACertPEM) == 0 || len(cfg.DeviceCAKeyPEM) == 0 {
		return nil, fmt.Errorf("server CA, device CA and token HMAC secret material are required")
	}
	ds, err := NewDataset(spec, cfg.DeviceCACertPEM, cfg.DeviceCAKeyPEM)
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	pool := store.Pool()

	rounds := spec.Rounds
	if cfg.RoundsOverride > 0 {
		rounds = cfg.RoundsOverride
	}
	components := append([]ComponentSpec(nil), cfg.Components...)
	hasHarness := false
	for _, component := range components {
		if component.Name == "harness" {
			hasHarness = true
		}
	}
	if !hasHarness {
		components = append(components, ComponentSpec{Name: "harness", Self: true})
	}

	report := &Report{
		SchemaVersion: ReportSchemaVersion, Ticket: TicketID,
		GitCommit: cfg.GitCommit, ContractTag: cfg.ContractTag,
		BaselineDocument: spec.BaselineDocument, BaselineContract: spec.BaselineContract,
		Tool: "ca-loadtest", Host: ReadHostInfo(), Profile: ProfileSummaryFrom(spec),
		RoundsRequested: rounds, EvidenceDir: cfg.EvidenceDir, Passed: true,
	}
	if rounds != spec.Rounds {
		report.Notes = append(report.Notes, fmt.Sprintf("rounds overridden from %d to %d; not a release full-profile claim", spec.Rounds, rounds))
	}

	progress(cfg, "resetting loadtest data and seeding %d devices / %d subjects / %d targets", spec.Devices, spec.Subjects, spec.Targets)
	if err := ResetAllData(ctx, pool); err != nil {
		return nil, err
	}
	seedStart := time.Now()
	if err := SeedDataset(ctx, pool, ds); err != nil {
		return nil, err
	}
	seedSeconds := time.Since(seedStart).Seconds()
	progress(cfg, "dataset seeded in %.2fs", seedSeconds)

	layout := NewWorkloadLayout(ds)
	decisionCount := DecisionRequestsNeeded(spec)
	pollCount := PollRequestsNeeded(spec)

	for round := 1; round <= rounds; round++ {
		if ctx.Err() != nil {
			report.Passed = false
			report.Findings = append(report.Findings, Finding{Code: "CONTEXT_CANCELLED", Message: ctx.Err().Error()})
			break
		}
		rr := runOneRound(ctx, cfg, spec, ds, layout, store, components, round, seedSeconds, decisionCount, pollCount)
		report.Rounds = append(report.Rounds, rr)
		if !rr.Passed {
			report.Passed = false
		}
		for _, finding := range rr.Findings {
			report.Findings = append(report.Findings, Finding{
				Code: finding.Code, Message: fmt.Sprintf("round %d: %s", round, finding.Message),
			})
		}
		if rr.Metrics != nil {
			for _, diag := range rr.Metrics.Diagnostics {
				report.Notes = append(report.Notes, fmt.Sprintf("round %d: %s", round, diag))
			}
		}
	}
	if len(report.Rounds) == 0 {
		report.Passed = false
		report.Findings = append(report.Findings, Finding{Code: "NO_ROUNDS", Message: "no measurement round completed"})
	}
	report.GeneratedAt = time.Now().UTC()
	if err := WriteAggregateReport(cfg.EvidenceDir, report); err != nil {
		return report, err
	}
	return report, nil
}

func runOneRound(ctx context.Context, cfg *RunConfig, spec BenchmarkProfile, ds *Dataset, layout WorkloadLayout,
	store *postgres.Store, components []ComponentSpec, round int, seedSeconds float64,
	decisionCount, pollCount int) *RoundReport {
	started := time.Now().UTC()
	pool := store.Pool()
	rr := &RoundReport{Round: round, StartedAt: started,
		Seed: SeedMetrics{
			Devices: spec.Devices, Subjects: spec.Subjects, Targets: spec.Targets,
			Approvers: layout.ApproverCount, DecisionRequests: decisionCount, PollRequests: pollCount,
			SeedSeconds: seedSeconds,
		}}
	fail := func(code string, err error) *RoundReport {
		rr.Findings = append(rr.Findings, Finding{Code: code, Message: err.Error()})
		rr.Passed = false
		rr.EndedAt = time.Now().UTC()
		rel, writeErr := WriteRoundReport(cfg.EvidenceDir, round, rr)
		if writeErr == nil {
			rr.Artifacts.RoundReport = rel
		}
		return rr
	}

	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return fail("HARNESS_ERROR", fmt.Errorf("generate round nonce: %w", err))
	}
	pendingStart := time.Now()
	if err := SeedPendingRequests(ctx, pool, ds, layout, nonce, decisionCount, pollCount, time.Now().UTC()); err != nil {
		return fail("SEED_ERROR", fmt.Errorf("seed pending requests: %w", err))
	}
	rr.Seed.PendingSeedSeconds = time.Since(pendingStart).Seconds()

	sampler := NewResourceSampler(spec, components, cfg.Storage)
	if err := sampler.Start(ctx); err != nil {
		return fail("HARNESS_ERROR", fmt.Errorf("start resource sampler: %w", err))
	}
	progress(cfg, "round %d: starting %s workload (warmup %.0fs, measure %.0fs)", round, spec.Name, spec.Warmup.Seconds(), spec.Duration.Seconds())
	engine, err := newRoundEngine(ctx, cfg, spec, ds, layout, store, nonce, decisionCount, pollCount)
	if err != nil {
		resources := sampler.Stop()
		cleanup := cleanupAndMeasure(ctx, pool)
		rr.Metrics = &RoundMetrics{Resources: resources, Cleanup: cleanup, Diagnostics: []string{err.Error()}}
		return fail("HARNESS_SETUP_ERROR", err)
	}
	windowSeconds, wallSeconds, runErr := engine.runWorkload(ctx)
	engine.closeClients()
	if runErr != nil {
		engine.collector.AddDiagnostic("workload error: %v", runErr)
	}
	metrics := engine.collector.Metrics(windowSeconds)
	metrics.WallSeconds = wallSeconds
	etagMetrics, change := engine.trustState.snapshot()
	metrics.ETag = &etagMetrics
	metrics.ETagChange = change

	// Export every pending audit row through the real WORM exporter and verify
	// the streamed directory/batch signatures/membership/chain head.
	wormDir := filepath.Join(cfg.EvidenceDir, fmt.Sprintf("round-%d", round), "worm")
	rr.Artifacts.WormDirectory = filepath.Join(fmt.Sprintf("round-%d", round), "worm")
	progress(cfg, "round %d: exporting and verifying audit events", round)
	_, exportedFiles, exportErr := ExportAllPending(ctx, store, wormDir)
	if exportErr != nil {
		engine.collector.AddDiagnostic("WORM export error: %v", exportErr)
	}
	keyring := worm.NewDeviceKeyring(map[string][]string{})
	for _, deviceIndex := range layout.AuditDevices {
		identity, idErr := ds.DeviceIdentity(deviceIndex)
		if idErr != nil {
			return fail("AUDIT_KEY_ERROR", idErr)
		}
		keyring.Add(identity.UUID, identity.SigningPublicKeyPEM)
	}
	integrity := VerifyRoundAudit(ctx, pool, wormDir, engine.ledger, keyring.LookupFunc(), metrics.AuditIntegrity)
	if exportErr != nil {
		integrity.Errors = append(integrity.Errors, "export failed: "+exportErr.Error())
		integrity.ExportVerified = false
	}
	if exportedFiles != integrity.ExportFiles {
		integrity.Errors = append(integrity.Errors, fmt.Sprintf("exporter reported %d files, verifier saw %d", exportedFiles, integrity.ExportFiles))
		integrity.ExportVerified = false
	}
	metrics.AuditIntegrity = integrity

	cleanup := cleanupAndMeasure(ctx, pool)
	metrics.Cleanup = cleanup
	metrics.Resources = sampler.Stop()

	findings := Evaluate(spec, metrics)
	if runErr != nil {
		findings = append(findings, Finding{Code: "RUN_HARNESS_ERROR", Message: runErr.Error()})
	}
	metrics.Findings = findings
	metrics.Passed = len(findings) == 0
	rr.Metrics = metrics
	rr.Findings = findings
	rr.Passed = len(findings) == 0
	rr.EndedAt = time.Now().UTC()
	if rel, writeErr := WriteRoundReport(cfg.EvidenceDir, round, rr); writeErr == nil {
		rr.Artifacts.RoundReport = rel
	} else {
		rr.Findings = append(rr.Findings, Finding{Code: "REPORT_WRITE_ERROR", Message: writeErr.Error()})
		rr.Passed = false
	}
	progress(cfg, "round %d %s: requests=%d legal=%d 5xx=%d success=%.5f throughput=%.1f req/s audit=%.1f events/s",
		round, passLabel(rr.Passed), metrics.TotalRequests, metrics.LegalRequests, metrics.Unexpected5xx,
		metrics.SuccessRate, metrics.HTTPThroughput, metrics.AuditEventsPerSec)
	if !rr.Passed {
		for _, f := range rr.Findings {
			progress(cfg, "  finding %s: %s", f.Code, f.Message)
		}
		for _, sample := range metrics.Failures {
			progress(cfg, "  failure %s [%s] status=%d: %s", sample.Endpoint, sample.Phase, sample.Status, sample.Error)
		}
	}
	return rr
}

func cleanupAndMeasure(ctx context.Context, pool *pgxpool.Pool) *CleanupResult {
	cleanup := &CleanupResult{}
	before, err := DatabaseSize(ctx, pool)
	if err != nil {
		cleanup.Errors = append(cleanup.Errors, fmt.Sprintf("database size before cleanup: %v", err))
	}
	cleanup.DBBytesBefore = before
	removed, err := CleanupTransient(ctx, pool)
	if err != nil {
		cleanup.Errors = append(cleanup.Errors, err.Error())
	}
	cleanup.RowsRemoved = removed
	if err := VacuumTransient(ctx, pool); err != nil {
		cleanup.Errors = append(cleanup.Errors, err.Error())
	} else {
		cleanup.Vacuumed = true
	}
	after, err := DatabaseSize(ctx, pool)
	if err != nil {
		cleanup.Errors = append(cleanup.Errors, fmt.Sprintf("database size after cleanup: %v", err))
	}
	cleanup.DBBytesAfter = after
	var leftover int64
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events) +
		(SELECT count(*) FROM audit_batches) +
		(SELECT count(*) FROM certificate_requests) +
		(SELECT count(*) FROM approvals) +
		(SELECT count(*) FROM idempotency_keys)`).Scan(&leftover); err != nil {
		cleanup.Errors = append(cleanup.Errors, fmt.Sprintf("verify cleanup counts: %v", err))
	} else if leftover != 0 {
		cleanup.Errors = append(cleanup.Errors, fmt.Sprintf("transient rows remain after cleanup: %d", leftover))
	}
	cleanup.Passed = len(cleanup.Errors) == 0
	return cleanup
}

// ReadEvidenceFile reads a report artifact for tests/tools.
func ReadEvidenceFile(evidenceDir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(evidenceDir, name))
}
