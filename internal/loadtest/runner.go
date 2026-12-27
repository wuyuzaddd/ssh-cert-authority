package loadtest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	AdminBinary     string
	LogFiles        []string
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
	spec, err := ProfileSpec(cfg.ProfileName)
	if err != nil {
		return nil, err
	}
	return runProfile(ctx, cfg, spec)
}

// runProfile is Run with an explicit profile; tests use it with a small-scale
// fixture profile while production code always resolves a fixed profile name.
func runProfile(ctx context.Context, cfg *RunConfig, spec BenchmarkProfile) (*Report, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil run config")
	}
	if cfg.EvidenceDir == "" {
		return nil, fmt.Errorf("evidence directory is required")
	}
	storageEnvironment, err := loadStorageEnvironment(cfg.EvidenceDir)
	if err != nil {
		return nil, err
	}
	if len(cfg.TokenSecret) == 0 || len(cfg.ServerCAPEM) == 0 || len(cfg.DeviceCACertPEM) == 0 || len(cfg.DeviceCAKeyPEM) == 0 {
		return nil, fmt.Errorf("server CA, device CA and token HMAC secret material are required")
	}
	if cfg.WorkDir != "" {
		if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
			return nil, fmt.Errorf("create work directory: %w", err)
		}
		info, err := os.Stat(cfg.WorkDir)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("work directory %s is not a usable directory", cfg.WorkDir)
		}
	}
	if strings.TrimSpace(cfg.AdminBinary) == "" {
		cfg.AdminBinary = "ca-admin"
	}
	ds, err := NewDataset(spec, cfg.DeviceCACertPEM, cfg.DeviceCAKeyPEM)
	if err != nil {
		return nil, err
	}
	store, err := OpenHarnessStore(ctx, cfg.DatabaseURL)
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

	host := ReadHostInfo()
	report := &Report{
		SchemaVersion: ReportSchemaVersion, Ticket: TicketID,
		GitCommit: cfg.GitCommit, ContractTag: cfg.ContractTag,
		BaselineDocument: spec.BaselineDocument, BaselineContract: spec.BaselineContract,
		Tool: "ca-loadtest", Host: host, Environment: AssessEnvironment(host),
		StorageEnvironment: storageEnvironment,
		Profile:            ProfileSummaryFrom(spec),
		RoundsRequested:    rounds, EvidenceDir: cfg.EvidenceDir, Passed: true,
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
	logOffsets := make(map[string]int64)

	for round := 1; round <= rounds; round++ {
		if ctx.Err() != nil {
			report.Passed = false
			report.Findings = append(report.Findings, Finding{Code: "CONTEXT_CANCELLED", Message: ctx.Err().Error()})
			break
		}
		rr := runOneRound(ctx, cfg, spec, ds, layout, store, components, round, seedSeconds, decisionCount, pollCount, logOffsets)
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
	decisionCount, pollCount int, logOffsets map[string]int64) *RoundReport {
	started := time.Now().UTC()
	pool := store.Pool()
	rr := &RoundReport{Round: round, StartedAt: started,
		Seed: SeedMetrics{
			Devices: spec.Devices, Subjects: spec.Subjects, Targets: spec.Targets,
			Approvers: layout.ApproverCount, DecisionRequests: decisionCount, PollRequests: pollCount,
			SeedSeconds: seedSeconds,
		}}
	stageDir, stageErr := createRoundStage(cfg.WorkDir, round)
	stageRemoved := false
	if stageDir != "" {
		defer func() {
			if !stageRemoved {
				_ = os.RemoveAll(stageDir)
			}
		}()
	}
	fail := func(code string, err error) *RoundReport {
		rr.Findings = append(rr.Findings, Finding{Code: code, Message: err.Error()})
		rr.Passed = false
		rr.EndedAt = time.Now().UTC()
		rr.Artifacts.RoundReport = filepath.Join(fmt.Sprintf("round-%d", round), "report.json")
		if _, writeErr := WriteRoundReport(cfg.EvidenceDir, round, rr); writeErr != nil {
			rr.Findings = append(rr.Findings, Finding{Code: "REPORT_WRITE_ERROR", Message: writeErr.Error()})
		}
		return rr
	}
	if stageErr != nil {
		return fail("HARNESS_ERROR", fmt.Errorf("create round local staging directory: %w", stageErr))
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
	if err := AnalyzeLoadTables(ctx, pool); err != nil {
		return fail("SEED_ERROR", fmt.Errorf("analyze loadtest tables: %w", err))
	}

	sampler := NewResourceSampler(spec, components, cfg.Storage)
	if err := sampler.Start(ctx); err != nil {
		return fail("HARNESS_ERROR", fmt.Errorf("start resource sampler: %w", err))
	}
	progress(cfg, "round %d: starting %s workload (warmup %.0fs, measure %.0fs)", round, spec.Name, spec.Warmup.Seconds(), spec.Duration.Seconds())
	engine, err := newRoundEngine(ctx, cfg, spec, ds, layout, store, nonce, decisionCount, pollCount)
	if err != nil {
		resources := sampler.Stop()
		cleanup := cleanupAndMeasure(ctx, pool)
		if removeErr := removeRoundStage(stageDir, &stageRemoved); removeErr != nil {
			cleanup.Errors = append(cleanup.Errors, removeErr.Error())
			cleanup.Passed = false
		} else {
			cleanup.LocalStageRemoved = true
		}
		rr.Metrics = &RoundMetrics{Resources: resources, Cleanup: cleanup, Diagnostics: []string{err.Error()}}
		return fail("HARNESS_SETUP_ERROR", err)
	}
	engine.stageDir = stageDir
	engine.sampler = sampler
	windowSeconds, wallSeconds, runErr := engine.runWorkload(ctx)
	engine.closeClients()
	if runErr != nil {
		engine.collector.AddDiagnostic("workload error: %v", runErr)
	}
	metrics := engine.collector.Metrics(windowSeconds)
	metrics.WallSeconds = wallSeconds
	if metrics.PostWindow.Requests > 0 {
		metrics.Diagnostics = append(metrics.Diagnostics,
			fmt.Sprintf("%d measured requests completed after the measurement window (legal=%d failed=%d); excluded from measured throughput",
				metrics.PostWindow.Requests, metrics.PostWindow.Legal, metrics.PostWindow.Failed))
	}
	etagMetrics, change := engine.trustState.snapshot()
	metrics.ETag = &etagMetrics
	metrics.ETagChange = change

	// Export every pending audit row through the real WORM exporter and verify
	// the streamed directory/batch signatures/membership/chain head.
	sampler.SetPhase(ResourcePhaseExport)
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

	sampler.SetPhase(ResourcePhaseCleanup)
	cleanup := cleanupAndMeasure(ctx, pool)
	if err := removeRoundStage(stageDir, &stageRemoved); err != nil {
		cleanup.Errors = append(cleanup.Errors, err.Error())
	} else {
		cleanup.LocalStageRemoved = true
	}
	cleanup.Passed = len(cleanup.Errors) == 0
	metrics.Cleanup = cleanup
	logsDir, archivedLogs, logErr := archiveRoundLogs(cfg.EvidenceDir, round, cfg.LogFiles, logOffsets)
	if logErr != nil {
		cleanup.Errors = append(cleanup.Errors, fmt.Sprintf("archive round logs: %v", logErr))
		cleanup.Passed = false
	} else if logsDir != "" {
		rr.Artifacts.LogsDirectory = logsDir
		rr.Artifacts.LogFiles = archivedLogs
	}
	metrics.Resources = sampler.Stop()
	appendFlowDiagnostics(metrics)

	findings := Evaluate(spec, metrics)
	if runErr != nil {
		code := "SCHEDULER_INCOMPLETE"
		if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
			code = "CONTEXT_CANCELLED"
		}
		findings = append(findings, Finding{Code: code, Message: runErr.Error()})
	}
	if len(cleanup.Errors) > 0 {
		// Evaluate already includes CLEANUP when the profile requires cleanup;
		// keep the explicit finding for rooms where clean assertions are off.
		foundCleanup := false
		for _, finding := range findings {
			if finding.Code == "CLEANUP" {
				foundCleanup = true
			}
		}
		if !foundCleanup {
			findings = append(findings, Finding{Code: "CLEANUP", Message: fmt.Sprintf("cleanup failed: %v", cleanup.Errors)})
		}
	}
	metrics.Findings = findings
	metrics.Passed = len(findings) == 0
	rr.Metrics = metrics
	rr.Findings = findings
	rr.Passed = len(findings) == 0
	rr.EndedAt = time.Now().UTC()
	rr.Artifacts.RoundReport = filepath.Join(fmt.Sprintf("round-%d", round), "report.json")
	rr.Artifacts.ArchiveManifest = filepath.Join(fmt.Sprintf("round-%d", round), "archive.json")
	if _, writeErr := WriteRoundReport(cfg.EvidenceDir, round, rr); writeErr != nil {
		rr.Findings = append(rr.Findings, Finding{Code: "REPORT_WRITE_ERROR", Message: writeErr.Error()})
		rr.Passed = false
	} else if archiveErr := WriteRoundArchive(cfg.EvidenceDir, round, rr); archiveErr != nil {
		rr.Findings = append(rr.Findings, Finding{Code: "REPORT_WRITE_ERROR", Message: archiveErr.Error()})
		rr.Passed = false
		_, _ = WriteRoundReport(cfg.EvidenceDir, round, rr)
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
	if _, err := pool.Exec(ctx, `CHECKPOINT`); err != nil {
		cleanup.Errors = append(cleanup.Errors, fmt.Sprintf("checkpoint after cleanup: %v", err))
	} else {
		cleanup.Checkpointed = true
	}
	after, err := DatabaseSize(ctx, pool)
	if err != nil {
		cleanup.Errors = append(cleanup.Errors, fmt.Sprintf("database size after cleanup: %v", err))
	}
	cleanup.DBBytesAfter = after
	var leftover int64
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events) +
		(SELECT count(*) FROM audit_export_ranges) +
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

func createRoundStage(workDir string, round int) (string, error) {
	base := workDir
	if strings.TrimSpace(base) == "" {
		base = os.TempDir()
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, fmt.Sprintf("round-%d-stage-", round))
}

func removeRoundStage(stageDir string, removed *bool) error {
	if stageDir == "" {
		return nil
	}
	if err := os.RemoveAll(stageDir); err != nil {
		return fmt.Errorf("remove round local staging directory: %w", err)
	}
	if _, err := os.Stat(stageDir); !os.IsNotExist(err) {
		if err != nil {
			return fmt.Errorf("verify round local staging removal: %w", err)
		}
		return fmt.Errorf("round local staging directory still exists: %s", stageDir)
	}
	if removed != nil {
		*removed = true
	}
	return nil
}

// archiveRoundLogs copies the bytes appended to each configured log file since
// the previous round into evidenceDir/round-N/logs/<name>, computing a SHA-256
// for each archived slice. This preserves per-round logs without mutating the
// live process log files.
func archiveRoundLogs(evidenceDir string, round int, logFiles []string, offsets map[string]int64) (string, []ArchivedFile, error) {
	if len(logFiles) == 0 {
		return "", nil, nil
	}
	if offsets == nil {
		offsets = make(map[string]int64)
	}
	logsRel := filepath.Join(fmt.Sprintf("round-%d", round), "logs")
	logsDir := filepath.Join(evidenceDir, logsRel)
	if err := os.MkdirAll(logsDir, 0o750); err != nil {
		return "", nil, err
	}
	names := make([]string, 0, len(logFiles))
	unique := make(map[string]bool)
	for _, source := range logFiles {
		clean := filepath.Clean(strings.TrimSpace(source))
		if clean == "" || clean == "." {
			continue
		}
		if unique[clean] {
			continue
		}
		unique[clean] = true
		names = append(names, clean)
	}
	sort.Strings(names)
	archived := make([]ArchivedFile, 0, len(names))
	usedNames := make(map[string]bool)
	for _, source := range names {
		file, err := os.Open(source)
		if err != nil {
			return "", nil, fmt.Errorf("open log %s: %w", source, err)
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return "", nil, fmt.Errorf("stat log %s: %w", source, err)
		}
		start := offsets[source]
		if start < 0 || start > info.Size() {
			start = 0
		}
		if _, err := file.Seek(start, io.SeekStart); err != nil {
			file.Close()
			return "", nil, fmt.Errorf("seek log %s: %w", source, err)
		}
		base := filepath.Base(source)
		if usedNames[base] {
			base = fmt.Sprintf("%d-%s", len(usedNames), base)
		}
		usedNames[base] = true
		destPath := filepath.Join(logsDir, base)
		dest, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
		if err != nil {
			file.Close()
			return "", nil, fmt.Errorf("create archived log %s: %w", destPath, err)
		}
		hasher := sha256.New()
		written, copyErr := io.Copy(io.MultiWriter(dest, hasher), file)
		closeErr := dest.Close()
		file.Close()
		if copyErr != nil {
			return "", nil, fmt.Errorf("archive log %s: %w", source, copyErr)
		}
		if closeErr != nil {
			return "", nil, fmt.Errorf("close archived log %s: %w", destPath, closeErr)
		}
		offsets[source] = start + written
		archived = append(archived, ArchivedFile{
			Name:   filepath.Join("logs", base),
			Bytes:  written,
			SHA256: hex.EncodeToString(hasher.Sum(nil)),
		})
	}
	return logsRel, archived, nil
}

// ReadEvidenceFile reads a report artifact for tests/tools.
func ReadEvidenceFile(evidenceDir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(evidenceDir, name))
}

// appendFlowDiagnostics records machine-readable request-flow anomalies
// (dispatch timeout, silent drops, dispatch lag, window overflow) in the
// round diagnostics list.
func appendFlowDiagnostics(metrics *RoundMetrics) {
	if metrics == nil {
		return
	}
	for _, flow := range metrics.Flow {
		if flow.Dropped > 0 {
			metrics.Diagnostics = append(metrics.Diagnostics, fmt.Sprintf("scheduler dropped %d requests for %s [%s]", flow.Dropped, flow.Endpoint, flow.Phase))
		}
		if flow.DispatchTimeout > 0 {
			metrics.Diagnostics = append(metrics.Diagnostics, fmt.Sprintf("dispatch_timeout=%d for %s [%s]", flow.DispatchTimeout, flow.Endpoint, flow.Phase))
		}
		if flow.DispatchLagSamples > 0 && flow.DispatchLagMaxMS >= 1 {
			metrics.Diagnostics = append(metrics.Diagnostics, fmt.Sprintf("dispatch lag %s [%s]: max=%.2fms avg=%.2fms samples=%d",
				flow.Endpoint, flow.Phase, flow.DispatchLagMaxMS, flow.DispatchLagAvgMS, flow.DispatchLagSamples))
		}
	}
}
