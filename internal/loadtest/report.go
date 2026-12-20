package loadtest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// ReportSchemaVersion 1.1 is an additive schema revision over 1.0:
	// request_flow, error_counts, latency_denominator, per-phase audit and
	// resource accounting, raw CPU peaks, full-round RSS peak, resource
	// sampling anomalies, sampling_anomalies and optional
	// storage_environment (T169 metadata) fields were added without removing
	// or renaming existing fields. Audit measurement assertions use
	// measurement_accounting.
	ReportSchemaVersion = "1.1"
	TicketID            = "T154 / S13-9"
)

// ProfileSummary is the fixed immutable profile recorded in reports.
type ProfileSummary struct {
	Name              string             `json:"name"`
	Devices           int                `json:"devices"`
	Subjects          int                `json:"subjects"`
	Targets           int                `json:"targets"`
	HTTPRate          float64            `json:"http_rate"`
	WarmupSeconds     float64            `json:"warmup_seconds"`
	DurationSeconds   float64            `json:"duration_seconds"`
	Rounds            int                `json:"rounds"`
	AuditBatchSize    int                `json:"audit_batch_size"`
	AuditEventsPerSec float64            `json:"audit_events_per_sec"`
	EndpointRates     map[string]float64 `json:"endpoint_rates"`
	Weights           map[string]float64 `json:"weights"`
	Thresholds        Thresholds         `json:"thresholds"`
	Budgets           Budgets            `json:"budgets"`
}

// ArchivedFile is one archived per-round log file with its checksum.
type ArchivedFile struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Artifacts lists the per-round evidence paths relative to the evidence dir.
type Artifacts struct {
	WormDirectory   string         `json:"worm_directory,omitempty"`
	RoundReport     string         `json:"round_report,omitempty"`
	LogsDirectory   string         `json:"logs_directory,omitempty"`
	LogFiles        []ArchivedFile `json:"log_files,omitempty"`
	ArchiveManifest string         `json:"archive_manifest,omitempty"`
}

// RoundArchive is the deterministic per-round archive manifest written after
// the report/WORM/logs for that round are closed and flushed.
type RoundArchive struct {
	Round                int            `json:"round"`
	ReportPath           string         `json:"report_path"`
	ReportSHA256         string         `json:"report_sha256"`
	WormDirectory        string         `json:"worm_directory"`
	WormManifestSHA256   string         `json:"worm_manifest_sha256,omitempty"`
	WormFileCount        int            `json:"worm_file_count"`
	WormTotalBytes       int64          `json:"worm_total_bytes"`
	Logs                 []ArchivedFile `json:"logs,omitempty"`
	LocalStageRemoved    bool           `json:"local_stage_removed"`
	TransientRowsRemoved int64          `json:"transient_rows_removed"`
}

// SeedMetrics records dataset preparation timing/counts per round.
type SeedMetrics struct {
	Devices            int     `json:"devices"`
	Subjects           int     `json:"subjects"`
	Targets            int     `json:"targets"`
	Approvers          int     `json:"approver_devices"`
	DecisionRequests   int     `json:"decision_requests_seeded"`
	PollRequests       int     `json:"poll_requests_seeded"`
	SeedSeconds        float64 `json:"dataset_seed_seconds"`
	PendingSeedSeconds float64 `json:"pending_seed_seconds"`
}

// RoundReport is one measured round result.
type RoundReport struct {
	Round     int           `json:"round"`
	StartedAt time.Time     `json:"started_at"`
	EndedAt   time.Time     `json:"ended_at"`
	Seed      SeedMetrics   `json:"seed"`
	Metrics   *RoundMetrics `json:"metrics"`
	Findings  []Finding     `json:"findings,omitempty"`
	Passed    bool          `json:"passed"`
	Artifacts Artifacts     `json:"artifacts,omitempty"`
}

// RunnerCleanup is written by `ca-loadtest finalize` after the runbook script
// stops processes/containers and removes the local work directory.
type RunnerCleanup struct {
	FinalizedAt              time.Time `json:"finalized_at"`
	PostgresContainerRemoved bool      `json:"postgres_container_removed"`
	WorkdirRemoved           bool      `json:"workdir_removed"`
	LeftoverProcesses        int       `json:"leftover_processes"`
	FreeBytesAtEnd           uint64    `json:"free_bytes_at_end"`
	Notes                    []string  `json:"notes,omitempty"`
	Errors                   []string  `json:"errors,omitempty"`
}

// Report is the aggregate machine-readable evidence.
type Report struct {
	SchemaVersion      string                `json:"schema_version"`
	Ticket             string                `json:"ticket"`
	GeneratedAt        time.Time             `json:"generated_at"`
	GitCommit          string                `json:"git_commit"`
	ContractTag        string                `json:"contract_tag"`
	BaselineDocument   string                `json:"baseline_document"`
	BaselineContract   string                `json:"baseline_contract"`
	Tool               string                `json:"tool"`
	Host               HostInfo              `json:"host"`
	Environment        EnvironmentAssessment `json:"environment"`
	StorageEnvironment *StorageEnvironment   `json:"storage_environment,omitempty"`
	Profile            ProfileSummary        `json:"profile"`
	RoundsRequested    int                   `json:"rounds_requested"`
	EvidenceDir        string                `json:"evidence_dir"`
	Passed             bool                  `json:"passed"`
	Findings           []Finding             `json:"findings,omitempty"`
	Rounds             []*RoundReport        `json:"rounds"`
	Cleanup            *RunnerCleanup        `json:"runner_cleanup,omitempty"`
	Notes              []string              `json:"notes,omitempty"`
}

// StoragePathEnvironment records one resolved local storage path and its
// filesystem facts from $EVID/storage-environment.json (T169, additive to
// report schema 1.1; absent for direct-harness runs without metadata).
type StoragePathEnvironment struct {
	Path           string `json:"path"`
	RawPath        string `json:"raw_path,omitempty"`
	Filesystem     string `json:"filesystem"`
	Device         uint64 `json:"device,omitempty"`
	FreeBytes      uint64 `json:"free_bytes"`
	FreeBytesValid bool   `json:"free_bytes_valid"`
	Explicit       bool   `json:"explicit,omitempty"`
	OffReference   bool   `json:"off_reference,omitempty"`
}

// FsyncIOProbe holds the 4 KiB fsync latency samples of the local IO probe.
type FsyncIOProbe struct {
	Samples int     `json:"samples"`
	P50MS   float64 `json:"p50_ms"`
	P95MS   float64 `json:"p95_ms"`
	MaxMS   float64 `json:"max_ms"`
}

// SequentialIOProbe holds the 64 MiB sequential write/fdatasync measurement.
type SequentialIOProbe struct {
	Bytes            int64   `json:"bytes"`
	WriteSeconds     float64 `json:"write_seconds"`
	FdatasyncSeconds float64 `json:"fdatasync_seconds"`
	TotalSeconds     float64 `json:"total_seconds"`
	MiBPerSecond     float64 `json:"mib_per_second"`
}

// LocalIOProbe records the lightweight start-of-run local storage probe.
type LocalIOProbe struct {
	Target           string            `json:"target"`
	Fsync4K          FsyncIOProbe      `json:"fsync_4k"`
	Sequential       SequentialIOProbe `json:"sequential"`
	ProbeFileRemoved bool              `json:"probe_file_removed"`
	Error            string            `json:"error,omitempty"`
}

// StorageEnvironment records resolved local storage paths, filesystem types,
// free bytes at start, IO probe and off-reference notes. It is populated from
// $EVID/storage-environment.json when present (T169); malformed metadata fails
// the run closed. Report schema_version remains 1.1 (additive field).
type StorageEnvironment struct {
	SchemaVersion    int                    `json:"schema_version,omitempty"`
	Mode             string                 `json:"mode"`
	Validated        bool                   `json:"validated"`
	ReferenceRoot    StoragePathEnvironment `json:"reference_root"`
	LocalRoot        StoragePathEnvironment `json:"local_root"`
	WorkDir          StoragePathEnvironment `json:"workdir"`
	EvidenceDir      StoragePathEnvironment `json:"evidence_dir"`
	FreeBytesAtStart uint64                 `json:"free_bytes_at_start"`
	OffReference     bool                   `json:"off_reference,omitempty"`
	Notes            []string               `json:"notes,omitempty"`
	IOProbe          *LocalIOProbe          `json:"io_probe,omitempty"`
}

// loadStorageEnvironment reads optional $EVID/storage-environment.json. A
// missing file is allowed for direct-harness tests; malformed/corrupt metadata
// fails closed.
func loadStorageEnvironment(evidenceDir string) (*StorageEnvironment, error) {
	path := filepath.Join(evidenceDir, "storage-environment.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read storage environment metadata %s: %w", path, err)
	}
	var env StorageEnvironment
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("malformed storage environment metadata %s: %w", path, err)
	}
	if err := validateStorageEnvironment(&env); err != nil {
		return nil, fmt.Errorf("malformed storage environment metadata %s: %w", path, err)
	}
	return &env, nil
}

// validateStorageEnvironment fails closed on incomplete or inconsistent
// storage-environment.json metadata.
func validateStorageEnvironment(env *StorageEnvironment) error {
	if env == nil {
		return errors.New("metadata is null")
	}
	if env.SchemaVersion != 1 {
		return fmt.Errorf("schema_version %d, want 1", env.SchemaVersion)
	}
	if env.Mode != "local" && env.Mode != "ci" {
		return fmt.Errorf("mode %q must be local or ci", env.Mode)
	}
	if env.WorkDir.Path == "" || env.WorkDir.Filesystem == "" {
		return errors.New("workdir path/filesystem is empty")
	}
	if env.EvidenceDir.Path == "" || env.EvidenceDir.Filesystem == "" {
		return errors.New("evidence_dir path/filesystem is empty")
	}
	if env.IOProbe == nil {
		return errors.New("io_probe is missing")
	}
	if env.IOProbe.Target == "" {
		return errors.New("io_probe target is empty")
	}
	if env.Mode == "local" {
		if !env.Validated {
			return errors.New("local metadata validated must be true")
		}
		if env.ReferenceRoot.Path == "" || env.ReferenceRoot.Filesystem == "" {
			return errors.New("reference_root path/filesystem is empty")
		}
		if env.LocalRoot.Path == "" || env.LocalRoot.Filesystem == "" {
			return errors.New("local_root path/filesystem is empty")
		}
		if env.FreeBytesAtStart == 0 {
			return errors.New("local free_bytes_at_start must be > 0")
		}
		if !env.WorkDir.FreeBytesValid || env.WorkDir.FreeBytes == 0 {
			return errors.New("local workdir free_bytes/free_bytes_valid is missing")
		}
		if !env.EvidenceDir.FreeBytesValid || env.EvidenceDir.FreeBytes == 0 {
			return errors.New("local evidence_dir free_bytes/free_bytes_valid is missing")
		}
		if env.IOProbe.Error != "" {
			return fmt.Errorf("local io_probe reported error %q", env.IOProbe.Error)
		}
		if !env.IOProbe.ProbeFileRemoved {
			return errors.New("local io_probe probe_file_removed must be true")
		}
	} else {
		// CI mode keeps runner temp/workspace paths without local FS validation
		// but still requires structured probe metadata. A failed CI probe must
		// conservatively report probe_file_removed=false.
		if env.IOProbe.Error != "" && env.IOProbe.ProbeFileRemoved {
			return errors.New("ci io_probe error requires probe_file_removed=false")
		}
		if env.IOProbe.Error == "" && !env.IOProbe.ProbeFileRemoved {
			return errors.New("ci io_probe probe_file_removed must be true when no error")
		}
	}
	return nil
}

// ProfileSummaryFrom spec builds the report profile block.
func ProfileSummaryFrom(spec BenchmarkProfile) ProfileSummary {
	rates := make(map[string]float64, len(Endpoints))
	for endpoint, rate := range spec.EndpointRates() {
		rates[string(endpoint)] = rate
	}
	weights := make(map[string]float64, len(spec.Weights))
	for endpoint, weight := range spec.Weights {
		weights[string(endpoint)] = weight
	}
	return ProfileSummary{
		Name: spec.Name, Devices: spec.Devices, Subjects: spec.Subjects, Targets: spec.Targets,
		HTTPRate: spec.HTTPRate, WarmupSeconds: spec.Warmup.Seconds(), DurationSeconds: spec.Duration.Seconds(),
		Rounds: spec.Rounds, AuditBatchSize: spec.AuditBatchSize, AuditEventsPerSec: spec.AuditEventsPerSec,
		EndpointRates: rates, Weights: weights,
		Thresholds: spec.Thresholds, Budgets: spec.Budgets,
	}
}

// WriteJSONAtomic encodes value as indented JSON and atomically replaces path.
func WriteJSONAtomic(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-report-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// WriteRoundReport writes evidenceDir/round-N/report.json.
func WriteRoundReport(evidenceDir string, round int, rr *RoundReport) (string, error) {
	rel := filepath.Join(fmt.Sprintf("round-%d", round), "report.json")
	path := filepath.Join(evidenceDir, rel)
	if err := WriteJSONAtomic(path, rr); err != nil {
		return "", err
	}
	return rel, nil
}

// WriteRoundArchive writes round-N/archive.json with deterministic hashes of
// the archived report, logs and WORM export for that round.
func WriteRoundArchive(evidenceDir string, round int, rr *RoundReport) error {
	roundDir := filepath.Join(evidenceDir, fmt.Sprintf("round-%d", round))
	reportRel := filepath.Join(fmt.Sprintf("round-%d", round), "report.json")
	reportHash, err := fileSHA256(filepath.Join(evidenceDir, reportRel))
	if err != nil {
		return fmt.Errorf("hash round report: %w", err)
	}
	archive := RoundArchive{
		Round:         round,
		ReportPath:    reportRel,
		ReportSHA256:  reportHash,
		WormDirectory: filepath.Join(fmt.Sprintf("round-%d", round), "worm"),
		Logs:          append([]ArchivedFile(nil), rr.Artifacts.LogFiles...),
	}
	if rr.Metrics != nil && rr.Metrics.Cleanup != nil {
		archive.LocalStageRemoved = rr.Metrics.Cleanup.LocalStageRemoved
		archive.TransientRowsRemoved = rr.Metrics.Cleanup.RowsRemoved
	}
	wormDir := filepath.Join(roundDir, "worm")
	if info, statErr := os.Stat(wormDir); statErr == nil && info.IsDir() {
		var paths []string
		if walkErr := filepath.WalkDir(wormDir, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !entry.IsDir() {
				paths = append(paths, path)
			}
			return nil
		}); walkErr != nil {
			return fmt.Errorf("walk WORM archive: %w", walkErr)
		}
		sort.Strings(paths)
		for _, path := range paths {
			info, statErr := os.Stat(path)
			if statErr != nil {
				return fmt.Errorf("stat WORM archive file: %w", statErr)
			}
			archive.WormFileCount++
			archive.WormTotalBytes += info.Size()
			if filepath.Base(path) == "manifest.jsonl" {
				sum, hashErr := fileSHA256(path)
				if hashErr != nil {
					return fmt.Errorf("hash WORM manifest: %w", hashErr)
				}
				archive.WormManifestSHA256 = sum
			}
		}
	}
	archiveRel := filepath.Join(fmt.Sprintf("round-%d", round), "archive.json")
	return WriteJSONAtomic(filepath.Join(evidenceDir, archiveRel), archive)
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// WriteAggregateReport writes report.json and a human summary.txt.
func WriteAggregateReport(evidenceDir string, report *Report) error {
	if err := os.MkdirAll(evidenceDir, 0o750); err != nil {
		return err
	}
	if err := WriteJSONAtomic(filepath.Join(evidenceDir, "report.json"), report); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(evidenceDir, "summary.txt"), []byte(FormatSummary(report)), 0o644)
}

// FinalizeReport adds runner cleanup results to an existing report.json.
func FinalizeReport(evidenceDir string, cleanup RunnerCleanup) error {
	path := filepath.Join(evidenceDir, "report.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var report Report
	if err := json.Unmarshal(raw, &report); err != nil {
		return err
	}
	if cleanup.FinalizedAt.IsZero() {
		cleanup.FinalizedAt = time.Now().UTC()
	}
	if len(cleanup.Errors) > 0 {
		report.Passed = false
		report.Findings = append(report.Findings, Finding{Code: "RUNNER_CLEANUP", Message: strings.Join(cleanup.Errors, "; ")})
	}
	for _, note := range cleanup.Notes {
		if note != "" {
			report.Notes = append(report.Notes, note)
		}
	}
	report.Cleanup = &cleanup
	return WriteAggregateReport(evidenceDir, &report)
}

// FormatSummary renders a concise human-readable report body.
func FormatSummary(report *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "T154 load harness report (profile=%s rounds=%d)\n", report.Profile.Name, len(report.Rounds))
	fmt.Fprintf(&b, "commit=%s contract=%s baseline=%s baseline_contract=%s\n", report.GitCommit, report.ContractTag, report.BaselineDocument, report.BaselineContract)
	fmt.Fprintf(&b, "host=%d vCPU (affinity=%d) %d MiB swap=%d MiB %s/%s kernel=%s ci=%v runner=%s image=%s\n",
		report.Host.CPUCores, report.Host.AffinityCPUs, report.Host.MemoryMB, report.Host.SwapMB, report.Host.OS, report.Host.Arch,
		report.Host.Kernel, report.Host.CI, report.Host.RunnerName, report.Host.RunnerImage)
	fmt.Fprintf(&b, "environment: reference=%d vCPU/%d MiB/no-swap meets_reference=%v deviations=%v\n",
		report.Environment.ReferenceCPUCores, report.Environment.ReferenceMemoryMB,
		report.Environment.MeetsReference, report.Environment.HardwareDeviations)
	if se := report.StorageEnvironment; se != nil {
		probeText := ""
		if se.IOProbe != nil {
			if se.IOProbe.Error != "" {
				probeText = fmt.Sprintf(" io_probe_error=%q", se.IOProbe.Error)
			} else {
				probeText = fmt.Sprintf(" io_probe fsync4k_p50_ms=%.4f fsync4k_p95_ms=%.4f sequential_mib_s=%.3f probe_file_removed=%v",
					se.IOProbe.Fsync4K.P50MS, se.IOProbe.Fsync4K.P95MS,
					se.IOProbe.Sequential.MiBPerSecond, se.IOProbe.ProbeFileRemoved)
			}
		}
		fmt.Fprintf(&b, "storage_environment: mode=%s validated=%v root=%s root_fs=%s workdir=%s work_fs=%s evidence=%s evidence_fs=%s free_bytes_at_start=%d off_reference=%v%s notes=%v\n",
			se.Mode, se.Validated, se.LocalRoot.Path, se.LocalRoot.Filesystem,
			se.WorkDir.Path, se.WorkDir.Filesystem, se.EvidenceDir.Path, se.EvidenceDir.Filesystem,
			se.FreeBytesAtStart, se.OffReference, probeText, se.Notes)
	}
	fmt.Fprintf(&b, "overall: %s\n", passLabel(report.Passed))
	for _, rr := range report.Rounds {
		fmt.Fprintf(&b, "\nround %d: %s\n", rr.Round, passLabel(rr.Passed))
		m := rr.Metrics
		if m == nil {
			for _, f := range rr.Findings {
				fmt.Fprintf(&b, "  finding %s: %s\n", f.Code, f.Message)
			}
			continue
		}
		fmt.Fprintf(&b, "  window actual=%.3fs configured=%.1fs wall=%.3fs post_window_requests=%d post_window_legal=%d post_window_5xx=%d\n",
			m.ActualSeconds, m.ConfiguredSeconds, m.WallSeconds, m.PostWindow.Requests, m.PostWindow.Legal, m.PostWindow.Unexpected5xx)
		fmt.Fprintf(&b, "  requests=%d legal=%d failed=%d 5xx=%d success=%.6f throughput=%.2f req/s\n",
			m.TotalRequests, m.LegalRequests, m.FailedRequests, m.Unexpected5xx, m.SuccessRate, m.HTTPThroughput)
		fmt.Fprintf(&b, "  warmup requests=%d legal=%d failed=%d 5xx=%d; post_window requests=%d legal=%d failed=%d 5xx=%d\n",
			m.Warmup.Requests, m.Warmup.Legal, m.Warmup.Failed, m.Warmup.Unexpected5xx,
			m.PostWindow.Requests, m.PostWindow.Legal, m.PostWindow.Failed, m.PostWindow.Unexpected5xx)
		fmt.Fprintf(&b, "  latency_denominator=%s\n", m.LatencyBasis)
		fmt.Fprintf(&b, "  interactive p50/p95/p99=%.2f/%.2f/%.2f ms; audit p95/p99=%.2f/%.2f ms\n",
			m.InteractiveLatency.P50MS, m.InteractiveLatency.P95MS, m.InteractiveLatency.P99MS,
			m.AuditLatency.P95MS, m.AuditLatency.P99MS)
		if m.AuditIntegrity != nil {
			ai := m.AuditIntegrity
			fmt.Fprintf(&b, "  audit sent=%d accepted=%d unique=%d duplicates=%d rejected=%d events/s=%.2f export_verified=%v files=%d\n",
				ai.SentEvents, ai.ReceiptAccepted, ai.SentUnique,
				ai.ReceiptDuplicates, ai.ReceiptRejected, m.AuditEventsPerSec,
				ai.ExportVerified, ai.ExportFiles)
			fmt.Fprintf(&b, "  audit_measurement scheduled=%d/%d never_sent=%d/%d sent=%d/%d accepted=%d dup=%d rejected=%d errors=%d unaccepted=%d exported=%d\n",
				ai.Measurement.ScheduledBatches, ai.Measurement.ScheduledEvents, ai.Measurement.NeverSentBatches, ai.Measurement.NeverSentEvents,
				ai.Measurement.SentBatches, ai.Measurement.SentEvents, ai.Measurement.ReceiptAccepted,
				ai.Measurement.ReceiptDuplicates, ai.Measurement.ReceiptRejected, ai.Measurement.ReceiptErrors,
				ai.Measurement.SentUnacceptedEvents, ai.MeasurementExported)
			fmt.Fprintf(&b, "  audit_warmup scheduled=%d/%d never_sent=%d/%d sent=%d/%d accepted=%d dup=%d rejected=%d errors=%d unaccepted=%d\n",
				ai.Warmup.ScheduledBatches, ai.Warmup.ScheduledEvents, ai.Warmup.NeverSentBatches, ai.Warmup.NeverSentEvents,
				ai.Warmup.SentBatches, ai.Warmup.SentEvents, ai.Warmup.ReceiptAccepted,
				ai.Warmup.ReceiptDuplicates, ai.Warmup.ReceiptRejected, ai.Warmup.ReceiptErrors, ai.Warmup.SentUnacceptedEvents)
			fmt.Fprintf(&b, "  audit_post_window scheduled=%d/%d never_sent=%d/%d sent=%d/%d accepted=%d dup=%d rejected=%d errors=%d unaccepted=%d\n",
				ai.PostWindow.ScheduledBatches, ai.PostWindow.ScheduledEvents, ai.PostWindow.NeverSentBatches, ai.PostWindow.NeverSentEvents,
				ai.PostWindow.SentBatches, ai.PostWindow.SentEvents, ai.PostWindow.ReceiptAccepted,
				ai.PostWindow.ReceiptDuplicates, ai.PostWindow.ReceiptRejected, ai.PostWindow.ReceiptErrors, ai.PostWindow.SentUnacceptedEvents)
		}
		for _, flow := range m.Flow {
			if flow.Offered == 0 && flow.Scheduled == 0 && flow.Completed == 0 {
				continue
			}
			fmt.Fprintf(&b, "  flow %s [%s] offered=%d scheduled=%d unscheduled=%d sent=%d completed=%d legal=%d failed=%d timeout=%d dispatch_timeout=%d dropped=%d lag_max=%.2fms\n",
				flow.Endpoint, flow.Phase, flow.Offered, flow.Scheduled, flow.Unscheduled, flow.Sent, flow.Completed,
				flow.Legal, flow.Failed, flow.Timeout, flow.DispatchTimeout, flow.Dropped, flow.DispatchLagMaxMS)
		}
		for _, ec := range m.ErrorCounts {
			fmt.Fprintf(&b, "  error_count %s [%s] %s=%d\n", ec.Endpoint, ec.Phase, ec.ErrorClass, ec.Count)
		}
		if m.ETag != nil {
			fmt.Fprintf(&b, "  etag 304=%d/%d 200=%d/%d violations=%d\n",
				m.ETag.Got304, m.ETag.Expected304, m.ETag.Got200, m.ETag.Expected200, len(m.ETag.Violations))
		}
		if m.ETagChange != nil {
			fmt.Fprintf(&b, "  etag change old=%s new=%s first200=%v next304=%v error=%q\n",
				m.ETagChange.OldETag, m.ETagChange.NewETag, m.ETagChange.First200OK, m.ETagChange.Next304OK, m.ETagChange.Error)
		}
		if m.Resources != nil {
			fmt.Fprintf(&b, "  resources passed=%v\n", m.Resources.Passed)
			if m.Resources.Window != nil {
				fmt.Fprintf(&b, "    scope=%s measure_started=%s measure_ended=%s min_cpu_window=%.1fs\n",
					m.Resources.Window.BudgetScope, m.Resources.Window.MeasureStartedAt.Format(time.RFC3339Nano),
					m.Resources.Window.MeasureEndedAt.Format(time.RFC3339Nano), m.Resources.Window.MinCPUWindowSeconds)
			}
			if len(m.Resources.Anomalies) > 0 {
				fmt.Fprintf(&b, "    sampling_anomalies=%v\n", m.Resources.Anomalies)
			}
			for _, c := range m.Resources.Components {
				fmt.Fprintf(&b, "    %s measure_rss=%dB/%dB full_round_peak_rss=%dB cumulative_memory_peak=%dB measure_cpu=%.2f raw_cpu=%.2f(+/-%.3f)/%.2f cores samples=%d/%d oom=%v restarted=%v\n",
					c.Name, c.PeakRSSBytes, c.MaxRSSBytes, c.FullRoundPeakRSSBytes, c.CumulativeMemoryPeakBytes, c.PeakCPUCores, c.RawPeakCPUCores, c.RawPeakCPUToleranceCores, c.MaxCPUCores, c.MeasurementSamples, c.Samples, c.OOM, c.Restarted)
				for _, phase := range []string{ResourcePhaseWarmup, ResourcePhasePostWindow, ResourcePhaseExport, ResourcePhaseCleanup} {
					if p, ok := c.Phases[phase]; ok && p.Samples > 0 {
						fmt.Fprintf(&b, "      %s samples=%d rss=%dB cpu=%.2f raw_cpu=%.2f cores\n", phase, p.Samples, p.PeakRSSBytes, p.PeakCPUCores, p.RawPeakCPUCores)
					}
				}
			}
			if m.Resources.Storage != nil {
				st := m.Resources.Storage
				fmt.Fprintf(&b, "    storage postgres=%dB/%dB temp=%dB/%dB total=%dB/%dB free=%dB\n",
					st.PostgresDataBytes, st.PostgresDataMax, st.TempBytes, st.TempMax, st.TotalPeakBytes, st.TotalMax, st.FreeBytes)
			}
		}
		if m.Cleanup != nil {
			fmt.Fprintf(&b, "  cleanup passed=%v vacuum=%v checkpoint=%v local_stage_removed=%v db_before=%d db_after=%d\n",
				m.Cleanup.Passed, m.Cleanup.Vacuumed, m.Cleanup.Checkpointed, m.Cleanup.LocalStageRemoved,
				m.Cleanup.DBBytesBefore, m.Cleanup.DBBytesAfter)
		}
		if rr.Artifacts.ArchiveManifest != "" {
			fmt.Fprintf(&b, "  archive manifest=%s logs=%d\n", rr.Artifacts.ArchiveManifest, len(rr.Artifacts.LogFiles))
		}
		for _, f := range rr.Findings {
			fmt.Fprintf(&b, "  FINDING %s: %s\n", f.Code, f.Message)
		}
		for _, sample := range m.Failures {
			fmt.Fprintf(&b, "  failure sample %s [%s] status=%d error=%s\n", sample.Endpoint, sample.Phase, sample.Status, sample.Error)
		}
	}
	if report.Cleanup != nil {
		fmt.Fprintf(&b, "\nrunner cleanup: container_removed=%v workdir_removed=%v leftover_processes=%d free=%d errors=%v\n",
			report.Cleanup.PostgresContainerRemoved, report.Cleanup.WorkdirRemoved, report.Cleanup.LeftoverProcesses, report.Cleanup.FreeBytesAtEnd, report.Cleanup.Errors)
	}
	return b.String()
}

func passLabel(passed bool) string {
	if passed {
		return "PASS"
	}
	return "FAIL"
}
