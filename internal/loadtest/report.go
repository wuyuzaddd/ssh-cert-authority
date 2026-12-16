package loadtest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ReportSchemaVersion = "1.0"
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

// Artifacts lists the per-round evidence paths relative to the evidence dir.
type Artifacts struct {
	WormDirectory string `json:"worm_directory,omitempty"`
	RoundReport   string `json:"round_report,omitempty"`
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
	EvidenceDegraded         string    `json:"evidence_degraded,omitempty"`
	Errors                   []string  `json:"errors,omitempty"`
}

// Report is the aggregate machine-readable evidence.
type Report struct {
	SchemaVersion    string         `json:"schema_version"`
	Ticket           string         `json:"ticket"`
	GeneratedAt      time.Time      `json:"generated_at"`
	GitCommit        string         `json:"git_commit"`
	ContractTag      string         `json:"contract_tag"`
	BaselineDocument string         `json:"baseline_document"`
	BaselineContract string         `json:"baseline_contract"`
	Tool             string         `json:"tool"`
	Host             HostInfo       `json:"host"`
	Profile          ProfileSummary `json:"profile"`
	RoundsRequested  int            `json:"rounds_requested"`
	EvidenceDir      string         `json:"evidence_dir"`
	Passed           bool           `json:"passed"`
	Findings         []Finding      `json:"findings,omitempty"`
	Rounds           []*RoundReport `json:"rounds"`
	Cleanup          *RunnerCleanup `json:"runner_cleanup,omitempty"`
	Notes            []string       `json:"notes,omitempty"`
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
	report.Cleanup = &cleanup
	return WriteAggregateReport(evidenceDir, &report)
}

// FormatSummary renders a concise human-readable report body.
func FormatSummary(report *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "T154 load harness report (profile=%s rounds=%d)\n", report.Profile.Name, len(report.Rounds))
	fmt.Fprintf(&b, "commit=%s contract=%s baseline=%s\n", report.GitCommit, report.ContractTag, report.BaselineDocument)
	fmt.Fprintf(&b, "host=%d vCPU %d MiB %s/%s\n", report.Host.CPUCores, report.Host.MemoryMB, report.Host.OS, report.Host.Arch)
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
		fmt.Fprintf(&b, "  requests=%d legal=%d failed=%d 5xx=%d success=%.6f throughput=%.2f req/s\n",
			m.TotalRequests, m.LegalRequests, m.FailedRequests, m.Unexpected5xx, m.SuccessRate, m.HTTPThroughput)
		fmt.Fprintf(&b, "  interactive p50/p95/p99=%.2f/%.2f/%.2f ms; audit p95/p99=%.2f/%.2f ms\n",
			m.InteractiveLatency.P50MS, m.InteractiveLatency.P95MS, m.InteractiveLatency.P99MS,
			m.AuditLatency.P95MS, m.AuditLatency.P99MS)
		if m.AuditIntegrity != nil {
			fmt.Fprintf(&b, "  audit sent=%d accepted=%d unique=%d duplicates=%d rejected=%d events/s=%.2f export_verified=%v files=%d\n",
				m.AuditIntegrity.SentEvents, m.AuditIntegrity.ReceiptAccepted, m.AuditIntegrity.SentUnique,
				m.AuditIntegrity.ReceiptDuplicates, m.AuditIntegrity.ReceiptRejected, m.AuditEventsPerSec,
				m.AuditIntegrity.ExportVerified, m.AuditIntegrity.ExportFiles)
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
			for _, c := range m.Resources.Components {
				fmt.Fprintf(&b, "    %s rss=%dB/%dB cpu=%.2f/%.2f cores oom=%v restarted=%v\n",
					c.Name, c.PeakRSSBytes, c.MaxRSSBytes, c.PeakCPUCores, c.MaxCPUCores, c.OOM, c.Restarted)
			}
			if m.Resources.Storage != nil {
				st := m.Resources.Storage
				fmt.Fprintf(&b, "    storage postgres=%dB/%dB temp=%dB/%dB total=%dB/%dB free=%dB\n",
					st.PostgresDataBytes, st.PostgresDataMax, st.TempBytes, st.TempMax, st.TotalPeakBytes, st.TotalMax, st.FreeBytes)
			}
		}
		if m.Cleanup != nil {
			fmt.Fprintf(&b, "  cleanup passed=%v vacuum=%v db_before=%d db_after=%d\n",
				m.Cleanup.Passed, m.Cleanup.Vacuumed, m.Cleanup.DBBytesBefore, m.Cleanup.DBBytesAfter)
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
