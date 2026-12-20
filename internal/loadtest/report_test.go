package loadtest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReportIncludesEnvironmentDeviations(t *testing.T) {
	dir := t.TempDir()
	profile, _ := ProfileSpec("ci")
	host := HostInfo{CPUCores: 4, MemoryMB: 8192, SwapMB: 2048, OS: "linux", Arch: "amd64", CI: true, RunnerName: "runner-1"}
	report := &Report{SchemaVersion: ReportSchemaVersion, Ticket: TicketID, GeneratedAt: time.Now().UTC(),
		Host: host, Environment: AssessEnvironment(host), Profile: ProfileSummaryFrom(profile), Passed: true}
	if err := WriteAggregateReport(dir, report); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got Report
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Environment.ReferenceCPUCores != 16 || got.Environment.ReferenceMemoryMB != 16384 {
		t.Fatalf("reference environment not contract-v1.5.3: %+v", got.Environment)
	}
	if got.Environment.MeetsReference || len(got.Environment.HardwareDeviations) != 3 {
		t.Fatalf("environment deviations not in report: %+v", got.Environment)
	}
	if got.Host.SwapMB != 2048 || !got.Host.CI || got.Host.RunnerName != "runner-1" {
		t.Fatalf("host runner fields not in report: %+v", got.Host)
	}
	summary := FormatSummary(&got)
	if !strings.Contains(summary, "deviations=") || !strings.Contains(summary, "cpu_cores=4") ||
		!strings.Contains(summary, "reference=16 vCPU/16384 MiB") {
		t.Fatalf("summary missing environment deviations: %s", summary)
	}
}

func TestStorageEnvironmentMetadataIsAdditiveAndMalformedFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if env, err := loadStorageEnvironment(dir); err != nil || env != nil {
		t.Fatalf("absent metadata = %+v, %v; want nil, nil", env, err)
	}
	metadata := StorageEnvironment{
		SchemaVersion: 1, Mode: "local", Validated: true,
		ReferenceRoot:    StoragePathEnvironment{Path: "/home/wyz/trial", Filesystem: "ext2/ext3", Device: 1, FreeBytes: 100, FreeBytesValid: true, Explicit: true},
		LocalRoot:        StoragePathEnvironment{Path: "/home/wyz/trial", Filesystem: "ext2/ext3", Device: 1, FreeBytes: 100, FreeBytesValid: true, Explicit: true},
		WorkDir:          StoragePathEnvironment{Path: "/home/wyz/trial/work2", Filesystem: "ext2/ext3", Device: 1, FreeBytes: 100, FreeBytesValid: true},
		EvidenceDir:      StoragePathEnvironment{Path: "/data/sshca-loadtest/evidence/x", Filesystem: "zfs", Device: 2, FreeBytes: 90, FreeBytesValid: true, Explicit: true, OffReference: true},
		FreeBytesAtStart: 100,
		OffReference:     true,
		Notes:            []string{"explicit evidence directory /data/sshca-loadtest/evidence/x is off-reference"},
		IOProbe: &LocalIOProbe{
			Target:           "/home/wyz/trial/work2",
			Fsync4K:          FsyncIOProbe{Samples: 20, P50MS: 0.6, P95MS: 1.2, MaxMS: 2.0},
			Sequential:       SequentialIOProbe{Bytes: 64 << 20, TotalSeconds: 0.1, MiBPerSecond: 640},
			ProbeFileRemoved: true,
		},
	}
	// Keep the direct JSON metadata separate so we also test field decoding.
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "storage-environment.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := loadStorageEnvironment(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Mode != "local" || !got.Validated || got.WorkDir.Filesystem != "ext2/ext3" ||
		got.EvidenceDir.Filesystem != "zfs" || !got.OffReference || got.IOProbe == nil || !got.IOProbe.ProbeFileRemoved {
		t.Fatalf("loaded storage environment = %+v", got)
	}
	profile, _ := ProfileSpec("stage2-50k")
	report := &Report{SchemaVersion: ReportSchemaVersion, Ticket: TicketID, GeneratedAt: time.Now().UTC(),
		Profile: ProfileSummaryFrom(profile), Passed: true, StorageEnvironment: got}
	reportDir := t.TempDir()
	if err := WriteAggregateReport(reportDir, report); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(filepath.Join(reportDir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), `"storage_environment"`) || !strings.Contains(string(written), `"io_probe"`) {
		t.Fatalf("report.json missing storage_environment: %s", written)
	}
	summary := FormatSummary(report)
	for _, want := range []string{"storage_environment:", "io_probe fsync4k_p50_ms=0.6000", "sequential_mib_s=640.000", "evidence_fs=zfs", "off_reference=true"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}
	// Malformed metadata fails closed (invalid JSON and missing required fields).
	for name, body := range map[string]string{
		"invalid-json":     `{"mode":`,
		"wrong-mode":       `{"mode":"bogus","workdir":{"path":"/x"},"evidence_dir":{"path":"/y"}}`,
		"missing-workdir":  `{"mode":"local","evidence_dir":{"path":"/y"}}`,
		"missing-evidence": `{"mode":"local","workdir":{"path":"/x"}}`,
	} {
		badDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(badDir, "storage-environment.json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if env, err := loadStorageEnvironment(badDir); err == nil || env != nil {
			t.Fatalf("%s metadata did not fail closed: env=%+v err=%v", name, env, err)
		}
	}
	// Run fails closed before touching the database when metadata is malformed.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "storage-environment.json"), []byte(`{not-json`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &RunConfig{ProfileName: "smoke", EvidenceDir: badDir, TokenSecret: []byte("x"),
		ServerCAPEM: []byte("x"), DeviceCACertPEM: []byte("x"), DeviceCAKeyPEM: []byte("x")}
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "malformed storage environment metadata") {
		t.Fatalf("Run malformed metadata error = %v", err)
	}
}

func TestWriteAndFinalizeReport(t *testing.T) {
	dir := t.TempDir()
	profile, _ := ProfileSpec("smoke")
	rr := &RoundReport{Round: 1, StartedAt: time.Now().UTC(), EndedAt: time.Now().UTC(),
		Metrics: &RoundMetrics{Passed: true, TotalRequests: 1, LegalRequests: 1, SuccessRate: 1}, Passed: true}
	rel, err := WriteRoundReport(dir, 1, rr)
	if err != nil {
		t.Fatal(err)
	}
	if rel != filepath.Join("round-1", "report.json") {
		t.Fatalf("round report path = %q", rel)
	}
	report := &Report{SchemaVersion: ReportSchemaVersion, Ticket: TicketID, GeneratedAt: time.Now().UTC(),
		Profile: ProfileSummaryFrom(profile), Passed: true, Rounds: []*RoundReport{rr}}
	if err := WriteAggregateReport(dir, report); err != nil {
		t.Fatal(err)
	}
	if err := FinalizeReport(dir, RunnerCleanup{PostgresContainerRemoved: true, WorkdirRemoved: true, FreeBytesAtEnd: 123, Notes: []string{"explicit evidence directory /data/sshca-loadtest/evidence/x (filesystem zfs, device 2) is on a different local filesystem than reference local root /home/wyz/trial; accepted as an allowed local path (off-reference local storage)"}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got Report
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Cleanup == nil || !got.Cleanup.PostgresContainerRemoved || !got.Cleanup.WorkdirRemoved {
		t.Fatalf("cleanup not merged: %+v", got.Cleanup)
	}
	if len(got.Notes) != 1 || !strings.Contains(got.Notes[0], "off-reference") {
		t.Fatalf("runner notes not merged: %+v", got.Notes)
	}
	summaryBytes, _ := os.ReadFile(filepath.Join(dir, "summary.txt"))
	if !strings.Contains(string(summaryBytes), "overall: PASS") {
		t.Fatalf("summary missing overall PASS: %s", summaryBytes)
	}
	// Cleanup errors flip overall pass to fail.
	if err := FinalizeReport(dir, RunnerCleanup{Errors: []string{"leftover process"}}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "report.json"))
	_ = json.Unmarshal(raw, &got)
	if got.Passed || len(got.Cleanup.Errors) != 1 {
		t.Fatalf("cleanup error did not fail report: %+v", got)
	}
}

func TestReportJSONIncludesFlowErrorsAuditPhasesAndResourceWindow(t *testing.T) {
	dir := t.TempDir()
	profile, _ := ProfileSpec("full")
	c := NewCollector(profile)
	c.RecordOffered(EndpointAudit, PhaseWarmup, 1)
	c.RecordScheduled(EndpointAudit, PhaseWarmup)
	c.RecordAuditScheduled(PhaseWarmup, 500)
	c.Record(Observation{Endpoint: EndpointAudit, Phase: PhaseWarmup, Duration: time.Second, Error: "context deadline exceeded"})
	c.RecordAudit(AuditObservation{ScheduledPhase: PhaseWarmup, Phase: PhaseWarmup, SentEvents: 500, ReceiptOK: false, Error: "context deadline exceeded", ErrorClass: ErrorClassTimeout})
	c.RecordOffered(EndpointCreate, PhaseMeasure, 1)
	c.RecordScheduled(EndpointCreate, PhaseMeasure)
	c.Record(Observation{Endpoint: EndpointCreate, Phase: PhaseMeasure, Status: 202, Duration: 10 * time.Millisecond, Legal: true})
	c.RecordAudit(AuditObservation{ScheduledPhase: PhaseMeasure, Phase: PhaseMeasure, Status: 202, SentEvents: 500, Accepted: 500, ReceiptOK: true})
	m := c.Metrics(10)
	m.AuditIntegrity.ExportVerified = true
	m.ETag = &ETagMetrics{Expected304: 1, Got304: 1, Expected200: 1, Got200: 1}
	m.ETagChange = &ETagChangeResult{Attempted: true, OldETag: `"a"`, NewETag: `"b"`, First200OK: true, Next304OK: true}
	m.Resources = &ResourceMetrics{
		Passed: true,
		Window: &ResourceWindow{BudgetScope: "measurement-window component budgets", MinCPUWindowSeconds: 1},
		Components: []ComponentResource{{
			Name: "harness", PeakRSSBytes: 100, MaxRSSBytes: 200, PeakCPUCores: 1, MaxCPUCores: 2, Samples: 4, MeasurementSamples: 2,
			Phases: map[string]PhaseResourceMetrics{
				ResourcePhaseWarmup:  {Samples: 1, PeakRSSBytes: 150, PeakCPUCores: 0.5},
				ResourcePhaseMeasure: {Samples: 2, PeakRSSBytes: 100, PeakCPUCores: 1},
				ResourcePhaseExport:  {Samples: 1, PeakRSSBytes: 150, PeakCPUCores: 1},
			},
		}},
	}
	m.Cleanup = &CleanupResult{Passed: true}
	rr := &RoundReport{Round: 1, StartedAt: time.Now().UTC(), EndedAt: time.Now().UTC(), Metrics: m, Passed: true}
	report := &Report{SchemaVersion: ReportSchemaVersion, Ticket: TicketID, GeneratedAt: time.Now().UTC(),
		BaselineContract: "contract-v1.5.3", Profile: ProfileSummaryFrom(profile), Passed: true, Rounds: []*RoundReport{rr}}
	if err := WriteAggregateReport(dir, report); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		SchemaVersion    string `json:"schema_version"`
		BaselineContract string `json:"baseline_contract"`
		Rounds           []struct {
			Metrics struct {
				RequestFlow    []FlowCounts `json:"request_flow"`
				ErrorCounts    []ErrorCount `json:"error_counts"`
				AuditIntegrity struct {
					Warmup      AuditPhaseAccounting `json:"warmup_accounting"`
					Measurement AuditPhaseAccounting `json:"measurement_accounting"`
				} `json:"audit_integrity"`
				Resources struct {
					Window *ResourceWindow `json:"window"`
				} `json:"resources"`
				LatencyBasis string `json:"latency_denominator"`
			} `json:"metrics"`
		} `json:"rounds"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != "1.1" {
		t.Fatalf("report schema_version = %q, want 1.1 (additive T160 report schema)", decoded.SchemaVersion)
	}
	if decoded.Rounds[0].Metrics.RequestFlow == nil || len(decoded.Rounds[0].Metrics.RequestFlow) == 0 {
		t.Fatalf("request_flow missing from report JSON: %s", raw)
	}
	if decoded.Rounds[0].Metrics.ErrorCounts == nil || len(decoded.Rounds[0].Metrics.ErrorCounts) == 0 {
		t.Fatalf("error_counts missing from report JSON: %s", raw)
	}
	if decoded.Rounds[0].Metrics.AuditIntegrity.Warmup.SentEvents != 500 || decoded.Rounds[0].Metrics.AuditIntegrity.Measurement.ReceiptAccepted != 500 {
		t.Fatalf("phase audit accounting missing: %s", raw)
	}
	if decoded.Rounds[0].Metrics.Resources.Window == nil || decoded.Rounds[0].Metrics.LatencyBasis == "" {
		t.Fatalf("resource window/latency basis missing: %s", raw)
	}
	summary := FormatSummary(report)
	for _, want := range []string{"flow ", "unscheduled=", "error_count ", "audit_measurement", "audit_warmup", "measure_rss=", "export_verify"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}
}
