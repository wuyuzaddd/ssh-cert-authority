package loadtest

import (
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
	host := HostInfo{CPUCores: 4, MemoryMB: 16384, SwapMB: 2048, OS: "linux", Arch: "amd64", CI: true, RunnerName: "runner-1"}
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
	if got.Environment.MeetsReference || len(got.Environment.HardwareDeviations) != 3 {
		t.Fatalf("environment deviations not in report: %+v", got.Environment)
	}
	if got.Host.SwapMB != 2048 || !got.Host.CI || got.Host.RunnerName != "runner-1" {
		t.Fatalf("host runner fields not in report: %+v", got.Host)
	}
	summary := FormatSummary(&got)
	if !strings.Contains(summary, "deviations=") || !strings.Contains(summary, "cpu_cores=4") {
		t.Fatalf("summary missing environment deviations: %s", summary)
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
	if err := FinalizeReport(dir, RunnerCleanup{PostgresContainerRemoved: true, WorkdirRemoved: true, FreeBytesAtEnd: 123, Notes: []string{"explicit evidence directory /tmp/example is not on the tuned local volume /data"}}); err != nil {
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
	if len(got.Notes) != 1 || !strings.Contains(got.Notes[0], "tuned local volume") {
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
