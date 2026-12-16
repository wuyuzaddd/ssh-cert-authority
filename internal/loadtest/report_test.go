package loadtest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
	if err := FinalizeReport(dir, RunnerCleanup{PostgresContainerRemoved: true, WorkdirRemoved: true, FreeBytesAtEnd: 123}); err != nil {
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
