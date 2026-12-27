package loadtest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestArchiveRoundLogsSlicesPerRound(t *testing.T) {
	work := t.TempDir()
	logPath := filepath.Join(work, "ca.log")
	if err := os.WriteFile(logPath, []byte("round1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	evidence := t.TempDir()
	offsets := map[string]int64{}
	logsRel, archived, err := archiveRoundLogs(evidence, 1, []string{logPath}, offsets)
	if err != nil {
		t.Fatal(err)
	}
	if logsRel != filepath.Join("round-1", "logs") || len(archived) != 1 {
		t.Fatalf("round 1 archive = %q %+v", logsRel, archived)
	}
	if archived[0].Bytes != int64(len("round1\n")) || archived[0].Name != filepath.Join("logs", "ca.log") {
		t.Fatalf("round 1 archived file = %+v", archived[0])
	}
	wantHash := sha256.Sum256([]byte("round1\n"))
	if archived[0].SHA256 != hex.EncodeToString(wantHash[:]) {
		t.Fatalf("round 1 hash = %s", archived[0].SHA256)
	}
	round1, err := os.ReadFile(filepath.Join(evidence, "round-1", "logs", "ca.log"))
	if err != nil || string(round1) != "round1\n" {
		t.Fatalf("round 1 archived content = %q, %v", round1, err)
	}

	file, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("round2\n"); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	logsRel, archived, err = archiveRoundLogs(evidence, 2, []string{logPath}, offsets)
	if err != nil {
		t.Fatal(err)
	}
	if logsRel != filepath.Join("round-2", "logs") || len(archived) != 1 || archived[0].Bytes != int64(len("round2\n")) {
		t.Fatalf("round 2 archive = %q %+v", logsRel, archived)
	}
	round2, err := os.ReadFile(filepath.Join(evidence, "round-2", "logs", "ca.log"))
	if err != nil || string(round2) != "round2\n" {
		t.Fatalf("round 2 archived content = %q, %v", round2, err)
	}
	if offsets[logPath] != int64(len("round1\nround2\n")) {
		t.Fatalf("log offset = %d", offsets[logPath])
	}
}

func TestRoundStageCleanupAndDeterministicArchiveManifest(t *testing.T) {
	work := t.TempDir()
	stage, err := createRoundStage(work, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "transient"), []byte("temp"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed := false
	if err := removeRoundStage(stage, &removed); err != nil || !removed {
		t.Fatalf("removeRoundStage = %v, removed=%v", err, removed)
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatalf("stage still exists after cleanup: %v", err)
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("work directory not clean after stage removal: %v", entries)
	}

	evidence := t.TempDir()
	logPath := filepath.Join(work, "ca.log")
	if err := os.WriteFile(logPath, []byte("log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	offsets := map[string]int64{}
	logsRel, logs, err := archiveRoundLogs(evidence, 1, []string{logPath}, offsets)
	if err != nil {
		t.Fatal(err)
	}
	wormDir := filepath.Join(evidence, "round-1", "worm")
	if err := os.MkdirAll(wormDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wormDir, "manifest.jsonl"), []byte("{\"file_name\":\"x\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rr := &RoundReport{Round: 1, StartedAt: time.Unix(1, 0).UTC(), EndedAt: time.Unix(2, 0).UTC(), Passed: true,
		Artifacts: Artifacts{RoundReport: filepath.Join("round-1", "report.json"), LogsDirectory: logsRel,
			LogFiles: logs, ArchiveManifest: filepath.Join("round-1", "archive.json")},
		Metrics: &RoundMetrics{Cleanup: &CleanupResult{LocalStageRemoved: true, RowsRemoved: 12}}}
	if _, err := WriteRoundReport(evidence, 1, rr); err != nil {
		t.Fatal(err)
	}
	if err := WriteRoundArchive(evidence, 1, rr); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(filepath.Join(evidence, "round-1", "archive.json"))
	if err != nil {
		t.Fatal(err)
	}
	var archive RoundArchive
	if err := json.Unmarshal(first, &archive); err != nil {
		t.Fatal(err)
	}
	if archive.Round != 1 || !archive.LocalStageRemoved || archive.TransientRowsRemoved != 12 {
		t.Fatalf("archive = %+v", archive)
	}
	if archive.WormFileCount != 1 || archive.WormManifestSHA256 == "" || archive.ReportSHA256 == "" {
		t.Fatalf("archive hashes/counts = %+v", archive)
	}
	if len(archive.Logs) != 1 || archive.Logs[0].Bytes != int64(len("log line\n")) {
		t.Fatalf("archive logs = %+v", archive.Logs)
	}
	if err := WriteRoundArchive(evidence, 1, rr); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(filepath.Join(evidence, "round-1", "archive.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("archive manifest is not deterministic:\n%s\n%s", first, second)
	}
	if !strings.Contains(string(first), "report_sha256") {
		t.Fatalf("archive manifest missing report hash: %s", first)
	}
}
