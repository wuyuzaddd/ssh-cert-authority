package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// TestRunVerifiesPerBatchExportFile covers the T61 format: a non-genesis file
// requires the explicit persisted -start-seq/-start-hash anchor.
func TestRunVerifiesPerBatchExportFile(t *testing.T) {
	path, header := t61WriteExportFile(t, 2)
	anchor := []string{"-start-seq", "5", "-start-hash", header.PrevRecordHash}

	var stdout, stderr bytes.Buffer
	if code := run(append([]string{"-input", path}, anchor...), &stdout, &stderr); code != 0 {
		t.Fatalf("verify exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verified 2 audit records in format_version=1 file") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), header.HeadHash) {
		t.Fatalf("stdout = %q, want head hash %s", stdout.String(), header.HeadHash)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(append(append([]string{"-input", path}, anchor...),
		"-expect-head-seq", "6", "-expect-head-hash", header.HeadHash), &stdout, &stderr); code != 0 {
		t.Fatalf("matching head exit=%d stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(append(append([]string{"-input", path}, anchor...),
		"-expect-head-seq", "3", "-expect-head-hash", strings.Repeat("0", 64)), &stdout, &stderr); code != 1 {
		t.Fatalf("mismatched head exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "CHAIN_HEAD") {
		t.Fatalf("stderr = %q, want head break", stderr.String())
	}
}

// TestRunVerifiesGenesisPerBatchExportFileWithoutExplicitAnchor proves the
// implicit {1, genesis} anchor accepts a first file without extra flags.
func TestRunVerifiesGenesisPerBatchExportFileWithoutExplicitAnchor(t *testing.T) {
	path, header := t61WriteExportFileFrom(t, 2, 1, audit.GenesisHash)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("genesis verify exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), header.HeadHash) {
		t.Fatalf("stdout = %q, want head hash %s", stdout.String(), header.HeadHash)
	}
}

// TestRunRejectsTamperedPerBatchExportFile proves a modified event line is
// reported as a chain break rather than accepted.
func TestRunRejectsTamperedPerBatchExportFile(t *testing.T) {
	path, _ := t61WriteExportFile(t, 2)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(body), `"TTL_Seconds":300`, `"TTL_Seconds":301`, 1)
	if tampered == string(body) {
		t.Fatal("fixture payload was not found")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", path,
		"-start-seq", "5", "-start-hash", strings.Repeat("b", 64)}, &stdout, &stderr); code != 1 {
		t.Fatalf("tampered verify exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "RECORD_HASH") {
		t.Fatalf("stderr = %q, want a record hash break", stderr.String())
	}
}

// t61WriteExportFile writes a self-consistent non-genesis export file with
// count events. Its header anchor is untrusted and only verifiable when the
// caller supplies the matching explicit -start-seq/-start-hash flags.
func t61WriteExportFile(t *testing.T, count int) (string, audit.ExportHeader) {
	t.Helper()
	return t61WriteExportFileFrom(t, count, 5, strings.Repeat("b", 64))
}

func t61WriteExportFileFrom(t *testing.T, count int, startSeq int64, prev string) (string, audit.ExportHeader) {
	t.Helper()
	header := audit.ExportHeader{
		FormatVersion:  audit.ExportFormatVersion,
		RecordType:     audit.ExportRecordTypeAnchorHeader,
		Source:         audit.ExportSourceCA,
		StartSeq:       startSeq,
		EndSeq:         startSeq + int64(count) - 1,
		PrevRecordHash: prev,
		EventCount:     count,
	}
	var builder strings.Builder
	var records []audit.ExportRecord
	for i := 0; i < count; i++ {
		event := audit.Event{
			EventID:       []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}[i],
			SchemaVersion: audit.SchemaVersion,
			RequestID:     "33333333-3333-4333-8333-333333333333",
			EventType:     audit.EventTypeRequestReceived,
			EventTime:     time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC),
			RecordedAt:    time.Date(2026, 12, 12, 9, 30, 1, 0, time.UTC),
			Payload: []byte(`{"Subject_UUID":"44444444-4444-4444-8444-444444444444",` +
				`"Subject_Account":"alice@example.com","Subject_Type":"HUMAN",` +
				`"ConnectionMode":"DIRECT","Initiator_UUID":"c0000000-0000-4000-8000-000000000001",` +
				`"Initiator_Hostname":"cli-alice","Initiator_IP":"10.0.0.10",` +
				`"Target_UUID":"80000000-0000-4000-8000-000000000001",` +
				`"Target_Hostname":"prod-db","Target_IP":"10.0.0.20",` +
				`"App_Context":"ssh","App_Context_Source":"DECLARED",` +
				`"Principals":["alice"],"TTL_Seconds":300,"Request_Origin":"CLI"}`),
			ChainSeq: startSeq + int64(i),
		}
		projected, err := audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := audit.RecordHash(projected, prev)
		if err != nil {
			t.Fatal(err)
		}
		event.PrevRecordHash = prev
		event.RecordHash = hash
		projected, err = audit.ProjectEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, audit.ExportRecord{
			RecordType:     audit.ExportRecordTypeEvent,
			Event:          projected,
			ChainSeq:       event.ChainSeq,
			PrevRecordHash: prev,
			RecordHash:     hash,
		})
		prev = hash
	}
	header.HeadHash = prev
	line, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	builder.Write(line)
	for _, record := range records {
		line, err := audit.EncodeExportRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		builder.Write(line)
	}
	path := filepath.Join(t.TempDir(), fmt.Sprintf("audit-v1-ca-%012d.jsonl", startSeq))
	if err := os.WriteFile(path, []byte(builder.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(builder.String(), string(raw)) {
		t.Fatal("encoded header line does not round-trip")
	}
	return path, header
}
