package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

func TestRunVerifiesJSONLChainAndReportsBreak(t *testing.T) {
	envelopes := t57CLIEnvelopes(t, 2)
	path := t57WriteJSONL(t, envelopes, "audit.jsonl")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("verify exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verified 2 audit records") {
		t.Fatalf("stdout = %q", stdout.String())
	}

	tampered := append([]audit.Envelope(nil), envelopes...)
	tampered[0].Event = json.RawMessage(`{"EventID":"11111111-1111-4111-8111-111111111111","EventType":"REQUEST_RECEIVED"}`)
	path = t57WriteJSONL(t, tampered, "tampered.jsonl")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-input", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("tampered verify exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "RECORD_HASH") {
		t.Fatalf("stderr = %q, want record hash break", stderr.String())
	}
}

func TestRunChecksExpectedHead(t *testing.T) {
	envelopes := t57CLIEnvelopes(t, 1)
	path := t57WriteJSONL(t, envelopes, "audit.jsonl")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", path,
		"-expect-head-seq", "1",
		"-expect-head-hash", envelopes[0].RecordHash}, &stdout, &stderr); code != 0 {
		t.Fatalf("matching head exit=%d stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-input", path,
		"-expect-head-seq", "2",
		"-expect-head-hash", strings.Repeat("0", 64)}, &stdout, &stderr); code != 1 {
		t.Fatalf("mismatched head exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "CHAIN_HEAD") {
		t.Fatalf("stderr = %q, want head break", stderr.String())
	}
}

// TestRunVerifiesPurgedStreamFromAnchor covers the offline verifier after the
// first records were purged: the JSONL stream starts at seq 3 and only verifies
// when the operator supplies the persisted audit_chain.start_seq/start_hash.
func TestRunVerifiesPurgedStreamFromAnchor(t *testing.T) {
	all := t57CLIEnvelopes(t, 2)
	path := t57WriteJSONL(t, all[1:], "purged.jsonl")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("genesis verify of purged stream exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "CHAIN_SEQUENCE") {
		t.Fatalf("stderr = %q, want sequence break", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-input", path,
		"-start-seq", "2",
		"-start-hash", all[0].RecordHash}, &stdout, &stderr); code != 0 {
		t.Fatalf("anchored verify exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "head_seq=2") {
		t.Fatalf("stdout = %q, want head_seq=2", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-input", path,
		"-start-seq", "2",
		"-start-hash", strings.Repeat("a", 64)}, &stdout, &stderr); code != 1 {
		t.Fatalf("tampered anchor exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "PREV_RECORD_HASH") {
		t.Fatalf("stderr = %q, want prev hash break", stderr.String())
	}
}

func t57WriteJSONL(t *testing.T, envelopes []audit.Envelope, name string) string {
	t.Helper()
	lines := make([]string, 0, len(envelopes))
	for _, envelope := range envelopes {
		raw, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func t57CLIEnvelopes(t *testing.T, count int) []audit.Envelope {
	t.Helper()
	prev := audit.GenesisHash
	out := make([]audit.Envelope, 0, count)
	for i := 0; i < count; i++ {
		event := audit.Event{
			EventID:       []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}[i],
			SchemaVersion: audit.SchemaVersion,
			RequestID:     "33333333-3333-4333-8333-333333333333",
			EventType:     audit.EventTypeRequestReceived,
			EventTime:     time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC),
			RecordedAt:    time.Date(2026, 12, 12, 9, 30, 1, 0, time.UTC),
			Payload:       []byte(`{"Subject_UUID":"44444444-4444-4444-8444-444444444444"}`),
			ChainSeq:      int64(i + 1),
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
		out = append(out, audit.Envelope{
			Event:          projected,
			ChainSeq:       event.ChainSeq,
			PrevRecordHash: prev,
			RecordHash:     hash,
		})
		prev = hash
	}
	return out
}
