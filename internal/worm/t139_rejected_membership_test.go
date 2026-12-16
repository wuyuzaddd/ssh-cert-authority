package worm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// t139RewriteRejectedHeader rewrites the first header line of a batch file with
// the supplied rejected_event_ids, keeping the record lines untouched.
func t139RewriteRejectedHeader(t *testing.T, dir, name, sourcePath string, rejected []string) string {
	t.Helper()
	body, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) < 2 {
		t.Fatal("expected header and at least one record")
	}
	var header audit.ExportHeader
	if err := json.Unmarshal([]byte(lines[0]), &header); err != nil {
		t.Fatal(err)
	}
	header.RejectedEventIDs = rejected
	encoded, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	lines[0] = strings.TrimSuffix(string(encoded), "\n")
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestT139RejectedEventIDsCompleteSignedBatchMembership(t *testing.T) {
	private, publicPEM := t62Key(t)
	lookup := NewDeviceKeyring(map[string][]string{t62Device1: {publicPEM}}).LookupFunc()
	event0 := t62Event(0, 300)
	event1 := t62Event(1, 301)
	signed := t62Batch(t, private, t62Device1, "b0000000-0000-4000-8000-000000000139", []map[string]any{
		event0, event1,
	})

	dir := t.TempDir()
	_, base := t62WriteBatchFile(t, dir, "base.jsonl", signed, []map[string]any{event0}, 1, audit.GenesisHash)
	path := t139RewriteRejectedHeader(t, dir, "mixed.jsonl", base, []string{event1["EventID"].(string)})
	if err := t62Verify(t, path, lookup); err != nil {
		t.Fatalf("valid accepted+rejected signed membership rejected: %v", err)
	}

	notInBatch := t139RewriteRejectedHeader(t, dir, "not-in-batch.jsonl", base, []string{"e0000000-0000-4000-8000-000000009999"})
	if err := t62Verify(t, notInBatch, lookup); err == nil || !strings.Contains(err.Error(), "not part of signed batch") {
		t.Fatalf("rejected id outside signed batch verify = %v, want membership rejection", err)
	}

	duplicate := t139RewriteRejectedHeader(t, dir, "duplicate.jsonl", base, []string{
		event1["EventID"].(string), event1["EventID"].(string),
	})
	if err := t62Verify(t, duplicate, lookup); err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("duplicate rejected ids verify = %v, want duplicate rejection", err)
	}

	accepted := t139RewriteRejectedHeader(t, dir, "accepted.jsonl", base, []string{event0["EventID"].(string)})
	if err := t62Verify(t, accepted, lookup); err == nil {
		t.Fatal("marking an exported event rejected passed membership verification")
	}
}
