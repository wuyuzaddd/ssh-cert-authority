package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifyEmptyExportDirectory(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-action", "verify", "-dir", t.TempDir()}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verified 0 audit records") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestUnknownActionFails(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-action", "delete-everything"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown -action") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// T68: `-worm-retention 0` must disable WORM file deletion, matching the
// ca-service `> 0` guard. Passing 0 to time.Add would otherwise compute the
// cutoff as "now" and delete every immutable file.
func TestPurgeWORMRetentionZeroDisablesPurge(t *testing.T) {
	for _, retention := range []time.Duration{0, -time.Hour} {
		dir := t.TempDir()
		oldPath := filepath.Join(dir, "audit-v1-ca-1.jsonl")
		if err := os.WriteFile(oldPath, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().UTC().Add(-10 * 365 * 24 * time.Hour)
		if err := os.Chtimes(oldPath, old, old); err != nil {
			t.Fatal(err)
		}

		var stdout bytes.Buffer
		removed, err := purgeWORM(dir, time.Now().UTC(), retention, &stdout)
		if err != nil {
			t.Fatalf("purgeWORM(%s): %v", retention, err)
		}
		if removed != 0 {
			t.Fatalf("purgeWORM(%s) removed %d files, want 0", retention, removed)
		}
		if _, err := os.Stat(oldPath); err != nil {
			t.Fatalf("purgeWORM(%s) deleted the WORM file: %v", retention, err)
		}
		if !strings.Contains(stdout.String(), "WORM purge disabled") {
			t.Fatalf("purgeWORM(%s) stdout = %q, want an explicit disabled message",
				retention, stdout.String())
		}
	}
}
