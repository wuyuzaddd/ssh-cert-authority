package main

import (
	"bytes"
	"strings"
	"testing"
)

// T153: the offline verifier accepts an explicit purge anchor for a T61 export
// file and fails closed when the file header does not match the supplied
// anchor. Without explicit flags the self-describing header anchor is used.
func TestT153RunVerifiesExportFileWithExplicitAnchor(t *testing.T) {
	path, header := t61WriteExportFile(t, 2)

	var stdout, stderr bytes.Buffer
	if code := run([]string{
		"-input", path,
		"-start-seq", "5",
		"-start-hash", header.PrevRecordHash,
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("matching explicit anchor exit=%d stderr=%s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"-input", path,
		"-start-seq", "4",
		"-start-hash", header.PrevRecordHash,
	}, &stdout, &stderr); code != 1 {
		t.Fatalf("wrong start-seq exit=%d, want 1 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "CHAIN_SEQUENCE") &&
		!strings.Contains(stderr.String(), "anchor") {
		t.Fatalf("stderr = %q, want an anchor sequence failure", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"-input", path,
		"-start-seq", "5",
		"-start-hash", strings.Repeat("a", 64),
	}, &stdout, &stderr); code != 1 {
		t.Fatalf("wrong start-hash exit=%d, want 1 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "PREV_RECORD_HASH") &&
		!strings.Contains(stderr.String(), "anchor") {
		t.Fatalf("stderr = %q, want an anchor prev-hash failure", stderr.String())
	}
}
