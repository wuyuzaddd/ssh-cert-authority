package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// T153: the offline verifier accepts an explicit purge anchor for a T61 export
// file and fails closed when the file header does not match the supplied
// anchor. Without explicit flags only the implicit {1, genesis} anchor is
// trusted; a non-genesis header anchor is never accepted implicitly.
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

// TestT153RunRejectsImplicitNonGenesisHeaderAnchor is the re-anchoring
// regression: an attacker can rewrite the self-consistent header start_seq and
// prev_record_hash to a non-genesis anchor, so implicit verification must fail
// closed instead of trusting that header.
func TestT153RunRejectsImplicitNonGenesisHeaderAnchor(t *testing.T) {
	path, header := t61WriteExportFile(t, 2)
	if header.StartSeq == 1 || header.PrevRecordHash == audit.GenesisHash {
		t.Fatalf("fixture must be a non-genesis file: %+v", header)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("implicit non-genesis verify exit=%d, want 1 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "first export file") &&
		!strings.Contains(stderr.String(), "non-genesis") {
		t.Fatalf("stderr = %q, want an implicit anchor rejection", stderr.String())
	}
}

func TestT153RunRejectsImplicitGenesisAnchorThatDoesNotMatchChain(t *testing.T) {
	path, header := t61WriteExportFileFrom(t, 2, 1, audit.GenesisHash)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the genesis anchor with another non-genesis header anchor while
	// leaving the event lines untouched: implicit verification must never
	// accept the header's claim.
	tampered := strings.Replace(string(body),
		`"start_seq":1,"end_seq":2`,
		`"start_seq":5,"end_seq":6`, 1)
	tampered = strings.Replace(tampered,
		`"prev_record_hash":"`+audit.GenesisHash+`"`,
		`"prev_record_hash":"`+strings.Repeat("c", 64)+`"`, 1)
	if tampered == string(body) || !strings.Contains(tampered, strings.Repeat("c", 64)) {
		t.Fatal("fixture header anchor was not rewritten")
	}
	if header.StartSeq != 1 {
		t.Fatalf("header StartSeq = %d, want 1", header.StartSeq)
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("re-anchored header verify exit=%d, want 1 (stderr=%s)", code, stderr.String())
	}
}
