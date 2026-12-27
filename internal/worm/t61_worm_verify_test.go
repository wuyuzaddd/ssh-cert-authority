package worm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// t61ExportFixture exports one batch plus one CA event and returns the directory
// and the device key the batch was signed with.
func t61ExportFixture(t *testing.T) (string, string) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	private, publicPEM := t61BatchKey(t)
	batch := t61Batch(t, private, "b0000000-0000-4000-8000-000000000001", 0, 2)
	t61SeedBatch(t, store, batch, 2)
	if err := store.AppendAudit(ctx, t61Event(2, "", 0)); err != nil {
		t.Fatal(err)
	}
	exporter := NewExporter(store, Config{Directory: dir, Limit: 10}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	if _, err := exporter.ExportPending(ctx); err != nil {
		t.Fatalf("export fixture: %v", err)
	}
	return dir, publicPEM
}

// TestVerifyFileRequiresExplicitAnchorForNonGenesisHeader proves a single file
// that does not start at genesis is only verifiable with an independently
// supplied explicit anchor; its own header anchor is never trusted implicitly.
func TestVerifyFileRequiresExplicitAnchorForNonGenesisHeader(t *testing.T) {
	dir, publicPEM := t61ExportFixture(t)
	batchPath := filepath.Join(dir, "audit-v1-batch-b0000000-0000-4000-8000-000000000001.jsonl")
	if _, err := VerifyFile(batchPath, publicPEM); err != nil {
		t.Fatalf("genesis batch file VerifyFile: %v", err)
	}

	path := filepath.Join(dir, "audit-v1-ca-000000000003.jsonl")
	if _, err := VerifyFile(path, publicPEM); err == nil {
		t.Fatal("VerifyFile trusted a non-genesis header anchor without an explicit anchor")
	} else if !strings.Contains(err.Error(), "first export file") &&
		!strings.Contains(err.Error(), "anchor") {
		t.Fatalf("implicit non-genesis VerifyFile error = %v, want anchor rejection", err)
	}

	handle, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := audit.ReadExportFile(handle, publicPEM)
	handle.Close()
	if err != nil {
		t.Fatalf("ReadExportFile: %v", err)
	}
	anchor := audit.ChainAnchor{StartSeq: parsed.Header.StartSeq, StartHash: parsed.Header.PrevRecordHash}
	file, err := VerifyFileFrom(path, publicPEM, anchor)
	if err != nil {
		t.Fatalf("VerifyFileFrom: %v", err)
	}
	if file.Header.StartSeq != 3 || file.Header.PrevRecordHash == audit.GenesisHash {
		t.Fatalf("CA file header = %+v, want a non-genesis anchor at seq 3", file.Header)
	}
	if len(file.Records) != 1 || file.Records[0].ChainSeq != 3 {
		t.Fatalf("CA file records = %+v", file.Records)
	}
}

// TestVerifyFileDetectsTampering covers the independent checks: the detached
// checksum, the record hash and the header tail anchor.
func TestVerifyFileDetectsTampering(t *testing.T) {
	dir, publicPEM := t61ExportFixture(t)
	path := filepath.Join(dir, "audit-v1-batch-b0000000-0000-4000-8000-000000000001.jsonl")

	// 1. Change header metadata that the chain does not cover: only the detached
	// checksum notices.
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(body), `"received_at":"2026-12-12T12:00:00Z"`,
		`"received_at":"2026-12-12T12:00:01Z"`, 1)
	if tampered == string(body) {
		t.Fatal("fixture header received_at was not found")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(path, publicPEM); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("VerifyFile on a tampered header = %v, want a checksum mismatch", err)
	}

	// 2. Rewriting the sidecar to match hides the checksum change, but a payload
	// edit still breaks the record hash.
	if err := os.WriteFile(path, body, 0o640); err != nil {
		t.Fatal(err)
	}
	payloadTamper := strings.Replace(string(body), `"TTL_Seconds":300`, `"TTL_Seconds":301`, 1)
	if payloadTamper == string(body) {
		t.Fatal("fixture payload was not found")
	}
	if err := os.WriteFile(path, []byte(payloadTamper), 0o640); err != nil {
		t.Fatal(err)
	}
	checksum, err := fileChecksum(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sha256", []byte(checksum+"  "+filepath.Base(path)+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(path, publicPEM); err == nil {
		t.Fatal("VerifyFile accepted a payload whose record hash no longer matches")
	} else if !strings.Contains(err.Error(), "RECORD_HASH") {
		t.Fatalf("VerifyFile error = %v, want a record hash break", err)
	}

	// 3. A removed event line breaks the header's event_count/head anchor.
	if err := os.WriteFile(path, body, 0o640); err != nil {
		t.Fatal(err)
	}
	lines := t61ReadLines(t, path)
	if err := os.WriteFile(path, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	checksum, err = fileChecksum(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sha256", []byte(checksum+"  "+filepath.Base(path)+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(path, publicPEM); err == nil {
		t.Fatal("VerifyFile accepted a truncated file")
	}
}

// TestVerifyDirectoryEnforcesManifestOrder proves the cross-file manifest is the
// verification order and that manifest metadata cannot drift from the files.
func TestVerifyDirectoryEnforcesManifestOrder(t *testing.T) {
	dir, publicPEM := t61ExportFixture(t)
	files, err := VerifyDirectory(dir, publicPEM)
	if err != nil {
		t.Fatalf("clean directory: %v", err)
	}

	// Verification order is chain order: the reversed slice is a sequence break.
	reversed := []*audit.ExportFile{files[1].ExportFile, files[0].ExportFile}
	if issue := audit.VerifyExportChain(reversed, audit.GenesisAnchor()); issue == nil {
		t.Fatal("VerifyExportChain accepted files in reverse order")
	}

	manifest, err := LoadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A manifest checksum that no longer matches its file is rejected.
	wrongChecksum := *manifest
	wrongChecksum.Entries = append([]ManifestEntry(nil), manifest.Entries...)
	wrongChecksum.Entries[0].SHA256 = strings.Repeat("a", 64)
	if err := wrongChecksum.Save(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(dir, publicPEM); err == nil {
		t.Fatal("VerifyDirectory accepted a manifest checksum mismatch")
	}
	if err := manifest.Save(dir); err != nil {
		t.Fatal(err)
	}

	// A manifest entry for a missing file is rejected too.
	if err := os.Remove(filepath.Join(dir, manifest.Entries[0].FileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(dir, publicPEM); err == nil {
		t.Fatal("VerifyDirectory accepted a missing file")
	}
}

// TestVerifyDirectoryFromPurgeAnchor proves a directory whose earliest files were
// purged verifies from the persisted purge anchor.
func TestVerifyDirectoryFromPurgeAnchor(t *testing.T) {
	dir, publicPEM := t61ExportFixture(t)
	manifest, err := LoadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	first := manifest.Entries[0]

	// Drop the batch file and its manifest entry, as WORM retention would.
	if err := os.Remove(filepath.Join(dir, first.FileName)); err != nil {
		t.Fatal(err)
	}
	manifest.Remove(first.FileName)
	if err := manifest.Save(dir); err != nil {
		t.Fatal(err)
	}

	genesis := audit.GenesisAnchor()
	if _, err := VerifyDirectoryFrom(dir, publicPEM, genesis); err == nil {
		t.Fatal("VerifyDirectoryFrom accepted a purged directory from genesis")
	}
	anchor := audit.ChainAnchor{StartSeq: first.EndSeq + 1, StartHash: first.HeadHash}
	files, err := VerifyDirectoryFrom(dir, publicPEM, anchor)
	if err != nil {
		t.Fatalf("VerifyDirectoryFrom with the purge anchor: %v", err)
	}
	if len(files) != 1 || files[0].Header.StartSeq != 3 {
		t.Fatalf("remaining files = %+v, want the CA file at seq 3", files)
	}
}

// TestVerifyDirectoryFromDerivesManifestWithoutIndex proves a directory whose
// manifest is missing is still verifiable from the file headers.
func TestVerifyDirectoryFromDerivesManifestWithoutIndex(t *testing.T) {
	dir, publicPEM := t61ExportFixture(t)
	if err := os.Remove(filepath.Join(dir, ManifestFileName)); err != nil {
		t.Fatal(err)
	}
	files, err := VerifyDirectory(dir, publicPEM)
	if err != nil {
		t.Fatalf("VerifyDirectory without a manifest: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("derived files = %d, want 2", len(files))
	}
}

// TestVerifyDirectoryRejectsDuplicateChainRange proves an overlapping second file
// cannot be smuggled in through the manifest.
func TestVerifyDirectoryRejectsDuplicateChainRange(t *testing.T) {
	dir, publicPEM := t61ExportFixture(t)
	manifest, err := LoadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := manifest.Entries[0]
	duplicate.FileName = "audit-v1-ca-000000000001.jsonl"
	originalPath := filepath.Join(dir, manifest.Entries[0].FileName)
	duplicatePath := filepath.Join(dir, duplicate.FileName)
	if err := os.Link(originalPath, duplicatePath); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(originalPath + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(duplicatePath+".sha256", body, 0o640); err != nil {
		t.Fatal(err)
	}
	manifest.Upsert(duplicate)
	if err := manifest.Save(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(dir, publicPEM); err == nil {
		t.Fatal("VerifyDirectory accepted a duplicated chain range")
	}
}
