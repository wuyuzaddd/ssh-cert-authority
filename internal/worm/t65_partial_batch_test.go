package worm

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T65: a batch is one immutable file. If any stored row of the batch is already
// PUBLISHED or waiting for a retry, including the first or last row, the claim
// is marked with a Problem and no partial file is written.
func TestT65PartialBatchIsNeverExported(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		published int
	}{
		{name: "first row already published", published: 0},
		{name: "tail row already published", published: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := memory.New()
			dir := t.TempDir()
			private, publicPEM := t61BatchKey(t)

			batch := t61Batch(t, private, "b6500000-0000-4000-8000-000000000001", 0, 3)
			t61SeedBatch(t, store, batch, 3)
			events := store.Events()
			if len(events) != 3 {
				t.Fatalf("seeded events = %d, want 3", len(events))
			}
			publishedID := events[tc.published].EventID
			if err := store.MarkAuditExportPublished(ctx, []string{publishedID}, now); err != nil {
				t.Fatal(err)
			}

			exporter := NewExporter(store, Config{Directory: dir, Limit: 10}).
				WithClock(func() time.Time { return now })
			result, err := exporter.ExportPending(ctx)
			if err != nil {
				t.Fatalf("ExportPending: %v", err)
			}
			if result.Exported != 0 || result.Failed != 2 || result.Files != 0 {
				t.Fatalf("result = %+v, want 0 exported / 2 failed / 0 files", result)
			}
			if !strings.Contains(result.Err, "partial batch") {
				t.Fatalf("result.Err = %q, want a partial-batch reason", result.Err)
			}
			if paths := t61SortedGlob(t, dir, "audit-v1-*.jsonl"); len(paths) != 0 {
				t.Fatalf("partial batch wrote files: %v", paths)
			}
			manifest, err := LoadManifest(dir)
			if err != nil {
				t.Fatalf("LoadManifest: %v", err)
			}
			if len(manifest.Entries) != 0 {
				t.Fatalf("partial batch wrote manifest entries: %+v", manifest.Entries)
			}
			// There is no unverifiable file to verify: an empty directory is a
			// valid empty export, not an error.
			if files, err := VerifyDirectory(dir, publicPEM); err != nil || len(files) != 0 {
				t.Fatalf("VerifyDirectory = %d files, %v; want an empty directory", len(files), err)
			}
			for _, event := range store.Events() {
				if event.EventID == publishedID {
					if event.OutboxState != "PUBLISHED" {
						t.Fatalf("published row changed: %+v", event)
					}
					continue
				}
				if event.OutboxState != "FAILED" || !strings.Contains(event.LastError, "partial batch") {
					t.Fatalf("due row %s = %+v, want FAILED with the partial-batch reason",
						event.EventID, event)
				}
			}
		})
	}
}

// TestT65MissingTailRowIsNotExported covers a batch whose last row is absent
// (for example an earlier inconsistent export or a lost tail row). The two
// remaining rows are contiguous and due, so only the signed canonical event
// count reveals that writing them would create a permanent partial file.
func TestT65MissingTailRowIsNotExported(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	private, publicPEM := t61BatchKey(t)

	batch := t61Batch(t, private, "b6500000-0000-4000-8000-000000000004", 0, 3)
	t61SeedBatch(t, store, batch, 2) // canonical batch says 3, only 2 rows exist

	exporter := NewExporter(store, Config{Directory: dir, Limit: 10}).
		WithClock(func() time.Time { return now })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Exported != 0 || result.Failed != 2 || result.Files != 0 {
		t.Fatalf("result = %+v, want 0 exported / 2 failed / 0 files", result)
	}
	if !strings.Contains(result.Err, "partial batch") {
		t.Fatalf("result.Err = %q, want a partial-batch reason", result.Err)
	}
	if paths := t61SortedGlob(t, dir, "audit-v1-*.jsonl"); len(paths) != 0 {
		t.Fatalf("missing-tail batch wrote files: %v", paths)
	}
	if files, err := VerifyDirectory(dir, publicPEM); err != nil || len(files) != 0 {
		t.Fatalf("VerifyDirectory = %d files, %v; want an empty directory", len(files), err)
	}
	for _, event := range store.Events() {
		if event.OutboxState != "FAILED" || !strings.Contains(event.LastError, "partial batch") {
			t.Fatalf("row %s = %+v, want FAILED with the partial-batch reason", event.EventID, event)
		}
	}
}

// TestT65CompleteBatchExportsAndVerifies is the positive control: a fully due
// 3-event batch is one file that VerifyDirectory accepts.
func TestT65CompleteBatchExportsAndVerifies(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	private, publicPEM := t61BatchKey(t)

	batch := t61Batch(t, private, "b6500000-0000-4000-8000-000000000002", 0, 3)
	t61SeedBatch(t, store, batch, 3)

	exporter := NewExporter(store, Config{Directory: dir, Limit: 1}).
		WithClock(func() time.Time { return now })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Exported != 3 || result.Failed != 0 || result.Files != 1 {
		t.Fatalf("result = %+v, want 3 events in 1 file", result)
	}
	files, err := VerifyDirectory(dir, publicPEM)
	if err != nil {
		t.Fatalf("VerifyDirectory: %v", err)
	}
	if len(files) != 1 || len(files[0].Records) != 3 {
		t.Fatalf("verified files = %+v, want one 3-event batch file", files)
	}
	if files[0].Header.EventCount != 3 {
		t.Fatalf("event_count = %d, want 3", files[0].Header.EventCount)
	}
}

// TestT65ExportHeaderRejectsEventCountMismatch proves the second layer: even if
// a bad claim reached exportHeader, a signed canonical batch with three events
// can never be written from a two-event claim.
func TestT65ExportHeaderRejectsEventCountMismatch(t *testing.T) {
	private, _ := t61BatchKey(t)
	batch := t61Batch(t, private, "b6500000-0000-4000-8000-000000000003", 0, 3)

	events := []audit.Event{t61Event(0, batch.BatchID, 0), t61Event(1, batch.BatchID, 0)}
	events[0].ChainSeq = 1
	events[0].PrevRecordHash = audit.GenesisHash
	events[0].RecordHash = strings.Repeat("a", 64)
	events[1].ChainSeq = 2
	events[1].PrevRecordHash = events[0].RecordHash
	events[1].RecordHash = strings.Repeat("b", 64)

	_, err := exportHeader(&domain.AuditExportClaim{Batch: batch, Events: events})
	if err == nil {
		t.Fatal("exportHeader accepted a 2-event claim for a 3-event signed batch")
	}
	if !strings.Contains(err.Error(), "partial batch") {
		t.Fatalf("exportHeader error = %v, want a partial-batch rejection", err)
	}
}

// TestT65ManifestLockSerializesExporterAndPurge reproduces the lost-update race:
// many goroutines add new manifest entries while purge goroutines rewrite the
// same manifest. Without the shared flock some new entries would disappear.
func TestT65ManifestLockSerializesExporterAndPurge(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	old := now.Add(-8 * 365 * 24 * time.Hour)

	const (
		oldFiles  = 12
		newFiles  = 24
		purgeRuns = 8
	)
	oldNames := make(map[string]bool, oldFiles)
	for i := 0; i < oldFiles; i++ {
		name := fmt.Sprintf("audit-v1-ca-%012d.jsonl", i+1)
		oldNames[name] = true
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("{}\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		entry := ManifestEntry{
			FileName:   name,
			SHA256:     strings.Repeat("0", 64),
			StartSeq:   int64(i + 1),
			EndSeq:     int64(i + 1),
			EventCount: 1,
		}
		if err := recordExportEntry(dir, entry); err != nil {
			t.Fatalf("seed old manifest entry %s: %v", name, err)
		}
	}

	var wg sync.WaitGroup
	errs := make(chan error, newFiles+purgeRuns)
	for i := 0; i < newFiles; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			seq := int64(1000 + i)
			name := fmt.Sprintf("audit-v1-ca-%012d.jsonl", seq)
			if err := os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o640); err != nil {
				errs <- err
				return
			}
			errs <- recordExportEntry(dir, ManifestEntry{
				FileName:   name,
				SHA256:     strings.Repeat("1", 64),
				StartSeq:   seq,
				EndSeq:     seq,
				EventCount: 1,
			})
		}(i)
	}
	for i := 0; i < purgeRuns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := PurgeFiles(dir, now.Add(-7*365*24*time.Hour))
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent manifest writer: %v", err)
		}
	}

	manifest, err := LoadManifest(dir)
	if err != nil {
		t.Fatalf("LoadManifest after concurrency: %v", err)
	}
	got := make(map[string]bool, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		if got[entry.FileName] {
			t.Fatalf("duplicate manifest entry for %s", entry.FileName)
		}
		got[entry.FileName] = true
		if oldNames[entry.FileName] {
			t.Fatalf("purged entry %s is still in the manifest", entry.FileName)
		}
	}
	if len(manifest.Entries) != newFiles {
		t.Fatalf("manifest entries = %d, want %d (a concurrent save lost an update)",
			len(manifest.Entries), newFiles)
	}
	for i := 0; i < newFiles; i++ {
		name := fmt.Sprintf("audit-v1-ca-%012d.jsonl", 1000+i)
		if !got[name] {
			t.Fatalf("manifest lost %s during concurrent export/purge", name)
		}
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("fresh file %s was removed by purge: %v", name, err)
		}
	}
}
