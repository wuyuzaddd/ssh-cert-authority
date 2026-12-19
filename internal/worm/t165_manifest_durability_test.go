package worm

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T165 A4: if the durable manifest flush fails, no claimed row may be marked
// PUBLISHED and the export directory must remain verifiable (no orphan shard
// missing from manifest.jsonl). A later retry exports and verifies cleanly.
func TestT165ManifestFlushFailureDoesNotPublishAndDirectoryVerifies(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if err := store.AppendAudit(ctx, t61Event(0, "", 0)); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendAudit(ctx, t61Event(1, "", 0)); err != nil {
		t.Fatal(err)
	}

	exporter := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: time.Minute}).
		WithClock(func() time.Time { return now })
	calls := 0
	exporter.upsertManifest = func(dir string, entries []ManifestEntry) error {
		calls++
		return errors.New("injected manifest fsync failure")
	}
	if _, err := exporter.ExportPending(ctx); err == nil || !strings.Contains(err.Error(), "flush export manifest") {
		t.Fatalf("ExportPending err = %v, want flush export manifest failure", err)
	}
	if calls != 1 {
		t.Fatalf("manifest flush calls = %d, want 1", calls)
	}
	if paths := t61SortedGlob(t, dir, "audit-v1-*.jsonl"); len(paths) != 0 {
		t.Fatalf("manifest flush failure left unpublished files: %v", paths)
	}
	manifest, err := LoadManifest(dir)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if len(manifest.Entries) != 0 {
		t.Fatalf("manifest entries after failed flush = %+v, want none", manifest.Entries)
	}
	events := store.Events()
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}
	for _, event := range events {
		if event.OutboxState == "PUBLISHED" {
			t.Fatalf("event %s was marked PUBLISHED despite manifest flush failure", event.EventID)
		}
	}
	if files, err := VerifyDirectory(dir, ""); err != nil || len(files) != 0 {
		t.Fatalf("VerifyDirectory after failed flush = %d files, %v; want empty valid directory", len(files), err)
	}

	// A retry with the real manifest path publishes and verifies the same rows.
	retry := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: time.Minute}).
		WithClock(func() time.Time { return now.Add(time.Minute) })
	result, err := retry.ExportPending(ctx)
	if err != nil {
		t.Fatalf("retry ExportPending: %v", err)
	}
	if result.Exported != 2 || result.Failed != 0 || result.Files != 1 {
		t.Fatalf("retry result = %+v, want 2 events in 1 file", result)
	}
	if files, err := VerifyDirectory(dir, ""); err != nil || len(files) != 1 {
		t.Fatalf("VerifyDirectory after retry = %d files, %v; want 1 verified file", len(files), err)
	}
	for _, event := range store.Events() {
		if event.OutboxState != "PUBLISHED" {
			t.Fatalf("event %s after retry = %q, want PUBLISHED", event.EventID, event.OutboxState)
		}
	}
}
