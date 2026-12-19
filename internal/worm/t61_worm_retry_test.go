package worm

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// t61Repo wraps a repository to inject a publish failure; the underlying
// transaction then rolls back exactly like a failed commit.
type t61Repo struct {
	domain.Repository
	failPublish bool
}

func (r *t61Repo) MarkAuditExportPublished(ctx context.Context, eventIDs []string, at time.Time) error {
	if r.failPublish {
		return errors.New("simulated commit failure after the immutable rename")
	}
	return r.Repository.MarkAuditExportPublished(ctx, eventIDs, at)
}

// WithTx keeps the decorator in the chain so the injected failure also applies to
// the transaction-scoped repository the exporter receives.
func (r *t61Repo) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	return r.Repository.WithTx(ctx, func(inner domain.Repository) error {
		return fn(&t61Repo{Repository: inner, failPublish: r.failPublish})
	})
}

// TestExportRetryAdoptsIdenticalFileAndDoesNotDuplicateChainSequence simulates a
// crash between the immutable file/manifest write and the database commit: the
// rows stay retryable while the file already exists. The retry must adopt the
// byte-identical file, publish the same rows exactly once and never create a
// second file or a duplicate chain sequence.
func TestExportRetryAdoptsIdenticalFileAndDoesNotDuplicateChainSequence(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	private, publicPEM := t61BatchKey(t)

	batch := t61Batch(t, private, "b0000000-0000-4000-8000-000000000001", 0, 3)
	t61SeedBatch(t, store, batch, 3)
	if err := store.AppendAudit(ctx, t61Event(3, "", 0)); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	failing := NewExporter(&t61Repo{Repository: store, failPublish: true},
		Config{Directory: dir, Limit: 10, Backoff: time.Minute}).
		WithClock(func() time.Time { return now })
	if _, err := failing.ExportPending(ctx); err == nil {
		t.Fatal("ExportPending succeeded with a failing publish")
	}
	// The first unit's file and manifest entry were written before the commit
	// failed; the rows are still claimable.
	firstFiles := t61SortedGlob(t, dir, "audit-v1-*.jsonl")
	if len(firstFiles) != 1 {
		t.Fatalf("files after failed commit = %v, want the orphan file", firstFiles)
	}
	for _, event := range store.Events() {
		if event.OutboxState == "PUBLISHED" {
			t.Fatalf("event %s was published despite the failed commit", event.EventID)
		}
	}
	manifestBefore, err := LoadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifestBefore.Entries) != 1 {
		t.Fatalf("manifest entries after failed commit = %d, want 1", len(manifestBefore.Entries))
	}
	// T165 A4: the manifest entry is durable before the publish commit, so a
	// crash/failure after publish leaves a directory that verifies immediately.
	if _, err := VerifyDirectory(dir, publicPEM); err != nil {
		t.Fatalf("VerifyDirectory after failed publish commit: %v", err)
	}

	retry := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: time.Minute}).
		WithClock(func() time.Time { return now.Add(5 * time.Minute) })
	result, err := retry.ExportPending(ctx)
	if err != nil {
		t.Fatalf("retry ExportPending: %v", err)
	}
	if result.Exported != 4 || result.Failed != 0 || result.Files != 2 {
		t.Fatalf("retry result = %+v, want the same 4 events in 2 files", result)
	}

	// Exactly one file per unit, no duplicate chain sequence anywhere.
	paths := t61SortedGlob(t, dir, "audit-v1-*.jsonl")
	if len(paths) != 2 {
		t.Fatalf("files after retry = %v, want 2", paths)
	}
	manifest, err := LoadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Entries) != 2 {
		t.Fatalf("manifest entries after retry = %d, want 2 (no duplicate entry)", len(manifest.Entries))
	}
	files, err := VerifyDirectory(dir, publicPEM)
	if err != nil {
		t.Fatalf("VerifyDirectory after retry: %v", err)
	}
	seen := map[int64]bool{}
	for _, file := range files {
		for _, record := range file.Records {
			if seen[record.ChainSeq] {
				t.Fatalf("chain_seq %d was exported twice", record.ChainSeq)
			}
			seen[record.ChainSeq] = true
		}
	}
	if len(seen) != 4 {
		t.Fatalf("distinct chain sequences = %d, want 4", len(seen))
	}
	for _, event := range store.Events() {
		if event.OutboxState != "PUBLISHED" || event.WORMAttempts != 0 {
			t.Fatalf("event %s after retry = state %q attempts %d", event.EventID, event.OutboxState, event.WORMAttempts)
		}
	}
}

// TestExportFailureLeavesRowsPendingWithBackoff covers the failure path: the rows
// are marked FAILED with an attempt count and a retry time, not published, and a
// later run publishes them.
func TestExportFailureLeavesRowsPendingWithBackoff(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	if err := store.AppendAudit(ctx, t61Event(0, "", 0)); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exporter := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: 5 * time.Minute}).
		WithClock(func() time.Time { return now })
	exporter.write = func(string, string, func(io.Writer) error) (string, string, bool, error) {
		return "", "", false, errors.New("disk full")
	}

	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Failed != 1 || result.Exported != 0 || !strings.Contains(result.Err, "disk full") {
		t.Fatalf("result = %+v", result)
	}
	stored := store.Events()[0]
	if stored.OutboxState != "FAILED" || stored.WORMAttempts != 1 ||
		stored.NextAttemptAt == nil || !stored.NextAttemptAt.Equal(now.Add(5*time.Minute)) ||
		!strings.Contains(stored.LastError, "disk full") {
		t.Fatalf("failed row = %+v", stored)
	}
	if paths := t61SortedGlob(t, dir, "audit-v1-*.jsonl"); len(paths) != 0 {
		t.Fatalf("failed export left files: %v", paths)
	}

	// Before the backoff deadline the row must not be claimed again.
	if result, err = exporter.ExportPending(ctx); err != nil || result.Exported != 0 || result.Failed != 0 {
		t.Fatalf("early retry result=%+v err=%v", result, err)
	}

	retry := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: 5 * time.Minute}).
		WithClock(func() time.Time { return now.Add(6 * time.Minute) })
	result, err = retry.ExportPending(ctx)
	if err != nil {
		t.Fatalf("retry ExportPending: %v", err)
	}
	if result.Exported != 1 || result.Failed != 0 || result.Files != 1 {
		t.Fatalf("retry result = %+v", result)
	}
	stored = store.Events()[0]
	if stored.OutboxState != "PUBLISHED" || stored.WORMAttempts != 1 || stored.NextAttemptAt != nil {
		t.Fatalf("retried row = %+v", stored)
	}
	if _, err := VerifyDirectory(dir, ""); err != nil {
		t.Fatalf("VerifyDirectory: %v", err)
	}
}

// TestExportRefusesToSplitABatchWithAHole proves a batch whose due rows are not
// contiguous is left retryable with a reason instead of being exported as two
// files with a false contiguous chain range.
func TestExportRefusesToSplitABatchWithAHole(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	private, _ := t61BatchKey(t)

	batch := t61Batch(t, private, "b0000000-0000-4000-8000-000000000001", 0, 3)
	t61SeedBatch(t, store, batch, 3)
	events := store.Events()
	// Publishing the middle row leaves a hole: 1 and 3 are due, 2 is not.
	if err := store.MarkAuditExportPublished(ctx, []string{events[1].EventID},
		time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}

	exporter := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: time.Minute}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Failed != 2 || !strings.Contains(result.Err, "cannot be exported as one file") {
		t.Fatalf("result = %+v, want the two due rows left retryable with a split reason", result)
	}
	if paths := t61SortedGlob(t, dir, "audit-v1-*.jsonl"); len(paths) != 0 {
		t.Fatalf("split batch produced files: %v", paths)
	}
}

// TestExportRefusesToOverwriteImmutableFile proves the deterministic name is
// exclusive: a different existing file is never replaced, and the claim is left
// retryable with a clear error.
func TestExportRefusesToOverwriteImmutableFile(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	dir := t.TempDir()
	private, _ := t61BatchKey(t)

	batch := t61Batch(t, private, "b0000000-0000-4000-8000-000000000001", 0, 2)
	t61SeedBatch(t, store, batch, 2)

	path := filepath.Join(dir, "audit-v1-batch-"+batch.BatchID+".jsonl")
	if err := os.WriteFile(path, []byte(`{"tampered":true}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	exporter := NewExporter(store, Config{Directory: dir, Limit: 10, Backoff: time.Minute}).
		WithClock(func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) })
	result, err := exporter.ExportPending(ctx)
	if err != nil {
		t.Fatalf("ExportPending: %v", err)
	}
	if result.Failed != 2 || !strings.Contains(result.Err, "immutable") {
		t.Fatalf("result = %+v, want the whole batch left for retry with an immutability error", result)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"tampered":true}`+"\n" {
		t.Fatalf("immutable file was rewritten: %q", string(body))
	}
	for _, event := range store.Events() {
		if event.OutboxState != "FAILED" {
			t.Fatalf("event %s = %q, want FAILED", event.EventID, event.OutboxState)
		}
	}
}
