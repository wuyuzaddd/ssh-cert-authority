package postgres_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

// T65: Postgres must not claim the due tail of a batch whose first or last row
// is already PUBLISHED. The exporter then writes no file at all, so an
// unverifiable partial batch can never enter the WORM directory.
func TestIntegrationT65PartialBatchIsNotExported(t *testing.T) {
	tests := []struct {
		name      string
		published int
	}{
		{name: "first row already published", published: 0},
		{name: "tail row already published", published: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := integrationStore(t)
			ctx := context.Background()
			device, private := t61IntegrationDevice(t)
			if err := store.CreateDevice(ctx, device); err != nil {
				t.Fatal(err)
			}
			svc := domain.NewAuditService(store)

			batchID := "b6500000-0000-4000-8000-000000000001"
			batch := t58ParseBatch(t, private, batchID, []map[string]any{
				t58Event(0, 300), t58Event(1, 300), t58Event(2, 300),
			})
			if _, err := svc.IngestBatch(ctx, device, batch); err != nil {
				t.Fatalf("ingest 3-event batch: %v", err)
			}

			var eventIDs []string
			rows, err := store.Pool().Query(ctx, `
				SELECT event_id FROM audit_events WHERE batch_id = $1 ORDER BY chain_seq`, batchID)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var eventID string
				if err := rows.Scan(&eventID); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				eventIDs = append(eventIDs, eventID)
			}
			rows.Close()
			if len(eventIDs) != 3 {
				t.Fatalf("batch rows = %d, want 3", len(eventIDs))
			}
			if _, err := store.Pool().Exec(ctx, `
				UPDATE audit_events
				SET outbox_state = 'PUBLISHED', published_at = now(), next_attempt_at = NULL
				WHERE event_id = $1`, eventIDs[tc.published]); err != nil {
				t.Fatalf("pre-publish row: %v", err)
			}

			now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
			claim, err := store.ClaimPendingAuditExport(ctx, now, 100)
			if err != nil {
				t.Fatalf("ClaimPendingAuditExport: %v", err)
			}
			if claim == nil || claim.Problem == "" {
				t.Fatalf("claim = %+v, want a Problem for a partial batch", claim)
			}
			if !strings.Contains(claim.Problem, "partial batch") {
				t.Fatalf("claim problem = %q, want partial batch", claim.Problem)
			}
			if len(claim.Events) != 2 {
				t.Fatalf("claimed events = %d, want only the 2 due rows", len(claim.Events))
			}
			for _, event := range claim.Events {
				if event.EventID == eventIDs[tc.published] {
					t.Fatalf("claim contains pre-published event %s", event.EventID)
				}
			}

			dir := t.TempDir()
			exporter := worm.NewExporter(store, worm.Config{Directory: dir, Limit: 100}).
				WithClock(func() time.Time { return now })
			result, err := exporter.ExportPending(ctx)
			if err != nil {
				t.Fatalf("ExportPending: %v", err)
			}
			if result.Exported != 0 || result.Failed != 2 || result.Files != 0 {
				t.Fatalf("result = %+v, want 0 exported / 2 failed / 0 files", result)
			}
			if !strings.Contains(result.Err, "partial batch") {
				t.Fatalf("result.Err = %q, want partial batch", result.Err)
			}
			paths, err := filepath.Glob(filepath.Join(dir, "audit-v1-*.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			if len(paths) != 0 {
				t.Fatalf("partial batch files = %v, want none", paths)
			}
			if entries, err := os.ReadDir(dir); err != nil {
				t.Fatal(err)
			} else {
				for _, entry := range entries {
					if entry.Name() == worm.ManifestFileName {
						t.Fatalf("partial batch wrote a manifest: %s", entry.Name())
					}
				}
			}
			if files, err := worm.VerifyDirectory(dir, device.SigningPublicKeyPEM); err != nil || len(files) != 0 {
				t.Fatalf("VerifyDirectory = %d files, %v; want an empty directory", len(files), err)
			}

			for _, eventID := range eventIDs {
				var state, lastError string
				if err := store.Pool().QueryRow(ctx, `
					SELECT outbox_state, last_error FROM audit_events WHERE event_id = $1`,
					eventID).Scan(&state, &lastError); err != nil {
					t.Fatal(err)
				}
				if eventID == eventIDs[tc.published] {
					if state != "PUBLISHED" {
						t.Fatalf("pre-published row %s state = %s, want PUBLISHED", eventID, state)
					}
					continue
				}
				if state != "FAILED" || !strings.Contains(lastError, "partial batch") {
					t.Fatalf("due row %s = state %s error %q, want FAILED/partial batch",
						eventID, state, lastError)
				}
			}
		})
	}
}
