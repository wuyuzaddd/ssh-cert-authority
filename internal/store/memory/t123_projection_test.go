package memory_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

func t123Event() audit.Event {
	at := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	return audit.Event{
		EventID:       "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "11111111-1111-4111-8111-111111111111",
		EventType:     audit.EventTypeIssuanceFailed,
		EventTime:     at,
		RecordedAt:    at,
		Payload: []byte(`{
			"Grant_ID": "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
			"Grant_Type": "LOCAL_GRANT",
			"Local_Grant_Status": "REJECTED:EXPIRED"
		}`),
	}
}

// T123/T135: AppendAudit validates that an explicit version is known, then
// forces the stored row to the current projection just like Postgres. A caller
// passing legacy v1 or frozen v1.4 v2 cannot create a new old-version row.
func TestT123MemoryAppendAuditForcesExplicitOldVersionToCurrent(t *testing.T) {
	for _, version := range []int{audit.ProjectionVersionLegacy, audit.ProjectionVersionV14} {
		t.Run(fmt.Sprintf("version %d", version), func(t *testing.T) {
			ctx := context.Background()
			store := memory.New()
			event := t123Event()
			event.ProjectionVersion = version
			if err := store.AppendAudit(ctx, event); err != nil {
				t.Fatalf("AppendAudit v%d: %v", version, err)
			}
			events := store.Events()
			if len(events) != 1 {
				t.Fatalf("events = %d, want 1", len(events))
			}
			if events[0].ProjectionVersion != audit.ProjectionVersionCurrent {
				t.Fatalf("stored projection_version = %d, want %d",
					events[0].ProjectionVersion, audit.ProjectionVersionCurrent)
			}
			stored, _, err := store.GetAuditEvent(ctx, event.EventID)
			if err != nil {
				t.Fatalf("GetAuditEvent: %v", err)
			}
			if stored.ProjectionVersion != audit.ProjectionVersionCurrent {
				t.Fatalf("GetAuditEvent projection_version = %d, want %d",
					stored.ProjectionVersion, audit.ProjectionVersionCurrent)
			}
			projected, err := audit.ProjectEvent(events[0])
			if err != nil {
				t.Fatalf("ProjectEvent: %v", err)
			}
			var payload map[string]any
			if err := json.Unmarshal(projected, &payload); err != nil {
				t.Fatal(err)
			}
			if payload["Grant_ID"] != "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b" {
				t.Fatalf("current projection missing Grant_ID: %s", projected)
			}
			if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
				t.Fatalf("VerifyChain: %v", issue)
			}
		})
	}
}

func TestT123MemoryAppendAuditRejectsUnknownProjectionVersion(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	for _, version := range []int{4, -1} {
		event := t123Event()
		event.ProjectionVersion = version
		err := store.AppendAudit(ctx, event)
		if err == nil || !strings.Contains(err.Error(), "unknown audit projection_version") {
			t.Fatalf("AppendAudit version %d error = %v, want unknown projection_version", version, err)
		}
	}
	if events := store.Events(); len(events) != 0 {
		t.Fatalf("events after rejected append = %d, want 0", len(events))
	}
}
