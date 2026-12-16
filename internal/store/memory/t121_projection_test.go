package memory_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T121/T135: in-memory events and the memory store default to projection v3
// and persist the version with the event.
func TestT121MemoryStoreDefaultsToCurrentProjection(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	at := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	event := audit.Event{
		EventID:       "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "11111111-1111-4111-8111-111111111111",
		EventType:     audit.EventTypeIssuanceFailed,
		EventTime:     at,
		RecordedAt:    at,
		Payload: []byte(`{
			"Grant_ID": "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
			"Grant_Type": "LOCAL_GRANT",
			"Local_Grant_Status": "REJECTED:EXPIRED",
			"Activation_Reason": "Primary CA outage"
		}`),
	}
	if err := store.AppendAudit(ctx, event); err != nil {
		t.Fatalf("AppendAudit: %v", err)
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
	wantHash, err := audit.RecordHash(projected, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	if events[0].RecordHash != wantHash {
		t.Fatalf("record hash = %s, want current hash %s", events[0].RecordHash, wantHash)
	}
	var payload map[string]any
	if err := json.Unmarshal(projected, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["Grant_ID"] != "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b" {
		t.Fatalf("current projection missing Grant_ID: %s", projected)
	}
	if payload["Activation_Reason"] != "Primary CA outage" {
		t.Fatalf("v3 projection missing Activation_Reason: %s", projected)
	}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyChain: %v", issue)
	}
}
