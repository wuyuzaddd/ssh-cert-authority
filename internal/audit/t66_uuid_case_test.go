package audit_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// T66: a device signs its AuditEvent with the UUID casing it chose. Postgres
// stores event_id/request_id in a uuid column, which reads back lowercase, so a
// projection that always takes the envelope from the columns would hash a
// different preimage after the read than at append time. The signed payload is
// the authority for the ID text; the columns only prove the same UUID value.
func TestProjectEventPreservesSignedUUIDCasing(t *testing.T) {
	const (
		upperEventID   = "E0000000-0000-4000-8000-00000000000A"
		upperRequestID = "70000000-0000-4000-8000-00000000000B"
		upperSubjectID = "A0000000-0000-4000-8000-000000000001"
		upperInitiator = "C0000000-0000-4000-8000-000000000001"
		upperTargetID  = "80000000-0000-4000-8000-000000000001"
		lowerEventID   = "e0000000-0000-4000-8000-00000000000a"
		lowerRequestID = "70000000-0000-4000-8000-00000000000b"
		lowerSubjectID = "a0000000-0000-4000-8000-000000000001"
		lowerInitiator = "c0000000-0000-4000-8000-000000000001"
		lowerTargetID  = "80000000-0000-4000-8000-000000000001"
	)
	eventTime := time.Date(2026, 12, 13, 9, 30, 0, 0, time.UTC)
	payload := []byte(`{
		"EventID":"` + upperEventID + `",
		"RequestID":"` + upperRequestID + `",
		"Subject_UUID":"` + upperSubjectID + `",
		"Initiator_UUID":"` + upperInitiator + `",
		"Target_UUID":"` + upperTargetID + `"
	}`)
	// event is the row as read back from Postgres: uuid columns are lowercase.
	event := audit.Event{
		EventID:       lowerEventID,
		SchemaVersion: audit.SchemaVersion,
		RequestID:     lowerRequestID,
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     eventTime,
		RecordedAt:    eventTime.Add(time.Second),
		Payload:       payload,
	}

	raw, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatalf("ProjectEvent: %v", err)
	}
	var projected map[string]any
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatalf("projected event is not JSON: %v (%s)", err, raw)
	}
	for key, want := range map[string]string{
		"EventID":        upperEventID,
		"RequestID":      upperRequestID,
		"Subject_UUID":   upperSubjectID,
		"Initiator_UUID": upperInitiator,
		"Target_UUID":    upperTargetID,
	} {
		if got := projected[key]; got != want {
			t.Fatalf("projected %s = %v, want the signed casing %q", key, got, want)
		}
	}
}

// T66: the initial AppendAudit hash (columns still carry the signed casing) and
// the post-read/backfill hash (uuid columns read back lowercase) must be equal.
func TestRecordHashStableAcrossUUIDColumnCasing(t *testing.T) {
	const (
		upperEventID   = "E0000000-0000-4000-8000-00000000000A"
		upperRequestID = "70000000-0000-4000-8000-00000000000B"
		lowerEventID   = "e0000000-0000-4000-8000-00000000000a"
		lowerRequestID = "70000000-0000-4000-8000-00000000000b"
	)
	eventTime := time.Date(2026, 12, 13, 9, 30, 0, 0, time.UTC)
	payload := []byte(`{
		"EventID":"` + upperEventID + `",
		"RequestID":"` + upperRequestID + `",
		"Subject_UUID":"A0000000-0000-4000-8000-000000000001"
	}`)
	base := audit.Event{
		SchemaVersion: audit.SchemaVersion,
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     eventTime,
		RecordedAt:    eventTime.Add(time.Second),
		Payload:       payload,
	}
	atAppend := base
	atAppend.EventID = upperEventID
	atAppend.RequestID = upperRequestID

	afterRead := base
	afterRead.EventID = lowerEventID
	afterRead.RequestID = lowerRequestID

	appendHash, err := projectAndHash(t, atAppend)
	if err != nil {
		t.Fatalf("hash at append: %v", err)
	}
	readHash, err := projectAndHash(t, afterRead)
	if err != nil {
		t.Fatalf("hash after read: %v", err)
	}
	if appendHash != readHash {
		t.Fatalf("record hash changed across a uuid column round trip: append=%s read=%s", appendHash, readHash)
	}
}

// T66: CA-originated payloads may not carry EventID/RequestID; the event fields
// remain the fallback and are used verbatim.
func TestProjectEventFallsBackToEventIdentifiers(t *testing.T) {
	eventTime := time.Date(2026, 12, 13, 9, 30, 0, 0, time.UTC)
	event := audit.Event{
		EventID:       "E0000000-0000-4000-8000-00000000000A",
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "70000000-0000-4000-8000-00000000000B",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     eventTime,
		RecordedAt:    eventTime.Add(time.Second),
		Payload:       []byte(`{"Subject_UUID":"A0000000-0000-4000-8000-000000000001"}`),
	}
	raw, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatalf("ProjectEvent: %v", err)
	}
	var projected map[string]any
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatal(err)
	}
	if got := projected["EventID"]; got != event.EventID {
		t.Fatalf("EventID = %v, want fallback %q", got, event.EventID)
	}
	if got := projected["RequestID"]; got != event.RequestID {
		t.Fatalf("RequestID = %v, want fallback %q", got, event.RequestID)
	}
}

// T66: casing is not a mismatch, but a genuinely different UUID in the payload
// and the row is corruption and must not be projected silently.
func TestProjectEventRejectsDifferentPayloadUUIDValue(t *testing.T) {
	eventTime := time.Date(2026, 12, 13, 9, 30, 0, 0, time.UTC)
	event := audit.Event{
		EventID:       "e0000000-0000-4000-8000-00000000000a",
		SchemaVersion: audit.SchemaVersion,
		RequestID:     "70000000-0000-4000-8000-00000000000b",
		EventType:     audit.EventTypeRequestReceived,
		EventTime:     eventTime,
		RecordedAt:    eventTime.Add(time.Second),
		Payload:       []byte(`{"EventID":"e0000000-0000-4000-8000-00000000000c"}`),
	}
	if _, err := audit.ProjectEvent(event); err == nil {
		t.Fatal("ProjectEvent accepted a payload EventID that is a different UUID from the row")
	}
}

func projectAndHash(t *testing.T, event audit.Event) (string, error) {
	t.Helper()
	projected, err := audit.ProjectEvent(event)
	if err != nil {
		return "", err
	}
	return audit.RecordHash(projected, audit.GenesisHash)
}
