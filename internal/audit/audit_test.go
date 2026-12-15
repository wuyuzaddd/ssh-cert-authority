package audit_test

import (
	"encoding/json"
	"sort"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// T42/T115: ProjectEvent is the S7 forwarder boundary. It must stop leaking
// internal outbox fields (Status, Revision, Decision, ...) into the contract
// audit record while retaining the v1.4.0 contract fields (approval trust
// evidence and LocalGrant metadata) and adding the envelope columns that live
// only on audit.Event. T66 additionally treats the signed RequestID/EventID
// casing as authoritative, so the fixture keeps the same UUID value as the
// event row; stale non-ID fields still must not leak into the envelope.
func TestProjectEventDropsInternalKeysAndAddsEnvelope(t *testing.T) {
	eventTime := time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC)
	recordedAt := eventTime.Add(time.Second)
	event := audit.Event{
		EventID:       "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		SchemaVersion: "",
		RequestID:     "11111111-1111-4111-8111-111111111111",
		EventType:     audit.EventTypeApprovalGranted,
		EventTime:     eventTime,
		RecordedAt:    recordedAt,
		Payload: []byte(`{
			"Subject_UUID": "22222222-2222-4222-8222-222222222222",
			"Subject_Account": "alice@corp.example.com",
			"Subject_Type": "HUMAN",
			"EventType": "STALE_PAYLOAD_EVENT",
			"RequestID": "11111111-1111-4111-8111-111111111111",
			"EventTime": "2020-01-01T00:00:00Z",
			"Status": "APPROVED",
			"Revision": 1,
			"Approval_Assertion_Verified": true,
			"Approval_Authenticated_At": "2026-12-12T09:29:00Z",
			"Grant_ID": "grant-1",
			"Grant_Type": "LOCAL_GRANT",
			"Local_Grant_Status": "VERIFIED",
			"Auto_Sign": true,
			"Decision": "APPROVE",
			"Device_UUID": "33333333-3333-4333-8333-333333333333",
			"Reason": "internal prose"
		}`),
	}

	raw, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatalf("ProjectEvent: %v", err)
	}
	var projected map[string]any
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatalf("projected payload is not valid JSON: %v (%s)", err, raw)
	}

	for _, key := range []string{
		"Status", "Revision", "Decision", "Device_UUID", "Reason",
	} {
		if _, present := projected[key]; present {
			t.Fatalf("internal key %q leaked into projected payload: %s", key, raw)
		}
	}
	wantContract := map[string]any{
		"Approval_Assertion_Verified": true,
		"Approval_Authenticated_At":   "2026-12-12T09:29:00Z",
		"Grant_ID":                    "grant-1",
		"Grant_Type":                  "LOCAL_GRANT",
		"Local_Grant_Status":          "VERIFIED",
		"Auto_Sign":                   true,
	}
	for key, want := range wantContract {
		if got := projected[key]; got != want {
			t.Fatalf("contract key %q = %v, want preserved %v (payload: %s)", key, got, want, raw)
		}
	}

	wantEnvelope := map[string]any{
		"SchemaVersion": "1.0",
		"EventID":       event.EventID,
		"RequestID":     event.RequestID,
		"EventType":     string(event.EventType),
		"EventTime":     eventTime.Format(time.RFC3339Nano),
		"RecordedAt":    recordedAt.Format(time.RFC3339Nano),
	}
	for key, want := range wantEnvelope {
		if got := projected[key]; got != want {
			t.Fatalf("envelope %s = %v, want %v", key, got, want)
		}
	}
	if projected["Subject_UUID"] != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("contract payload key Subject_UUID = %v, want preserved", projected["Subject_UUID"])
	}
	if projected["Subject_Account"] != "alice@corp.example.com" {
		t.Fatalf("contract payload key Subject_Account = %v, want preserved", projected["Subject_Account"])
	}
}

func TestProjectEventRejectsNonObjectPayload(t *testing.T) {
	event := audit.Event{
		EventID:   "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		RequestID: "11111111-1111-4111-8111-111111111111",
		EventType: audit.EventTypeRequestReceived,
		Payload:   []byte(`["not", "an", "object"]`),
	}
	if _, err := audit.ProjectEvent(event); err == nil {
		t.Fatal("ProjectEvent accepted a JSON array payload, want error")
	}
}

func TestContractPayloadKeysAreSorted(t *testing.T) {
	keys := audit.ContractPayloadKeys()
	if len(keys) == 0 {
		t.Fatal("ContractPayloadKeys is empty")
	}
	if !sort.StringsAreSorted(keys) {
		t.Fatalf("ContractPayloadKeys is not sorted: %v", keys)
	}
}

// T115: v1.3.0 events recorded Approval_Method=LOCAL_GRANT without Auto_Sign or
// LocalGrant grant fields. Projection/export must preserve them (there is no
// reverse Auto_Sign=true conditional), so legacy WORM records remain readable.
func TestProjectEventPreservesLegacyLocalGrantWithoutAutoSign(t *testing.T) {
	eventTime := time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC)
	event := audit.Event{
		EventID:    "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		RequestID:  "11111111-1111-4111-8111-111111111111",
		EventType:  audit.EventTypeApprovalGranted,
		EventTime:  eventTime,
		RecordedAt: eventTime,
		Payload: []byte(`{
			"Approval_Method": "LOCAL_GRANT",
			"ApprovedAt": "2026-12-15T08:00:09Z",
			"Approver_Account": "alice@corp.example.com",
			"Approver_Device_UUID": "22222222-2222-4222-8222-222222222222",
			"Approver_UUID": "11111111-1111-4111-8111-111111111111"
		}`),
	}
	raw, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatalf("ProjectEvent legacy: %v", err)
	}
	var projected map[string]any
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatal(err)
	}
	if projected["Approval_Method"] != "LOCAL_GRANT" {
		t.Fatalf("Approval_Method = %v, want LOCAL_GRANT", projected["Approval_Method"])
	}
	for _, key := range []string{"Auto_Sign", "Grant_ID", "Grant_Type", "Local_Grant_Status"} {
		if _, ok := projected[key]; ok {
			t.Fatalf("legacy event must not invent %s: %s", key, raw)
		}
	}
}
