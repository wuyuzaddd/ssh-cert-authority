package audit_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// T121: projection_version=1 freezes the pre-T115 allowlist. All six v1.4.0
// fields (including the approval trust pair) must stay out of the preimage even
// when the old payload carried them.
func TestT121ProjectionVersionV1DropsAllSixV14Fields(t *testing.T) {
	event := audit.Event{
		EventID:           "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		SchemaVersion:     "1.0",
		RequestID:         "11111111-1111-4111-8111-111111111111",
		EventType:         audit.EventTypeApprovalGranted,
		EventTime:         time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC),
		RecordedAt:        time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC),
		ProjectionVersion: audit.ProjectionVersionLegacy,
		Payload: []byte(`{
			"Subject_UUID": "22222222-2222-4222-8222-222222222222",
			"Approval_Assertion_Verified": true,
			"Approval_Authenticated_At": "2026-12-15T08:00:09Z",
			"Auto_Sign": true,
			"Grant_ID": "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
			"Grant_Type": "LOCAL_GRANT",
			"Local_Grant_Status": "VERIFIED"
		}`),
	}
	rawV1, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatalf("ProjectEvent v1: %v", err)
	}
	var v1 map[string]any
	if err := json.Unmarshal(rawV1, &v1); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"Approval_Assertion_Verified", "Approval_Authenticated_At",
		"Auto_Sign", "Grant_ID", "Grant_Type", "Local_Grant_Status",
	} {
		if _, ok := v1[key]; ok {
			t.Fatalf("v1 projection kept %s: %s", key, rawV1)
		}
	}
	if v1["Subject_UUID"] != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("v1 projection dropped pre-T115 field: %s", rawV1)
	}

	event.ProjectionVersion = audit.ProjectionVersionV14
	rawV2, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatalf("ProjectEvent v2: %v", err)
	}
	var v2 map[string]any
	if err := json.Unmarshal(rawV2, &v2); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"Approval_Assertion_Verified", "Approval_Authenticated_At",
		"Auto_Sign", "Grant_ID", "Grant_Type", "Local_Grant_Status",
	} {
		if _, ok := v2[key]; !ok {
			t.Fatalf("v2 projection dropped %s: %s", key, rawV2)
		}
	}
}

func TestT121ProjectEventRejectsUnknownProjectionVersion(t *testing.T) {
	event := audit.Event{
		EventID:           "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		RequestID:         "11111111-1111-4111-8111-111111111111",
		EventType:         audit.EventTypeRequestReceived,
		EventTime:         time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC),
		RecordedAt:        time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC),
		ProjectionVersion: 9,
		Payload:           []byte(`{"Subject_UUID":"22222222-2222-4222-8222-222222222222"}`),
	}
	if _, err := audit.ProjectEvent(event); err == nil {
		t.Fatal("ProjectEvent accepted unknown projection_version=9")
	}
}

// T121: a pre-upgrade v1 row with schema-invalid v1.4 field combinations still
// verifies with its old hash, and a new v2 row links onto it without changing
// the legacy preimage.
func TestT121LegacyV1ChainContinuesIntoV2(t *testing.T) {
	legacy := audit.Event{
		EventID:           "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		SchemaVersion:     "1.0",
		RequestID:         "11111111-1111-4111-8111-111111111111",
		EventType:         audit.EventTypeIssuanceFailed,
		EventTime:         time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC),
		RecordedAt:        time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC),
		ProjectionVersion: audit.ProjectionVersionLegacy,
		Payload: []byte(`{
			"Subject_UUID": "22222222-2222-4222-8222-222222222222",
			"Approval_Assertion_Verified": "not-a-boolean",
			"Approval_Authenticated_At": "not-a-timestamp",
			"Auto_Sign": true,
			"Grant_ID": "not-a-uuid",
			"Grant_Type": "BOGUS",
			"Local_Grant_Status": "REJECTED:bad reason"
		}`),
		ChainSeq:       1,
		PrevRecordHash: audit.GenesisHash,
	}
	legacyProjected, err := audit.ProjectEvent(legacy)
	if err != nil {
		t.Fatalf("project legacy: %v", err)
	}
	legacyHash, err := audit.RecordHash(legacyProjected, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	legacy.RecordHash = legacyHash

	current := audit.Event{
		EventID:           "7f9619ff-8b86-4c8f-a3f5-2b7c1e9d0124",
		SchemaVersion:     "1.0",
		RequestID:         "11111111-1111-4111-8111-111111111111",
		EventType:         audit.EventTypeIssuanceFailed,
		EventTime:         time.Date(2026, 12, 15, 8, 0, 10, 0, time.UTC),
		RecordedAt:        time.Date(2026, 12, 15, 8, 0, 10, 0, time.UTC),
		ProjectionVersion: audit.ProjectionVersionCurrent,
		Payload: []byte(`{
			"Subject_UUID": "22222222-2222-4222-8222-222222222222",
			"Grant_ID": "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
			"Grant_Type": "LOCAL_GRANT",
			"Local_Grant_Status": "REJECTED:EXPIRED"
		}`),
		ChainSeq:       2,
		PrevRecordHash: legacyHash,
	}
	currentProjected, err := audit.ProjectEvent(current)
	if err != nil {
		t.Fatalf("project current: %v", err)
	}
	currentHash, err := audit.RecordHash(currentProjected, legacyHash)
	if err != nil {
		t.Fatal(err)
	}
	current.RecordHash = currentHash

	events := []audit.Event{legacy, current}
	if issue := audit.VerifyChain(events, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("mixed v1/v2 chain failed verification: %v", issue)
	}

	// Changing the v1 row's payload only in a dropped v1.4 field must not change
	// its hash; that is the frozen-preimage guarantee for pre-upgrade rows.
	legacyMutated := legacy
	legacyMutated.Payload = []byte(`{
		"Subject_UUID": "22222222-2222-4222-8222-222222222222",
		"Auto_Sign": false,
		"Grant_ID": "another-invalid"
	}`)
	mutatedProjected, err := audit.ProjectEvent(legacyMutated)
	if err != nil {
		t.Fatal(err)
	}
	mutatedHash, err := audit.RecordHash(mutatedProjected, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	if mutatedHash != legacyHash {
		t.Fatalf("legacy v1 hash changed when only v1.4 fields changed: got %s want %s",
			mutatedHash, legacyHash)
	}
}

// T121: a WORM export file written before T115 contains the v1-projected event
// and its old record hash. The offline verifier must still accept it, and a new
// v2 export file must chain after it.
func TestT121PreUpgradeWormExportStillVerifies(t *testing.T) {
	eventTime := time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC)
	legacy := audit.Event{
		EventID:           "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		SchemaVersion:     "1.0",
		RequestID:         "11111111-1111-4111-8111-111111111111",
		EventType:         audit.EventTypeApprovalGranted,
		EventTime:         eventTime,
		RecordedAt:        eventTime,
		ProjectionVersion: audit.ProjectionVersionLegacy,
		Payload: []byte(`{
			"Subject_UUID": "22222222-2222-4222-8222-222222222222",
			"Subject_Account": "alice@example.com",
			"Subject_Type": "HUMAN",
			"ConnectionMode": "DIRECT",
			"Initiator_UUID": "c0000000-0000-4000-8000-000000000001",
			"Initiator_Hostname": "cli-alice",
			"Initiator_IP": "10.0.0.10",
			"Target_UUID": "80000000-0000-4000-8000-000000000001",
			"Target_Hostname": "prod-db",
			"Target_IP": "10.0.0.20",
			"App_Context": "ssh",
			"App_Context_Source": "DECLARED",
			"Principals": ["alice"],
			"TTL_Seconds": 300,
			"Request_Origin": "CLI",
			"Approver_UUID": "22222222-2222-4222-8222-222222222222",
			"Approver_Account": "alice@example.com",
			"Approval_Method": "LOCAL_GRANT",
			"ApprovedAt": "2026-12-15T08:00:09Z",
			"Auto_Sign": true,
			"Grant_ID": "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
			"Grant_Type": "LOCAL_GRANT",
			"Local_Grant_Status": "VERIFIED"
		}`),
		ChainSeq:       1,
		PrevRecordHash: audit.GenesisHash,
	}
	projectedV1, err := audit.ProjectEvent(legacy)
	if err != nil {
		t.Fatal(err)
	}
	hashV1, err := audit.RecordHash(projectedV1, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	legacy.RecordHash = hashV1
	projectedV1, err = audit.ProjectEvent(legacy)
	if err != nil {
		t.Fatal(err)
	}
	header := audit.ExportHeader{
		FormatVersion:  audit.ExportFormatVersion,
		RecordType:     audit.ExportRecordTypeAnchorHeader,
		Source:         audit.ExportSourceCA,
		StartSeq:       1,
		EndSeq:         1,
		PrevRecordHash: audit.GenesisHash,
		HeadHash:       hashV1,
		EventCount:     1,
	}
	headerLine, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	recordLine, err := audit.EncodeExportRecord(audit.ExportRecord{
		RecordType:     audit.ExportRecordTypeEvent,
		Event:          projectedV1,
		ChainSeq:       1,
		PrevRecordHash: audit.GenesisHash,
		RecordHash:     hashV1,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(append(headerLine, recordLine...))
	file, err := audit.ReadExportFile(strings.NewReader(body), "")
	if err != nil {
		t.Fatalf("pre-upgrade WORM file failed verification: %v", err)
	}
	if len(file.Records) != 1 || file.Header.HeadHash != hashV1 {
		t.Fatalf("pre-upgrade file = %+v", file)
	}

	// A post-upgrade v2 export must link onto the pre-upgrade file's head.
	current := audit.Event{
		EventID:           "7f9619ff-8b86-4c8f-a3f5-2b7c1e9d0124",
		SchemaVersion:     "1.0",
		RequestID:         "11111111-1111-4111-8111-111111111111",
		EventType:         audit.EventTypeIssuanceFailed,
		EventTime:         eventTime.Add(time.Second),
		RecordedAt:        eventTime.Add(time.Second),
		ProjectionVersion: audit.ProjectionVersionCurrent,
		Payload: []byte(`{
			"Subject_UUID": "22222222-2222-4222-8222-222222222222",
			"Subject_Account": "alice@example.com",
			"Subject_Type": "HUMAN",
			"ConnectionMode": "DIRECT",
			"Initiator_UUID": "c0000000-0000-4000-8000-000000000001",
			"Initiator_Hostname": "cli-alice",
			"Initiator_IP": "10.0.0.10",
			"Target_UUID": "80000000-0000-4000-8000-000000000001",
			"Target_Hostname": "prod-db",
			"Target_IP": "10.0.0.20",
			"App_Context": "ssh",
			"App_Context_Source": "DECLARED",
			"Principals": ["alice"],
			"TTL_Seconds": 300,
			"Request_Origin": "CLI",
			"Grant_ID": "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
			"Grant_Type": "LOCAL_GRANT",
			"Local_Grant_Status": "REJECTED:EXPIRED"
		}`),
		ChainSeq:       2,
		PrevRecordHash: hashV1,
	}
	projectedV2, err := audit.ProjectEvent(current)
	if err != nil {
		t.Fatal(err)
	}
	hashV2, err := audit.RecordHash(projectedV2, hashV1)
	if err != nil {
		t.Fatal(err)
	}
	current.RecordHash = hashV2
	projectedV2, err = audit.ProjectEvent(current)
	if err != nil {
		t.Fatal(err)
	}
	header2 := audit.ExportHeader{
		FormatVersion:  audit.ExportFormatVersion,
		RecordType:     audit.ExportRecordTypeAnchorHeader,
		Source:         audit.ExportSourceCA,
		StartSeq:       2,
		EndSeq:         2,
		PrevRecordHash: hashV1,
		HeadHash:       hashV2,
		EventCount:     1,
	}
	headerLine2, err := audit.EncodeExportHeader(header2)
	if err != nil {
		t.Fatal(err)
	}
	recordLine2, err := audit.EncodeExportRecord(audit.ExportRecord{
		RecordType:     audit.ExportRecordTypeEvent,
		Event:          projectedV2,
		ChainSeq:       2,
		PrevRecordHash: hashV1,
		RecordHash:     hashV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	file2, err := audit.ReadExportFile(strings.NewReader(string(append(headerLine2, recordLine2...))), "")
	if err != nil {
		t.Fatalf("post-upgrade v2 WORM file failed verification: %v", err)
	}
	if issue := audit.VerifyExportChain([]*audit.ExportFile{file, file2}, audit.GenesisAnchor()); issue != nil {
		t.Fatalf("v1/v2 export files are not a continuous chain: %v", issue)
	}
}
