package audit_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

var t135ActivationKeys = []string{
	"Activation_Mode",
	"Activation_Reason",
	"Activation_Result",
	"Break_Glass_Entitlement_ID",
	"Cached_Certificate_Serial",
	"Explicit_Confirmed",
	"Failure_Reason",
	"Reauth_Method",
	"Reauthenticated",
}

func t135ProjectionEvent(payload string, version int) audit.Event {
	at := time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC)
	return audit.Event{
		EventID:           "a1b2c3d4-e5f6-4789-8abc-def012345678",
		SchemaVersion:     audit.SchemaVersion,
		RequestID:         "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0123",
		EventType:         audit.EventTypeBreakGlassActivation,
		EventTime:         at,
		RecordedAt:        at,
		ProjectionVersion: version,
		Payload:           []byte(payload),
	}
}

const t135ActivationPayload = `{
	"Subject_UUID": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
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
	"Request_Origin": "BREAK_GLASS",
	"Certificate_Purpose": "BREAK_GLASS_CACHE",
	"PublicKey_Fingerprint_SHA256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
	"Approval_Assertion_Verified": true,
	"Approval_Authenticated_At": "2026-12-15T08:00:09Z",
	"Auto_Sign": true,
	"Grant_ID": "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b",
	"Grant_Type": "LOCAL_GRANT",
	"Local_Grant_Status": "VERIFIED",
	"Activation_Mode": "OFFLINE",
	"Activation_Reason": "Primary CA outage; emergency maintenance access",
	"Activation_Result": "SUCCEEDED",
	"Break_Glass_Entitlement_ID": "bge-2026-12-15-001",
	"Cached_Certificate_Serial": "1844674407370955162",
	"Explicit_Confirmed": true,
	"Failure_Reason": "not-included-when-succeeded",
	"Reauth_Method": "WINDOWS_HELLO",
	"Reauthenticated": true,
	"InternalOnly": "must-not-leak"
}`

func t135Project(t *testing.T, version int, payload string) map[string]any {
	t.Helper()
	raw, err := audit.ProjectEvent(t135ProjectionEvent(payload, version))
	if err != nil {
		t.Fatalf("ProjectEvent v%d: %v", version, err)
	}
	var projected map[string]any
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatal(err)
	}
	return projected
}

func TestT135ProjectionVersionsFreezeV13V14AndAddV15(t *testing.T) {
	v1 := t135Project(t, audit.ProjectionVersionLegacy, t135ActivationPayload)
	v2 := t135Project(t, audit.ProjectionVersionV14, t135ActivationPayload)
	v3 := t135Project(t, audit.ProjectionVersionCurrent, t135ActivationPayload)
	unset := t135Project(t, 0, t135ActivationPayload)

	v14Keys := []string{
		"Approval_Assertion_Verified", "Approval_Authenticated_At",
		"Auto_Sign", "Grant_ID", "Grant_Type", "Local_Grant_Status",
	}
	for _, key := range append(append([]string{}, v14Keys...), t135ActivationKeys...) {
		if _, ok := v1[key]; ok {
			t.Fatalf("v1 projection kept %s: %v", key, v1)
		}
	}
	if v1["Subject_UUID"] != "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f" {
		t.Fatalf("v1 projection dropped legacy field: %v", v1)
	}

	for _, key := range v14Keys {
		if _, ok := v2[key]; !ok {
			t.Fatalf("v2 projection dropped %s: %v", key, v2)
		}
	}
	for _, key := range t135ActivationKeys {
		if _, ok := v2[key]; ok {
			t.Fatalf("v2 projection kept v1.5 activation field %s: %v", key, v2)
		}
		if _, ok := v3[key]; !ok {
			t.Fatalf("v3 projection dropped v1.5 activation field %s: %v", key, v3)
		}
		if _, ok := unset[key]; !ok {
			t.Fatalf("zero-value projection did not default to v3 (%s missing): %v", key, unset)
		}
	}
	for _, key := range v14Keys {
		if _, ok := v3[key]; !ok {
			t.Fatalf("v3 projection dropped v1.4 field %s: %v", key, v3)
		}
	}
	if _, ok := v3["InternalOnly"]; ok {
		t.Fatalf("v3 projection leaked internal field: %v", v3)
	}
	if got := v3["Break_Glass_Entitlement_ID"]; got != "bge-2026-12-15-001" {
		t.Fatalf("v3 Break_Glass_Entitlement_ID = %v", got)
	}
	if got := v3["Reauthenticated"]; got != true {
		t.Fatalf("v3 Reauthenticated = %v", got)
	}
}

func TestT135NormalizeProjectionVersion(t *testing.T) {
	cases := map[int]int{
		0: 3,
		1: audit.ProjectionVersionLegacy,
		2: audit.ProjectionVersionV14,
		3: audit.ProjectionVersionCurrent,
	}
	for input, want := range cases {
		got, err := audit.NormalizeProjectionVersion(input)
		if err != nil {
			t.Fatalf("NormalizeProjectionVersion(%d): %v", input, err)
		}
		if got != want {
			t.Fatalf("NormalizeProjectionVersion(%d) = %d, want %d", input, got, want)
		}
	}
	for _, input := range []int{4, -1, 9} {
		if _, err := audit.NormalizeProjectionVersion(input); err == nil {
			t.Fatalf("NormalizeProjectionVersion accepted unknown version %d", input)
		}
	}
}

func TestT135HistoricalProjectionHashesIgnoreV15Fields(t *testing.T) {
	mutated := strings.Replace(t135ActivationPayload,
		`"Activation_Reason": "Primary CA outage; emergency maintenance access"`,
		`"Activation_Reason": "changed historical activation text"`, 1)
	if mutated == t135ActivationPayload {
		t.Fatal("test mutation did not apply")
	}
	for _, version := range []int{audit.ProjectionVersionLegacy, audit.ProjectionVersionV14} {
		base, err := audit.ProjectEvent(t135ProjectionEvent(t135ActivationPayload, version))
		if err != nil {
			t.Fatal(err)
		}
		changed, err := audit.ProjectEvent(t135ProjectionEvent(mutated, version))
		if err != nil {
			t.Fatal(err)
		}
		if string(base) != string(changed) {
			t.Fatalf("v%d projection/hash changed when only v1.5 activation fields changed", version)
		}
	}
	baseHash, err := audit.RecordHash(mustProjectV3(t, t135ActivationPayload), audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	changedHash, err := audit.RecordHash(mustProjectV3(t, mutated), audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	if baseHash == changedHash {
		t.Fatal("v3 projection hash did not change with activation fields")
	}
}

func mustProjectV3(t *testing.T, payload string) []byte {
	t.Helper()
	raw, err := audit.ProjectEvent(t135ProjectionEvent(payload, audit.ProjectionVersionCurrent))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestT135ExportPreservesBreakGlassActivationFields(t *testing.T) {
	at := time.Date(2026, 12, 15, 8, 0, 9, 0, time.UTC)
	validActivationPayload := strings.Replace(t135ActivationPayload,
		`"Activation_Result": "SUCCEEDED"`, `"Activation_Result": "FAILED"`, 1)
	validActivationPayload = strings.Replace(validActivationPayload,
		`"Auto_Sign": true`, `"Auto_Sign": false`, 1)
	if validActivationPayload == t135ActivationPayload ||
		strings.Contains(validActivationPayload, `"Activation_Result": "SUCCEEDED"`) ||
		strings.Contains(validActivationPayload, `"Auto_Sign": true`) {
		t.Fatal("test activation payload replacement did not apply")
	}
	event := t135ProjectionEvent(validActivationPayload, audit.ProjectionVersionCurrent)
	event.EventTime = at
	event.RecordedAt = at
	event.PrevRecordHash = audit.GenesisHash
	projected, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := audit.RecordHash(projected, audit.GenesisHash)
	if err != nil {
		t.Fatal(err)
	}
	event.RecordHash = hash
	projected, err = audit.ProjectEvent(event)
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
		HeadHash:       hash,
		EventCount:     1,
	}
	headerLine, err := audit.EncodeExportHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	recordLine, err := audit.EncodeExportRecord(audit.ExportRecord{
		RecordType:     audit.ExportRecordTypeEvent,
		Event:          projected,
		ChainSeq:       1,
		PrevRecordHash: audit.GenesisHash,
		RecordHash:     hash,
	})
	if err != nil {
		t.Fatal(err)
	}
	file, err := audit.ReadExportFile(strings.NewReader(string(append(headerLine, recordLine...))), "")
	if err != nil {
		t.Fatalf("ReadExportFile: %v", err)
	}
	if len(file.Records) != 1 {
		t.Fatalf("records = %d, want 1", len(file.Records))
	}
	var exported map[string]any
	if err := json.Unmarshal(file.Records[0].Event, &exported); err != nil {
		t.Fatal(err)
	}
	for _, key := range t135ActivationKeys {
		if _, ok := exported[key]; !ok {
			t.Fatalf("export missing activation field %s: %s", key, file.Records[0].Event)
		}
	}
	if exported["Break_Glass_Entitlement_ID"] != "bge-2026-12-15-001" ||
		exported["Activation_Reason"] != "Primary CA outage; emergency maintenance access" {
		t.Fatalf("export changed activation values: %s", file.Records[0].Event)
	}
}
