package audit

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// contractPayloadKeys is the frozen set of top-level AuditEvent properties from
// schemas/audit-event.schema.json. The outbox payload is an internal shape with
// extra fields (Status, Revision, approval trust evidence, grant metadata and
// so on); the schema uses additionalProperties:false, so S7 must project the
// row through this allowlist before forwarding it to WORM/SIEM.
//
// TestAuditContractPayloadKeysMatchSchema in internal/api fails when this list
// drifts from the contract.
var contractPayloadKeys = []string{
	"Activation_Mode",
	"Activation_Reason",
	"Activation_Result",
	"App_Context",
	"App_Context_Source",
	"Approval_Assertion_Verified",
	"Approval_Authenticated_At",
	"Approval_Method",
	"ApprovedAt",
	"Approver_Account",
	"Approver_Device_UUID",
	"Approver_UUID",
	"AttemptedAt",
	"Attestation",
	"Attestation_Verified",
	"Auto_Sign",
	"Break_Glass_Entitlement_ID",
	"CA_Key_ID",
	"Cached_Certificate_Serial",
	"Certificate_Key_ID",
	"Certificate_Purpose",
	"Certificate_Serial",
	"Certificate_Valid_After",
	"Certificate_Valid_Before",
	"ConnectionMode",
	"Decision_Reason",
	"Declared_IP_Class",
	"Declared_Initiator_IP",
	"Declared_TransportHop_IP",
	"Effective_Public_IP",
	"EventID",
	"EventTime",
	"EventType",
	"Explicit_Confirmed",
	"Failure_Reason",
	"Grant_ID",
	"Grant_Type",
	"IP_Resolution",
	"Initiator_Account",
	"Initiator_Hostname",
	"Initiator_IP",
	"Initiator_Platform",
	"Initiator_UUID",
	"Local_Grant_Status",
	"Observed_IP_Class",
	"Observed_Source_IP",
	"Policy_Decision",
	"Policy_ID",
	"Policy_Reasons",
	"Prev_Record_Hash",
	"Principals",
	"PublicKey_Algorithm",
	"PublicKey_Fingerprint_SHA256",
	"Reauth_Method",
	"Reauthenticated",
	"Record_Hash",
	"RecordedAt",
	"Remembered_Authorization",
	"RequestID",
	"Request_Origin",
	"Routing_Denial_Reason",
	"SchemaVersion",
	"Subject_Account",
	"Subject_Owner_UUID",
	"Subject_Type",
	"Subject_UUID",
	"TTL_Seconds",
	"Target_Hostname",
	"Target_IP",
	"Target_UUID",
	"TransportHop_Hostname",
	"TransportHop_IP",
	"TransportHop_Session_ID",
	"TransportHop_UUID",
}

// legacyContractPayloadKeys is the frozen pre-T115 (contract v1.3.0)
// allowlist. It must never grow: it excludes all six v1.4.0 fields
// (Approval_Assertion_Verified, Approval_Authenticated_At, Auto_Sign, Grant_ID,
// Grant_Type, Local_Grant_Status) and all nine v1.5.0 BreakGlass activation
// fields so historical record hashes stay reproducible. Do not derive this
// from contractPayloadKeys.
var legacyContractPayloadKeys = []string{
	"App_Context",
	"App_Context_Source",
	"Approval_Method",
	"ApprovedAt",
	"Approver_Account",
	"Approver_Device_UUID",
	"Approver_UUID",
	"AttemptedAt",
	"Attestation",
	"Attestation_Verified",
	"CA_Key_ID",
	"Certificate_Key_ID",
	"Certificate_Purpose",
	"Certificate_Serial",
	"Certificate_Valid_After",
	"Certificate_Valid_Before",
	"ConnectionMode",
	"Decision_Reason",
	"Declared_IP_Class",
	"Declared_Initiator_IP",
	"Declared_TransportHop_IP",
	"Effective_Public_IP",
	"EventID",
	"EventTime",
	"EventType",
	"IP_Resolution",
	"Initiator_Account",
	"Initiator_Hostname",
	"Initiator_IP",
	"Initiator_Platform",
	"Initiator_UUID",
	"Observed_IP_Class",
	"Observed_Source_IP",
	"Policy_Decision",
	"Policy_ID",
	"Policy_Reasons",
	"Prev_Record_Hash",
	"Principals",
	"PublicKey_Algorithm",
	"PublicKey_Fingerprint_SHA256",
	"Record_Hash",
	"RecordedAt",
	"Remembered_Authorization",
	"RequestID",
	"Request_Origin",
	"Routing_Denial_Reason",
	"SchemaVersion",
	"Subject_Account",
	"Subject_Owner_UUID",
	"Subject_Type",
	"Subject_UUID",
	"TTL_Seconds",
	"Target_Hostname",
	"Target_IP",
	"Target_UUID",
	"TransportHop_Hostname",
	"TransportHop_IP",
	"TransportHop_Session_ID",
	"TransportHop_UUID",
}

// v14ContractPayloadKeys is the frozen T115/T121 (contract v1.4.0) allowlist.
// It adds the six v1.4.0 approval/LocalGrant fields to the legacy allowlist and
// must never grow: every v1.5.0 BreakGlass activation field stays out so rows
// hashed with projection_version=2 remain reproducible. Do not derive this from
// contractPayloadKeys.
var v14ContractPayloadKeys = []string{
	"App_Context",
	"App_Context_Source",
	"Approval_Assertion_Verified",
	"Approval_Authenticated_At",
	"Approval_Method",
	"ApprovedAt",
	"Approver_Account",
	"Approver_Device_UUID",
	"Approver_UUID",
	"AttemptedAt",
	"Attestation",
	"Attestation_Verified",
	"Auto_Sign",
	"CA_Key_ID",
	"Certificate_Key_ID",
	"Certificate_Purpose",
	"Certificate_Serial",
	"Certificate_Valid_After",
	"Certificate_Valid_Before",
	"ConnectionMode",
	"Decision_Reason",
	"Declared_IP_Class",
	"Declared_Initiator_IP",
	"Declared_TransportHop_IP",
	"Effective_Public_IP",
	"EventID",
	"EventTime",
	"EventType",
	"Grant_ID",
	"Grant_Type",
	"IP_Resolution",
	"Initiator_Account",
	"Initiator_Hostname",
	"Initiator_IP",
	"Initiator_Platform",
	"Initiator_UUID",
	"Local_Grant_Status",
	"Observed_IP_Class",
	"Observed_Source_IP",
	"Policy_Decision",
	"Policy_ID",
	"Policy_Reasons",
	"Prev_Record_Hash",
	"Principals",
	"PublicKey_Algorithm",
	"PublicKey_Fingerprint_SHA256",
	"Record_Hash",
	"RecordedAt",
	"Remembered_Authorization",
	"RequestID",
	"Request_Origin",
	"Routing_Denial_Reason",
	"SchemaVersion",
	"Subject_Account",
	"Subject_Owner_UUID",
	"Subject_Type",
	"Subject_UUID",
	"TTL_Seconds",
	"Target_Hostname",
	"Target_IP",
	"Target_UUID",
	"TransportHop_Hostname",
	"TransportHop_IP",
	"TransportHop_Session_ID",
	"TransportHop_UUID",
}

func keySet(keys []string) map[string]struct{} {
	set := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		set[key] = struct{}{}
	}
	return set
}

var (
	contractPayloadKeySet       = keySet(contractPayloadKeys)
	v14ContractPayloadKeySet    = keySet(v14ContractPayloadKeys)
	legacyContractPayloadKeySet = keySet(legacyContractPayloadKeys)
)

// NormalizeProjectionVersion resolves the zero-value default to the current
// projection and rejects unknown versions fail closed.
func NormalizeProjectionVersion(version int) (int, error) {
	switch version {
	case 0:
		return ProjectionVersionCurrent, nil
	case ProjectionVersionLegacy, ProjectionVersionV14, ProjectionVersionCurrent:
		return version, nil
	default:
		return 0, fmt.Errorf("unknown audit projection_version %d", version)
	}
}

// ContractPayloadKeys returns the sorted top-level AuditEvent property names
// that ProjectEvent preserves. Callers/tests can compare it with the frozen
// schema without parsing the contract at runtime.
func ContractPayloadKeys() []string {
	keys := make([]string, len(contractPayloadKeys))
	copy(keys, contractPayloadKeys)
	return keys
}

// ProjectEvent flattens one internal outbox record into the contract AuditEvent
// shape. Envelope fields always come from the Event row (SchemaVersion defaults
// to SchemaVersion), and payload keys outside the contract allowlist are
// dropped. The result is canonical JSON suitable for the S7 forwarder.
func ProjectEvent(event Event) ([]byte, error) {
	version, err := NormalizeProjectionVersion(event.ProjectionVersion)
	if err != nil {
		return nil, fmt.Errorf("project audit event %s: %w", event.EventID, err)
	}
	allowedKeys := contractPayloadKeySet
	allowedKeyList := contractPayloadKeys
	switch version {
	case ProjectionVersionLegacy:
		allowedKeys = legacyContractPayloadKeySet
		allowedKeyList = legacyContractPayloadKeys
	case ProjectionVersionV14:
		allowedKeys = v14ContractPayloadKeySet
		allowedKeyList = v14ContractPayloadKeys
	}
	projected := make(map[string]any, len(allowedKeyList))
	if len(event.Payload) > 0 {
		value, err := decodeCanonicalValue(event.Payload)
		if err != nil {
			return nil, fmt.Errorf("decode audit payload for %s: %w", event.EventID, err)
		}
		payload, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("decode audit payload for %s: payload is not an object", event.EventID)
		}
		for key, value := range payload {
			if _, ok := allowedKeys[key]; ok {
				projected[key] = value
			}
		}
	}

	// Chain metadata always comes from the stored columns. A client payload may
	// carry stale values (or attempt to choose its own predecessor); the
	// projection must never let those override the server chain.
	delete(projected, "Prev_Record_Hash")
	delete(projected, "Record_Hash")
	if event.PrevRecordHash != "" {
		projected["Prev_Record_Hash"] = event.PrevRecordHash
	}
	if event.RecordHash != "" {
		projected["Record_Hash"] = event.RecordHash
	}

	schemaVersion := event.SchemaVersion
	if schemaVersion == "" {
		schemaVersion = SchemaVersion
	}
	projected["SchemaVersion"] = schemaVersion
	eventID, err := signedIdentifier("EventID", projected, event.EventID)
	if err != nil {
		return nil, fmt.Errorf("project audit event %s: %w", event.EventID, err)
	}
	requestID, err := signedIdentifier("RequestID", projected, event.RequestID)
	if err != nil {
		return nil, fmt.Errorf("project audit event %s: %w", event.EventID, err)
	}
	projected["EventID"] = eventID
	projected["RequestID"] = requestID
	projected["EventType"] = string(event.EventType)
	// timestamptz stores microseconds. Hash and export the same precision the
	// database can round-trip, otherwise a restart-time backfill would compute a
	// different hash for a record written with nanosecond clock precision.
	projected["EventTime"] = event.EventTime.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	projected["RecordedAt"] = event.RecordedAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)

	encoded, err := json.Marshal(projected)
	if err != nil {
		return nil, fmt.Errorf("encode projected audit event %s: %w", event.EventID, err)
	}
	return encoded, nil
}

// signedIdentifier resolves one UUID envelope field. A device signs its payload
// with the exact UUID text it chose, and the contract accepts uppercase UUIDs.
// audit_events.event_id/request_id are uuid columns, so a Postgres read returns
// the canonical lowercase text even when the signed payload (jsonb) keeps its
// original case. The payload is therefore the authority for the projected text,
// while the column is an independent check of the same UUID value. Using the
// column text verbatim would make the append-time and backfill-time hashes
// differ, breaking the chain. CA payloads that do not carry the field fall back
// to the stored column.
func signedIdentifier(field string, payload map[string]any, column string) (string, error) {
	value, ok := payload[field]
	if !ok {
		return column, nil
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", field)
	}
	if text == "" {
		return column, nil
	}
	if column == "" {
		return text, nil
	}
	if !SameUUIDValue(text, column) {
		return "", fmt.Errorf("%s %q is a different UUID than the stored value %q", field, text, column)
	}
	return text, nil
}

// SameUUIDValue compares two UUID strings by their 16-byte value, never by the
// text's case. The contract only allows canonical hyphenated UUIDs, but
// stripping hyphens and hex-decoding also keeps the comparison honest for the
// internal payloads that are not schema-validated at the S7 boundary.
func SameUUIDValue(left, right string) bool {
	if left == right {
		return true
	}
	l, lok := parseUUIDValue(left)
	r, rok := parseUUIDValue(right)
	return lok && rok && l == r
}

// UUIDValueKey returns a map key that is equal for every text spelling of the
// same UUID value. It is used where records are grouped by a UUID, for example
// duplicate batch detection across export files. A value that is not a UUID
// falls back to its text, so callers never collapse unrelated strings.
func UUIDValueKey(text string) string {
	value, ok := parseUUIDValue(text)
	if !ok {
		return text
	}
	return string(value[:])
}

func parseUUIDValue(text string) ([16]byte, bool) {
	var value [16]byte
	compact := strings.ReplaceAll(text, "-", "")
	if len(compact) != 32 {
		return value, false
	}
	decoded, err := hex.DecodeString(compact)
	if err != nil {
		return value, false
	}
	copy(value[:], decoded)
	return value, true
}
