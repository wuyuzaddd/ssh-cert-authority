package audit

import (
	"encoding/json"
	"fmt"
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

var contractPayloadKeySet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(contractPayloadKeys))
	for _, key := range contractPayloadKeys {
		set[key] = struct{}{}
	}
	return set
}()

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
	projected := make(map[string]any, len(contractPayloadKeys))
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
			if _, ok := contractPayloadKeySet[key]; ok {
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
	projected["EventID"] = event.EventID
	projected["RequestID"] = event.RequestID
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
