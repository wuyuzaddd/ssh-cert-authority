package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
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

	sortedContractPayloadKeys       = sortedUTF16Keys(contractPayloadKeys)
	sortedV14ContractPayloadKeys    = sortedUTF16Keys(v14ContractPayloadKeys)
	sortedLegacyContractPayloadKeys = sortedUTF16Keys(legacyContractPayloadKeys)
)

func sortedUTF16Keys(keys []string) []string {
	out := append([]string(nil), keys...)
	slices.SortFunc(out, compareUTF16)
	return out
}

func sortedKeysForProjectionVersion(version int) []string {
	switch version {
	case ProjectionVersionLegacy:
		return sortedLegacyContractPayloadKeys
	case ProjectionVersionV14:
		return sortedV14ContractPayloadKeys
	default:
		return sortedContractPayloadKeys
	}
}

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

// PreparedEvent is a projected audit event whose payload has already been
// decoded and validated. The append hot path prepares it before taking the
// audit_chain row lock, then derives the record hash under the lock without
// decoding the projected JSON again. Its hash and marshalled bytes are
// identical to ProjectEvent followed by RecordHash.
type PreparedEvent struct {
	projected       map[string]any
	preimage        []byte
	prevValueOffset int
	// jsonBytes is set by the fast batch parser, which already holds the
	// canonical event bytes and does not need to retain a projected map.
	jsonBytes []byte
}

const prevHashPlaceholder = "0000000000000000000000000000000000000000000000000000000000000000"

// PrepareEvent flattens and validates one internal outbox record into its
// contract AuditEvent projection without encoding it yet. It also canonicalizes
// the hash preimage template once with a fixed-width Prev_Record_Hash
// placeholder, so the append hot path only has to splice the predecessor hash
// and SHA-256 it while holding the single audit_chain row lock.
func PrepareEvent(event Event) (*PreparedEvent, error) {
	version, err := NormalizeProjectionVersion(event.ProjectionVersion)
	if err != nil {
		return nil, fmt.Errorf("project audit event %s: %w", event.EventID, err)
	}
	projected, err := projectEventValue(event)
	if err != nil {
		return nil, err
	}
	object := make(map[string]any, len(projected)+1)
	for key, value := range projected {
		if key == "Record_Hash" {
			continue
		}
		object[key] = value
	}
	object["Prev_Record_Hash"] = prevHashPlaceholder
	preimage, err := canonicalizeMapWithSortedKeys(object, sortedKeysForProjectionVersion(version))
	if err != nil {
		return nil, fmt.Errorf("canonicalize audit record preimage: %w", err)
	}
	return preparedFromParts(projected, preimage), nil
}

func preparedFromParts(projected map[string]any, preimage []byte) *PreparedEvent {
	prepared := &PreparedEvent{projected: projected, preimage: preimage}
	needle := []byte(`"Prev_Record_Hash":"`)
	if index := bytes.Index(preimage, needle); index >= 0 {
		offset := index + len(needle)
		if offset+len(prevHashPlaceholder) < len(preimage) &&
			bytes.Equal(preimage[offset:offset+len(prevHashPlaceholder)], []byte(prevHashPlaceholder)) {
			prepared.prevValueOffset = offset
		}
	}
	return prepared
}

// PrepareEventPreferred uses the fast canonical REQUEST_RECEIVED parser when
// the stored payload already matches that exact 22-key shape and its envelope
// values agree with the row columns. It produces exactly the PreparedEvent
// PrepareEvent would (same projection and hash preimages) and otherwise falls
// back to the generic projector. Used by the background linker's pending-row
// scan; backfill still calls PrepareEvent.
func PrepareEventPreferred(event Event) (*PreparedEvent, error) {
	version, err := NormalizeProjectionVersion(event.ProjectionVersion)
	if err != nil {
		return nil, fmt.Errorf("project audit event %s: %w", event.EventID, err)
	}
	if version == ProjectionVersionCurrent && event.EventType == EventTypeRequestReceived &&
		event.PrevRecordHash == "" && event.RecordHash == "" &&
		len(event.Payload) > 0 && event.Payload[0] == '{' {
		if parsed, next, ok := parseFastEvent(event.Payload, 0, make(timestampParseCache, 4)); ok &&
			next == len(event.Payload) && parsed.Prepared != nil {
			rowTime := event.EventTime.UTC().Truncate(time.Microsecond)
			parsedTime := parsed.EventTime.UTC().Truncate(time.Microsecond)
			rowRecorded := event.RecordedAt.UTC().Truncate(time.Microsecond)
			parsedRecorded := parsed.RecordedAt.UTC().Truncate(time.Microsecond)
			if SameUUIDValue(event.EventID, parsed.EventID) &&
				SameUUIDValue(event.RequestID, parsed.RequestID) &&
				(event.SchemaVersion == "" || event.SchemaVersion == SchemaVersion) &&
				rowTime.Equal(parsedTime) && rowRecorded.Equal(parsedRecorded) {
				return parsed.Prepared, nil
			}
		}
	}
	return PrepareEvent(event)
}

// ValidateEventForStorage validates the projection inputs without building the
// canonical hash preimage. The deferred chain linker builds the preimage later.
func ValidateEventForStorage(event Event) error {
	_, err := projectEventValue(event)
	return err
}

// canonicalizeEventObjectWithPrev writes the record-hash preimage for an
// already-decoded projected event without cloning/sorting the map. It omits
// Record_Hash and substitutes prev at Prev_Record_Hash. Unknown keys fall back
// to the generic clone+canonicalize path so strict behavior is preserved.
func canonicalizeEventObjectWithPrev(object map[string]any, prev string) ([]byte, error) {
	if object == nil {
		return nil, fmt.Errorf("projected audit event is not a JSON object")
	}
	var buf bytes.Buffer
	buf.Grow(len(object)*32 + 128)
	buf.WriteByte('{')
	written := 0
	for _, key := range sortedContractPayloadKeys {
		if key == "Record_Hash" {
			continue
		}
		var value any
		if key == "Prev_Record_Hash" {
			value = prev
		} else {
			var ok bool
			value, ok = object[key]
			if !ok {
				continue
			}
		}
		if written > 0 {
			buf.WriteByte(',')
		}
		writeCanonicalString(&buf, key)
		buf.WriteByte(':')
		if err := writeCanonicalValue(&buf, value); err != nil {
			return nil, fmt.Errorf("canonicalize audit record preimage: %w", err)
		}
		written++
	}
	expected := len(object)
	if _, ok := object["Record_Hash"]; ok {
		expected--
	}
	if _, ok := object["Prev_Record_Hash"]; !ok {
		expected++
	}
	if written != expected {
		// Unknown key present: preserve the generic path's exact semantics.
		preimageObject := make(map[string]any, len(object)+1)
		for key, value := range object {
			if key == "Record_Hash" {
				continue
			}
			preimageObject[key] = value
		}
		preimageObject["Prev_Record_Hash"] = prev
		buf.Reset()
		if err := writeCanonicalValue(&buf, preimageObject); err != nil {
			return nil, fmt.Errorf("canonicalize audit record preimage: %w", err)
		}
		return buf.Bytes(), nil
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// EventProjectionCache reuses timestamp parsing across a batch of events while
// projecting them and computing their membership identities. One export file or
// signed batch normally shares a few timestamp strings across all its events.
type EventProjectionCache struct {
	timestamps timestampParseCache
}

// NewEventProjectionCache allocates a per-batch projection cache.
func NewEventProjectionCache() *EventProjectionCache {
	return &EventProjectionCache{timestamps: make(timestampParseCache, 4)}
}

// ProjectEventWithIdentity returns the projected event JSON, its normalized
// membership identity, and its EventID in one projection pass. The results are
// identical to ProjectEvent followed by ExportEventIdentity.
func (c *EventProjectionCache) ProjectEventWithIdentity(event Event) ([]byte, []byte, string, error) {
	projected, err := projectEventValue(event)
	if err != nil {
		return nil, nil, "", err
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		return nil, nil, "", fmt.Errorf("encode projected audit event %s: %w", event.EventID, err)
	}
	identity, eventID, err := eventMembershipIdentityCached(projected, "event", c.timestamps)
	if err != nil {
		return nil, nil, "", fmt.Errorf("normalize audit event %s: %w", event.EventID, err)
	}
	if eventID == "" {
		eventID = event.EventID
	}
	return encoded, identity, eventID, nil
}

// JSON encodes the projected event exactly like ProjectEvent.
func (p *PreparedEvent) JSON() ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("prepared audit event is not initialized")
	}
	if p.projected == nil {
		if len(p.jsonBytes) == 0 {
			return nil, fmt.Errorf("prepared audit event is not initialized")
		}
		return append([]byte(nil), p.jsonBytes...), nil
	}
	return json.Marshal(p.projected)
}

// RecordHash computes the S7 record hash for this projected event and prev
// without a JSON decode round trip. Valid chain predecessors are 64 lowercase
// hex characters; other inputs fall back to the full canonicalization path.
func (p *PreparedEvent) RecordHash(prev string) (string, error) {
	if p == nil || (p.projected == nil && len(p.preimage) == 0) {
		return "", fmt.Errorf("prepared audit event is not initialized")
	}
	if p.prevValueOffset > 0 && isLowerHex64(prev) {
		buffer := make([]byte, len(p.preimage))
		copy(buffer, p.preimage)
		copy(buffer[p.prevValueOffset:], prev)
		digest := sha256.Sum256(buffer)
		return hex.EncodeToString(digest[:]), nil
	}
	object := make(map[string]any, len(p.projected)+1)
	for key, value := range p.projected {
		if key == "Record_Hash" {
			continue
		}
		object[key] = value
	}
	object["Prev_Record_Hash"] = prev
	preimage, err := CanonicalizeValue(object)
	if err != nil {
		return "", fmt.Errorf("canonicalize audit record preimage: %w", err)
	}
	digest := sha256.Sum256(preimage)
	return hex.EncodeToString(digest[:]), nil
}

func isLowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// ProjectEventHash projects one event and computes its chained record hash in
// one pass. The result is identical to RecordHash(ProjectEvent(event), prev).
func ProjectEventHash(event Event, prev string) (string, error) {
	prepared, err := PrepareEvent(event)
	if err != nil {
		return "", err
	}
	return prepared.RecordHash(prev)
}

// ProjectEvent flattens one internal outbox record into the contract AuditEvent
// shape. Envelope fields always come from the Event row (SchemaVersion defaults
// to SchemaVersion), and payload keys outside the contract allowlist are
// dropped. The result is canonical JSON suitable for the S7 forwarder.
func ProjectEvent(event Event) ([]byte, error) {
	projected, err := projectEventValue(event)
	if err != nil {
		return nil, err
	}
	return json.Marshal(projected)
}

func projectEventValue(event Event) (map[string]any, error) {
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
	return projected, nil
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
