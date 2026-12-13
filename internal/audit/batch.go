package audit

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
)

// Audit ingestion limits from schemas/audit-batch.schema.json and the OpenAPI
// PayloadTooLarge response.
const (
	MaxAuditBatchEvents = 500
	MaxAuditBatchBytes  = 8 << 20
)

// ErrAuditBatchTooLarge marks a structurally readable batch whose events array
// exceeds MaxAuditBatchEvents. HTTP maps it to 413; every other parse error is
// a 400.
var ErrAuditBatchTooLarge = errors.New("audit batch exceeds 500 events")

// BatchValidationError is a schema/parse failure with a field path. HTTP maps
// it to 400 VALIDATION_FAILED.
type BatchValidationError struct {
	Field   string
	Message string
}

func (e *BatchValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return e.Field + ": " + e.Message
}

func invalid(field, format string, args ...any) error {
	return &BatchValidationError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// ParsedEvent is one validated AuditEvent plus the canonical JSON bytes the
// server stores in audit_events.payload. Event order always follows the wire
// order; it is never sorted or de-duplicated.
type ParsedEvent struct {
	EventID    string
	RequestID  string
	EventType  EventType
	EventTime  time.Time
	RecordedAt time.Time
	Payload    []byte
}

// ParsedBatch is a validated AuditEventBatch. CanonicalBytes is the exact RFC
// 8785 payload the device signature covers: {batch_id, device_uuid, sent_at,
// events}, with every timestamp normalized to UTC RFC3339Nano.
type ParsedBatch struct {
	BatchID        string
	DeviceUUID     string
	SentAt         time.Time
	Events         []ParsedEvent
	Signature      BatchSignature
	CanonicalBytes []byte
	BatchHash      string
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var hex64Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var batchTopLevelKeys = map[string]struct{}{
	"batch_id": {}, "device_uuid": {}, "sent_at": {}, "events": {}, "signature": {},
}

var batchSignatureKeys = map[string]struct{}{
	"algorithm": {}, "key_id": {}, "signature": {}, "signed_at": {}, "batch_hash": {},
}

// auditEventRequired is the frozen schemas/audit-event.schema.json required
// list. TestAuditContractPayloadKeysMatchSchema in internal/api keeps it in
// sync with the contract.
var auditEventRequired = []string{
	"SchemaVersion", "EventID", "RequestID", "EventType", "EventTime", "RecordedAt",
	"ConnectionMode", "Subject_UUID", "Subject_Account", "Subject_Type",
	"Initiator_UUID", "Initiator_Hostname", "Initiator_IP",
	"Target_UUID", "Target_Hostname", "Target_IP",
	"App_Context", "App_Context_Source", "Principals", "TTL_Seconds", "Request_Origin",
}

var auditEventUUIDFields = map[string]struct{}{
	"EventID": {}, "RequestID": {}, "Subject_UUID": {}, "Subject_Owner_UUID": {},
	"Approver_Device_UUID": {}, "Initiator_UUID": {}, "Target_UUID": {},
	"TransportHop_UUID": {}, "Approver_UUID": {},
}

var auditEventTimestampFields = map[string]struct{}{
	"EventTime": {}, "RecordedAt": {}, "Certificate_Valid_After": {},
	"Certificate_Valid_Before": {}, "ApprovedAt": {}, "AttemptedAt": {},
}

var auditEventEnums = map[string]map[string]struct{}{
	"EventType": enumSet(
		"REQUEST_RECEIVED", "APPROVAL_GRANTED", "APPROVAL_DENIED",
		"APPROVAL_ROUTING_DENIED", "CERTIFICATE_ISSUED", "ISSUANCE_FAILED",
		"REQUEST_EXPIRED", "REQUEST_CANCELLED", "CERTIFICATE_REVOKED",
	),
	"ConnectionMode":     enumSet("DIRECT", "VIA_TRANSPORT_HOP"),
	"Subject_Type":       enumSet("HUMAN", "SERVICE"),
	"App_Context_Source": enumSet("DECLARED", "PROCESS_TREE", "UNAVAILABLE"),
	"Request_Origin":     enumSet("CLI", "WINDOWS_APPROVAL", "SYSTEM"),
	"Certificate_Purpose": enumSet(
		"STANDARD", "BREAK_GLASS_CACHE",
	),
	"PublicKey_Algorithm": enumSet(
		"ssh-ed25519", "ecdsa-sha2-nistp256",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
	),
	"Approval_Method":    enumSet("WINDOWS_HELLO", "FIDO2", "TPM", "PASSWORD", "SSO", "LOCAL_GRANT"),
	"Policy_Decision":    enumSet("ALLOW", "DENY"),
	"Initiator_Platform": enumSet("LINUX", "WINDOWS", "MACOS", "OTHER"),
	"IP_Resolution": enumSet(
		"MATCH", "OBSERVED_PUBLIC_OVER_PRIVATE", "DECLARED_PUBLIC_OVER_OBSERVED_PRIVATE",
		"VPN_EGRESS_RESOLVED", "AMBIGUOUS", "DECLARED_ONLY",
	),
	"Declared_IP_Class": enumSet("PRIVATE", "PUBLIC", "VPN", "UNKNOWN"),
	"Observed_IP_Class": enumSet("PRIVATE", "PUBLIC", "VPN", "UNKNOWN"),
}

var auditEventStringFields = map[string]struct{}{
	"SchemaVersion": {}, "Subject_Account": {}, "Initiator_Hostname": {},
	"Initiator_IP": {}, "Initiator_Account": {}, "Target_Hostname": {},
	"Target_IP": {}, "App_Context": {}, "TransportHop_Hostname": {},
	"TransportHop_IP": {}, "TransportHop_Session_ID": {}, "Observed_Source_IP": {},
	"Declared_Initiator_IP": {}, "Declared_TransportHop_IP": {},
	"Effective_Public_IP": {}, "IP_Resolution": {}, "Declared_IP_Class": {},
	"Observed_IP_Class": {}, "PublicKey_Fingerprint_SHA256": {},
	"Certificate_Serial": {}, "Certificate_Key_ID": {}, "CA_Key_ID": {},
	"Approver_Account": {}, "Decision_Reason": {}, "Routing_Denial_Reason": {},
	"Policy_ID": {}, "Prev_Record_Hash": {}, "Record_Hash": {},
}

func enumSet(values ...string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		out[value] = struct{}{}
	}
	return out
}

// ParseBatch validates an AuditEventBatch body and returns the canonical bytes
// covered by batch_hash/signature. It is strict: unknown fields, duplicate JSON
// keys and missing required fields are all schema errors, matching
// additionalProperties:false in the frozen contract.
func ParseBatch(raw []byte) (*ParsedBatch, error) {
	value, err := decodeCanonicalValue(raw)
	if err != nil {
		return nil, invalid("", "invalid JSON body: %v", err)
	}
	root, ok := value.(map[string]any)
	if !ok {
		return nil, invalid("", "batch body must be a JSON object")
	}
	for key := range root {
		if _, ok := batchTopLevelKeys[key]; !ok {
			return nil, invalid(key, "additional property is not allowed")
		}
	}

	batchID, err := requiredString(root, "batch_id")
	if err != nil {
		return nil, err
	}
	if !uuidPattern.MatchString(batchID) {
		return nil, invalid("batch_id", "must be a UUID")
	}
	deviceUUID, err := requiredString(root, "device_uuid")
	if err != nil {
		return nil, err
	}
	if !uuidPattern.MatchString(deviceUUID) {
		return nil, invalid("device_uuid", "must be a UUID")
	}
	sentAt, sentAtText, err := requiredTimestamp(root, "sent_at")
	if err != nil {
		return nil, err
	}

	rawEvents, ok := root["events"].([]any)
	if !ok {
		return nil, invalid("events", "must be an array")
	}
	if len(rawEvents) > MaxAuditBatchEvents {
		return nil, ErrAuditBatchTooLarge
	}
	if len(rawEvents) == 0 {
		return nil, invalid("events", "must contain between 1 and 500 events")
	}

	normalizedEvents := make([]any, 0, len(rawEvents))
	events := make([]ParsedEvent, 0, len(rawEvents))
	for index, rawEvent := range rawEvents {
		eventMap, ok := rawEvent.(map[string]any)
		if !ok {
			return nil, invalid(fmt.Sprintf("events[%d]", index), "must be an object")
		}
		normalized, parsed, err := parseEvent(index, eventMap)
		if err != nil {
			return nil, err
		}
		normalizedEvents = append(normalizedEvents, normalized)
		events = append(events, parsed)
	}

	signature, err := parseBatchSignature(root["signature"])
	if err != nil {
		return nil, err
	}

	payload := map[string]any{
		"batch_id":    batchID,
		"device_uuid": deviceUUID,
		"sent_at":     sentAtText,
		"events":      normalizedEvents,
	}
	canonical, err := CanonicalizeValue(payload)
	if err != nil {
		return nil, invalid("", "canonicalize batch: %v", err)
	}
	return &ParsedBatch{
		BatchID:        batchID,
		DeviceUUID:     deviceUUID,
		SentAt:         sentAt,
		Events:         events,
		Signature:      signature,
		CanonicalBytes: canonical,
		BatchHash:      SHA256Hex(canonical),
	}, nil
}

func parseBatchSignature(raw any) (BatchSignature, error) {
	value, ok := raw.(map[string]any)
	if !ok {
		return BatchSignature{}, invalid("signature", "is required and must be an object")
	}
	for key := range value {
		if _, ok := batchSignatureKeys[key]; !ok {
			return BatchSignature{}, invalid("signature."+key, "additional property is not allowed")
		}
	}
	algorithm, err := requiredString(value, "algorithm")
	if err != nil {
		return BatchSignature{}, invalid("signature.algorithm", "is required and must be a non-empty string")
	}
	switch algorithm {
	case "ED25519", "ECDSA_P256":
	default:
		return BatchSignature{}, invalid("signature.algorithm", "must be ED25519 or ECDSA_P256")
	}
	keyID, err := requiredString(value, "key_id")
	if err != nil {
		return BatchSignature{}, invalid("signature.key_id", "is required and must be a non-empty string")
	}
	if len(keyID) > 128 {
		return BatchSignature{}, invalid("signature.key_id", "exceeds 128 characters")
	}
	signatureText, err := requiredString(value, "signature")
	if err != nil {
		return BatchSignature{}, invalid("signature.signature", "is required and must be a non-empty string")
	}
	decoded, err := base64.StdEncoding.DecodeString(signatureText)
	if err != nil || len(decoded) < 16 || len(signatureText) > 16384 {
		return BatchSignature{}, invalid("signature.signature", "must be base64 of at least 16 bytes")
	}
	_, signedAtText, err := requiredTimestamp(value, "signed_at")
	if err != nil {
		return BatchSignature{}, invalid("signature.signed_at", "is required and must be RFC3339Nano")
	}
	batchHash, err := requiredString(value, "batch_hash")
	if err != nil {
		return BatchSignature{}, invalid("signature.batch_hash", "is required and must be a non-empty string")
	}
	if !hex64Pattern.MatchString(batchHash) {
		return BatchSignature{}, invalid("signature.batch_hash", "must be 64 lowercase hex characters")
	}
	return BatchSignature{
		Algorithm: algorithm,
		KeyID:     keyID,
		Signature: signatureText,
		SignedAt:  signedAtText,
		BatchHash: batchHash,
	}, nil
}

func parseEvent(index int, raw map[string]any) (map[string]any, ParsedEvent, error) {
	prefix := fmt.Sprintf("events[%d]", index)
	for key := range raw {
		if _, ok := contractPayloadKeySet[key]; !ok {
			return nil, ParsedEvent{}, invalid(prefix+"."+key, "additional property is not allowed")
		}
	}
	for _, key := range auditEventRequired {
		if _, ok := raw[key]; !ok {
			return nil, ParsedEvent{}, invalid(prefix+"."+key, "is required")
		}
	}

	normalized := make(map[string]any, len(raw))
	for key, value := range raw {
		normalized[key] = value
	}

	// Timestamps are normalized to UTC RFC3339Nano before hashing. This is the
	// T59 canonicalization rule; wire offsets/format variants are equivalent.
	for key := range auditEventTimestampFields {
		if value, ok := raw[key]; ok {
			_, text, err := timestampValue(prefix+"."+key, value)
			if err != nil {
				return nil, ParsedEvent{}, err
			}
			normalized[key] = text
		}
	}

	for key := range auditEventUUIDFields {
		if value, ok := raw[key]; ok {
			text, ok := value.(string)
			if !ok || !uuidPattern.MatchString(text) {
				return nil, ParsedEvent{}, invalid(prefix+"."+key, "must be a UUID")
			}
		}
	}
	for key, allowed := range auditEventEnums {
		if value, ok := raw[key]; ok {
			text, ok := value.(string)
			if !ok {
				return nil, ParsedEvent{}, invalid(prefix+"."+key, "must be a string")
			}
			if _, ok := allowed[text]; !ok {
				return nil, ParsedEvent{}, invalid(prefix+"."+key, "is not an allowed value")
			}
		}
	}
	for key := range auditEventStringFields {
		if value, ok := raw[key]; ok {
			if _, ok := value.(string); !ok {
				return nil, ParsedEvent{}, invalid(prefix+"."+key, "must be a string")
			}
		}
	}
	if value, ok := raw["SchemaVersion"]; ok && value != SchemaVersion {
		return nil, ParsedEvent{}, invalid(prefix+".SchemaVersion", "must be %q", SchemaVersion)
	}
	if value, ok := raw["TTL_Seconds"]; ok {
		number, ok := value.(jsonNumber)
		if !ok {
			return nil, ParsedEvent{}, invalid(prefix+".TTL_Seconds", "must be an integer")
		}
		ttl, err := number.Int64()
		if err != nil || ttl < 60 || ttl > 604800 {
			return nil, ParsedEvent{}, invalid(prefix+".TTL_Seconds", "must be an integer between 60 and 604800")
		}
	}
	if value, ok := raw["Principals"]; ok {
		items, ok := value.([]any)
		if !ok || len(items) < 1 || len(items) > 16 {
			return nil, ParsedEvent{}, invalid(prefix+".Principals", "must contain between 1 and 16 principals")
		}
		for i, item := range items {
			text, ok := item.(string)
			if !ok || strings.TrimSpace(text) == "" {
				return nil, ParsedEvent{}, invalid(fmt.Sprintf("%s.Principals[%d]", prefix, i), "must be a non-empty string")
			}
		}
	}
	if value, ok := raw["Initiator_IP"]; ok {
		text, _ := value.(string)
		if net.ParseIP(text) == nil && text != "" {
			return nil, ParsedEvent{}, invalid(prefix+".Initiator_IP", "must be an IP address")
		}
	}
	if value, ok := raw["Target_IP"]; ok {
		text, _ := value.(string)
		if net.ParseIP(text) == nil && text != "" {
			return nil, ParsedEvent{}, invalid(prefix+".Target_IP", "must be an IP address")
		}
	}
	if binding := raw["Subject_Type"]; binding == "SERVICE" {
		if _, ok := raw["Subject_Owner_UUID"]; !ok {
			return nil, ParsedEvent{}, invalid(prefix+".Subject_Owner_UUID", "is required for SERVICE subjects")
		}
	} else if binding == "HUMAN" {
		if _, ok := raw["Subject_Owner_UUID"]; ok {
			return nil, ParsedEvent{}, invalid(prefix+".Subject_Owner_UUID", "must be absent for HUMAN subjects")
		}
	}
	if err := validateEventConditionals(prefix, raw); err != nil {
		return nil, ParsedEvent{}, err
	}

	eventTime, _, err := timestampValue(prefix+".EventTime", raw["EventTime"])
	if err != nil {
		return nil, ParsedEvent{}, err
	}
	recordedAt, _, err := timestampValue(prefix+".RecordedAt", raw["RecordedAt"])
	if err != nil {
		return nil, ParsedEvent{}, err
	}
	eventID, _ := raw["EventID"].(string)
	requestID, _ := raw["RequestID"].(string)
	eventType, _ := raw["EventType"].(string)
	payload, err := CanonicalizeValue(normalized)
	if err != nil {
		return nil, ParsedEvent{}, invalid(prefix, "canonicalize event: %v", err)
	}
	return normalized, ParsedEvent{
		EventID:    eventID,
		RequestID:  requestID,
		EventType:  EventType(eventType),
		EventTime:  eventTime,
		RecordedAt: recordedAt,
		Payload:    payload,
	}, nil
}

// jsonNumber is the concrete encoding/json number type after UseNumber. It is
// aliased so parseEvent can type-assert without importing encoding/json just
// for a switch.
type jsonNumber interface {
	Int64() (int64, error)
}

func validateEventConditionals(prefix string, raw map[string]any) error {
	require := func(fields ...string) error {
		for _, field := range fields {
			if _, ok := raw[field]; !ok {
				return invalid(prefix+"."+field, "is required for this event")
			}
		}
		return nil
	}
	forbid := func(fields ...string) error {
		for _, field := range fields {
			if _, ok := raw[field]; ok {
				return invalid(prefix+"."+field, "must be absent for this event")
			}
		}
		return nil
	}

	if raw["ConnectionMode"] == "VIA_TRANSPORT_HOP" {
		if err := require("TransportHop_UUID", "TransportHop_Hostname", "TransportHop_IP"); err != nil {
			return err
		}
		if raw["App_Context_Source"] == "UNAVAILABLE" && raw["App_Context"] != "unknown" {
			return invalid(prefix+".App_Context", "must be \"unknown\" when App_Context_Source is UNAVAILABLE")
		}
	} else if raw["ConnectionMode"] == "DIRECT" {
		if err := forbid("TransportHop_UUID", "TransportHop_Hostname", "TransportHop_IP"); err != nil {
			return err
		}
	}

	switch raw["EventType"] {
	case "CERTIFICATE_ISSUED":
		if err := require("Certificate_Serial", "Certificate_Key_ID", "CA_Key_ID",
			"Certificate_Valid_After", "Certificate_Valid_Before",
			"PublicKey_Algorithm", "PublicKey_Fingerprint_SHA256"); err != nil {
			return err
		}
	case "APPROVAL_GRANTED", "APPROVAL_DENIED":
		if err := require("Approver_UUID", "Approver_Account", "Approval_Method", "ApprovedAt"); err != nil {
			return err
		}
	case "APPROVAL_ROUTING_DENIED":
		if err := require("Approver_UUID", "Approver_Account", "Approver_Device_UUID",
			"Approval_Method", "AttemptedAt", "Routing_Denial_Reason"); err != nil {
			return err
		}
		if err := forbid("ApprovedAt", "Decision_Reason"); err != nil {
			return err
		}
	}
	return nil
}

func requiredString(object map[string]any, field string) (string, error) {
	value, ok := object[field]
	if !ok {
		return "", invalid(field, "is required")
	}
	text, ok := value.(string)
	if !ok || text == "" {
		return "", invalid(field, "must be a non-empty string")
	}
	return text, nil
}

func requiredTimestamp(object map[string]any, field string) (time.Time, string, error) {
	value, ok := object[field]
	if !ok {
		return time.Time{}, "", invalid(field, "is required")
	}
	return timestampValue(field, value)
}

func timestampValue(field string, value any) (time.Time, string, error) {
	text, ok := value.(string)
	if !ok {
		return time.Time{}, "", invalid(field, "must be a timestamp string")
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, "", invalid(field, "must be RFC3339Nano: %v", err)
	}
	normalized := parsed.UTC().Format(time.RFC3339Nano)
	return parsed.UTC(), normalized, nil
}

// VerifyBatchSignature checks that the batch hash and detached signature were
// produced by the authenticated device. key_id must equal the device UUID; the
// signature covers CanonicalBytes, never the hex hash.
func VerifyBatchSignature(publicKeyPEM string, batch *ParsedBatch) error {
	if batch.Signature.KeyID == "" {
		return errors.New("batch signature key_id is empty")
	}
	wantHash := SHA256Hex(batch.CanonicalBytes)
	if subtle.ConstantTimeCompare([]byte(batch.Signature.BatchHash), []byte(wantHash)) != 1 {
		return fmt.Errorf("batch_hash %s, want %s", batch.Signature.BatchHash, wantHash)
	}
	if err := approvalassert.Verify(publicKeyPEM, batch.CanonicalBytes, batch.Signature.Signature); err != nil {
		return err
	}
	return nil
}

// DecodeBatchHash validates a lowercase hex SHA-256 value.
func DecodeBatchHash(value string) ([]byte, error) {
	if !hex64Pattern.MatchString(value) {
		return nil, fmt.Errorf("batch hash is not 64 lowercase hex characters")
	}
	return hex.DecodeString(value)
}

// EventPayloadEqual compares two stored payload documents after removing the
// chain metadata that the server owns. It is used for event_id idempotency:
// the same event content is a duplicate, while a different payload (or a
// different uploading device, checked by the caller) is a conflict.
func EventPayloadEqual(left, right []byte) bool {
	a, err := payloadWithoutChain(left)
	if err != nil {
		return false
	}
	b, err := payloadWithoutChain(right)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// PayloadContentHash returns the SHA-256 of the canonical event payload after
// the server-owned chain fields are removed. It is the dedup identity of an
// event: the same value is computed when the event is first stored, compared on
// a duplicate upload, and written into the audit_event_tombstone when the hot
// row is purged, so a retried upload is still recognised after the row (and its
// batch) are gone from the hot tables.
func PayloadContentHash(payload []byte) (string, error) {
	canonical, err := payloadWithoutChain(payload)
	if err != nil {
		return "", err
	}
	return SHA256Hex(canonical), nil
}

func payloadWithoutChain(raw []byte) ([]byte, error) {
	value, err := decodeCanonicalValue(raw)
	if err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("audit payload is not an object")
	}
	delete(object, "Prev_Record_Hash")
	delete(object, "Record_Hash")
	return CanonicalizeValue(object)
}
