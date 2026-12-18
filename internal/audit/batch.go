package audit

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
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
	// Prepared caches the projected hash preimage for this event so the
	// Postgres bulk append does not decode and canonicalize the payload again.
	Prepared *PreparedEvent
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

var batchTopLevelKeys = map[string]struct{}{
	"batch_id": {}, "device_uuid": {}, "sent_at": {}, "events": {}, "signature": {},
}

var batchSignatureKeys = map[string]struct{}{
	"algorithm": {}, "key_id": {}, "signature": {}, "signed_at": {}, "batch_hash": {},
}

// auditEventRequired is the frozen schemas/audit-event.schema.json required
// list. TestAuditEventSchemaMirrorMatchesContract in internal/api fails when it
// or any eventSchema rule drifts from the contract.
var auditEventRequired = []string{
	"SchemaVersion", "EventID", "RequestID", "EventType", "EventTime", "RecordedAt",
	"ConnectionMode", "Subject_UUID", "Subject_Account", "Subject_Type",
	"Initiator_UUID", "Initiator_Hostname", "Initiator_IP",
	"Target_UUID", "Target_Hostname", "Target_IP",
	"App_Context", "App_Context_Source", "Principals", "TTL_Seconds", "Request_Origin",
}

// ParseBatch validates an AuditEventBatch body and returns the canonical bytes
// covered by batch_hash/signature. It is strict: unknown fields, duplicate JSON
// keys, missing required fields and any AuditEvent rule violation (types, enums,
// patterns, formats, bounds, conditionals and the Attestation object) are schema
// errors, matching the frozen contract's additionalProperties:false and
// validateEventSchema.
func ParseBatch(raw []byte) (*ParsedBatch, error) {
	if fast, ok := parseBatchFast(raw); ok {
		return fast, nil
	}
	return parseBatchSlow(raw)
}

func parseBatchSlow(raw []byte) (*ParsedBatch, error) {
	// Parse an owned copy so decoded strings can reference it without copying
	// every key/value while remaining safe against caller buffer mutation.
	owned := append([]byte(nil), raw...)
	value, err := decodeCanonicalValueOwned(owned)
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

	events := make([]ParsedEvent, 0, len(rawEvents))
	hasActivation := false
	timestampCache := make(timestampParseCache, 4)
	for index, rawEvent := range rawEvents {
		eventMap, ok := rawEvent.(map[string]any)
		if !ok {
			return nil, invalid(fmt.Sprintf("events[%d]", index), "must be an object")
		}
		parsed, err := parseEvent(index, eventMap, timestampCache)
		if err != nil {
			return nil, err
		}
		if parsed.EventType == EventTypeBreakGlassActivation {
			hasActivation = true
		}
		events = append(events, parsed)
	}
	if hasActivation {
		if err := validateRFC3339NanoTimestamp("sent_at", root["sent_at"]); err != nil {
			return nil, err
		}
	}

	signature, err := parseBatchSignature(root["signature"])
	if err != nil {
		return nil, err
	}

	canonical, err := canonicalizeBatchPayload(batchID, deviceUUID, sentAtText, events)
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

// canonicalizeBatchPayload builds the canonical batch payload from the
// already-canonical per-event payloads instead of re-walking every nested
// event map. Top-level keys are fixed ASCII strings, so their RFC 8785 order is
// batch_id, device_uuid, events, sent_at; each event payload is already the
// canonical JSON produced by parseEvent.
func canonicalizeBatchPayload(batchID, deviceUUID, sentAtText string, events []ParsedEvent) ([]byte, error) {
	total := len(batchID) + len(deviceUUID) + len(sentAtText) + 96
	for i := range events {
		total += len(events[i].Payload) + 1
	}
	var buf bytes.Buffer
	buf.Grow(total)
	buf.WriteString(`{"batch_id":`)
	writeCanonicalString(&buf, batchID)
	buf.WriteString(`,"device_uuid":`)
	writeCanonicalString(&buf, deviceUUID)
	buf.WriteString(`,"events":[`)
	for i := range events {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(events[i].Payload)
	}
	buf.WriteString(`],"sent_at":`)
	writeCanonicalString(&buf, sentAtText)
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// canonicalizeParsedEventPair writes the canonical signed event payload and
// the projected chain-hash preimage in one sorted pass over the decoded map.
func canonicalizeParsedEventPair(raw map[string]any, microEventTime, microRecordedAt string) ([]byte, []byte, error) {
	keys := make([]string, 0, len(raw))
	for key := range raw {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	payload := make([]byte, 0, len(keys)*32+256)
	preimage := make([]byte, 0, len(keys)*32+256)
	payload = append(payload, '{')
	preimage = append(preimage, '{')
	payloadWritten := 0
	preimageWritten := 0
	prevWritten := false
	const prevKey = "Prev_Record_Hash"
	for _, key := range keys {
		if !prevWritten && key > prevKey {
			if preimageWritten > 0 {
				preimage = append(preimage, ',')
			}
			preimage = appendCanonicalString(preimage, prevKey)
			preimage = append(preimage, ':')
			preimage = appendCanonicalString(preimage, prevHashPlaceholder)
			preimageWritten++
			prevWritten = true
		}
		value := raw[key]
		if payloadWritten > 0 {
			payload = append(payload, ',')
		}
		payload = appendCanonicalString(payload, key)
		payload = append(payload, ':')
		var err error
		payload, err = appendCanonicalValue(payload, value)
		if err != nil {
			return nil, nil, err
		}
		payloadWritten++

		if key == "Record_Hash" {
			continue
		}
		if preimageWritten > 0 {
			preimage = append(preimage, ',')
		}
		preimage = appendCanonicalString(preimage, key)
		preimage = append(preimage, ':')
		if key == prevKey {
			preimage = appendCanonicalString(preimage, prevHashPlaceholder)
			preimageWritten++
			prevWritten = true
			continue
		}
		preimageValue := value
		if key == "EventTime" {
			preimageValue = microEventTime
		} else if key == "RecordedAt" {
			preimageValue = microRecordedAt
		}
		preimage, err = appendCanonicalValue(preimage, preimageValue)
		if err != nil {
			return nil, nil, err
		}
		preimageWritten++
	}
	if !prevWritten {
		if preimageWritten > 0 {
			preimage = append(preimage, ',')
		}
		preimage = appendCanonicalString(preimage, prevKey)
		preimage = append(preimage, ':')
		preimage = appendCanonicalString(preimage, prevHashPlaceholder)
	}
	payload = append(payload, '}')
	preimage = append(preimage, '}')
	return payload, preimage, nil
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

// parseEvent validates one AuditEvent against the frozen schema, normalizes its
// timestamps and returns the canonical payload, indexed columns and a reusable
// projected preimage for the chain append.
func parseEvent(index int, raw map[string]any, cache timestampParseCache) (ParsedEvent, error) {
	prefix := fmt.Sprintf("events[%d]", index)
	if err := validateEventSchemaCached(prefix, raw, cache); err != nil {
		return ParsedEvent{}, err
	}
	eventType, _ := raw["EventType"].(string)
	if eventType == string(EventTypeBreakGlassActivation) {
		// v1.5.0 activation timestamps follow contract Timestamp/T59: legal
		// RFC3339 inputs including timezone offsets are accepted and
		// normalized to UTC RFC3339Nano below. Malformed values or
		// non-nanosecond fractional precision remain a whole-batch 400.
		for _, key := range []string{"EventTime", "RecordedAt"} {
			if err := validateRFC3339NanoTimestamp(prefix+"."+key, raw[key]); err != nil {
				return ParsedEvent{}, err
			}
		}
	}
	// Timestamps are normalized to UTC RFC3339Nano in place before hashing.
	// This is the T59 canonicalization rule; wire offsets/format variants are
	// equivalent. The decoded map is local to this ParseBatch call.
	eventTime, recordedAt, err := normalizeEventTimestampsInPlace(prefix, raw, cache)
	if err != nil {
		return ParsedEvent{}, err
	}
	eventID, _ := raw["EventID"].(string)
	requestID, _ := raw["RequestID"].(string)
	microEventTime := eventTime.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	microRecordedAt := recordedAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	payload, preimage, err := canonicalizeParsedEventPair(raw, microEventTime, microRecordedAt)
	if err != nil {
		return ParsedEvent{}, invalid(prefix, "canonicalize event: %v", err)
	}

	// Normalize the decoded map to the projected event shape (the chain fields
	// are added by the store, not part of the projected event).
	delete(raw, "Record_Hash")
	delete(raw, "Prev_Record_Hash")
	raw["SchemaVersion"] = SchemaVersion
	raw["EventID"] = eventID
	raw["RequestID"] = requestID
	raw["EventType"] = eventType
	raw["EventTime"] = microEventTime
	raw["RecordedAt"] = microRecordedAt
	prepared := preparedFromParts(raw, preimage)
	return ParsedEvent{
		EventID:    eventID,
		RequestID:  requestID,
		EventType:  EventType(eventType),
		EventTime:  eventTime,
		RecordedAt: recordedAt,
		Payload:    payload,
		Prepared:   prepared,
	}, nil
}

// jsonNumber is the concrete encoding/json number type after UseNumber. It is
// aliased so parseEvent can type-assert without importing encoding/json just
// for a switch.
type jsonNumber interface {
	Int64() (int64, error)
}

var activationOnlyFields = []string{
	"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial", "Activation_Result",
	"Activation_Mode", "Activation_Reason", "Failure_Reason", "Reauthenticated",
	"Explicit_Confirmed", "Reauth_Method",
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

	if raw["Subject_Type"] == "SERVICE" {
		if err := require("Subject_Owner_UUID"); err != nil {
			return err
		}
	} else if raw["Subject_Type"] == "HUMAN" {
		if err := forbid("Subject_Owner_UUID"); err != nil {
			return err
		}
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

	// v1.4.0 LocalGrant audit conditionals. The schema is intentionally
	// forward-only: there is no Approval_Method=LOCAL_GRANT -> Auto_Sign=true
	// rule, so legacy v1.3.0 LOCAL_GRANT approval events remain valid.
	if _, ok := raw["Grant_ID"]; ok {
		if err := require("Grant_Type", "Local_Grant_Status"); err != nil {
			return err
		}
	}
	if autoSign, _ := raw["Auto_Sign"].(bool); autoSign {
		if err := require("EventType", "Grant_ID", "Grant_Type", "Local_Grant_Status", "Approval_Method"); err != nil {
			return err
		}
		if raw["EventType"] != "APPROVAL_GRANTED" {
			return invalid(prefix+".EventType", "must be APPROVAL_GRANTED when Auto_Sign is true")
		}
		if raw["Grant_Type"] != "LOCAL_GRANT" {
			return invalid(prefix+".Grant_Type", "must be LOCAL_GRANT when Auto_Sign is true")
		}
		if raw["Local_Grant_Status"] != "VERIFIED" {
			return invalid(prefix+".Local_Grant_Status", "must be VERIFIED when Auto_Sign is true")
		}
		if raw["Approval_Method"] != "LOCAL_GRANT" {
			return invalid(prefix+".Approval_Method", "must be LOCAL_GRANT when Auto_Sign is true")
		}
	}
	if status, _ := raw["Local_Grant_Status"].(string); strings.HasPrefix(status, "REJECTED:") {
		if err := require("EventType", "Grant_ID", "Grant_Type"); err != nil {
			return err
		}
		if raw["EventType"] != "ISSUANCE_FAILED" {
			return invalid(prefix+".EventType", "must be ISSUANCE_FAILED for a rejected LocalGrant")
		}
		if raw["Grant_Type"] != "LOCAL_GRANT" {
			return invalid(prefix+".Grant_Type", "must be LOCAL_GRANT for a rejected grant")
		}
		if autoSign, _ := raw["Auto_Sign"].(bool); autoSign {
			return invalid(prefix+".Auto_Sign", "must not be true for a rejected grant")
		}
	}

	// v1.5.0 BreakGlass activation conditionals. Activation events must carry
	// the BreakGlass-only fields and Request_Origin=BREAK_GLASS; every other
	// event type must not carry them.
	if raw["EventType"] == "BREAK_GLASS_ACTIVATION" {
		if err := require("Certificate_Purpose", "Request_Origin", "Activation_Mode",
			"Break_Glass_Entitlement_ID", "Cached_Certificate_Serial", "PublicKey_Fingerprint_SHA256",
			"Activation_Result", "Activation_Reason", "Reauthenticated", "Explicit_Confirmed"); err != nil {
			return err
		}
		if raw["Certificate_Purpose"] != "BREAK_GLASS_CACHE" {
			return invalid(prefix+".Certificate_Purpose", "must be BREAK_GLASS_CACHE")
		}
		if raw["Request_Origin"] != "BREAK_GLASS" {
			return invalid(prefix+".Request_Origin", "must be BREAK_GLASS")
		}
		if raw["Activation_Mode"] != "OFFLINE" {
			return invalid(prefix+".Activation_Mode", "must be OFFLINE")
		}
		if err := forbid("Certificate_Serial"); err != nil {
			return err
		}
	} else {
		if err := forbid(activationOnlyFields...); err != nil {
			return err
		}
		if raw["Request_Origin"] == "BREAK_GLASS" {
			return invalid(prefix+".Request_Origin", "must be absent for this event")
		}
	}
	if raw["Activation_Result"] == "SUCCEEDED" {
		if err := require("Reauthenticated", "Explicit_Confirmed", "Reauth_Method"); err != nil {
			return err
		}
		if reauth, _ := raw["Reauthenticated"].(bool); !reauth {
			return invalid(prefix+".Reauthenticated", "must be true for SUCCEEDED activations")
		}
		if confirmed, _ := raw["Explicit_Confirmed"].(bool); !confirmed {
			return invalid(prefix+".Explicit_Confirmed", "must be true for SUCCEEDED activations")
		}
		if err := forbid("Failure_Reason"); err != nil {
			return err
		}
	}
	if raw["Activation_Result"] == "FAILED" {
		if err := require("Failure_Reason"); err != nil {
			return err
		}
		if reauth, _ := raw["Reauthenticated"].(bool); reauth {
			if err := require("Reauth_Method"); err != nil {
				return err
			}
		}
	}
	if raw["Reauth_Method"] == "LOCAL_GRANT" {
		return invalid(prefix+".Reauth_Method", "must not be LOCAL_GRANT")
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

// rfc3339NanoTimestampPattern accepts RFC3339 timestamps with either a Z
// suffix or a numeric timezone offset and at most nine fractional digits.
// Offsets are valid wire input; canonical output and comparisons always use
// the normalized UTC RFC3339Nano value.
var rfc3339NanoTimestampPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$`)

func validateRFC3339NanoTimestamp(field string, value any) error {
	text, ok := value.(string)
	if !ok {
		return invalid(field, "must be a timestamp string")
	}
	if !rfc3339NanoTimestampPattern.MatchString(text) {
		return invalid(field, "must be RFC3339Nano timestamp with optional timezone offset")
	}
	if _, err := time.Parse(time.RFC3339Nano, text); err != nil {
		return invalid(field, "must be RFC3339Nano: %v", err)
	}
	return nil
}

type parsedTimestamp struct {
	at         time.Time
	normalized string
	micro      string
}

// timestampParseCache memoizes identical timestamp strings within one batch.
// A legal 250-event batch normally carries one or two distinct EventTime /
// RecordedAt values, so this removes thousands of redundant time.Parse calls
// without changing any validation or error behavior.
type timestampParseCache map[string]parsedTimestamp

func timestampValueCached(field string, value any, cache timestampParseCache) (time.Time, string, error) {
	text, ok := value.(string)
	if !ok {
		return time.Time{}, "", invalid(field, "must be a timestamp string")
	}
	if cache != nil {
		if parsed, ok := cache[text]; ok {
			return parsed.at, parsed.normalized, nil
		}
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, "", invalid(field, "must be RFC3339Nano: %v", err)
	}
	at := parsed.UTC()
	normalized := at.Format(time.RFC3339Nano)
	if cache != nil {
		cache[text] = parsedTimestamp{at: at, normalized: normalized, micro: at.Truncate(time.Microsecond).Format(time.RFC3339Nano)}
	}
	return at, normalized, nil
}

// timestampValuesCached returns both the canonical UTC RFC3339Nano timestamp
// and its microsecond-truncated form used by projected audit records.
func timestampValuesCached(field string, value any, cache timestampParseCache) (time.Time, string, string, error) {
	at, normalized, err := timestampValueCached(field, value, cache)
	if err != nil {
		return time.Time{}, "", "", err
	}
	if cache != nil {
		if entry, ok := cache[normalized]; ok {
			return entry.at, entry.normalized, entry.micro, nil
		}
	}
	micro := at.Truncate(time.Microsecond).Format(time.RFC3339Nano)
	if cache != nil {
		cache[normalized] = parsedTimestamp{at: at, normalized: normalized, micro: micro}
	}
	return at, normalized, micro, nil
}

func timestampValue(field string, value any) (time.Time, string, error) {
	return timestampValueCached(field, value, nil)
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
// chain metadata that the server owns. T64 no longer accepts cross-batch event
// duplicates; this remains the content-equality primitive used by tests and
// diagnostics.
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
// event, written into the audit_event_tombstone when the hot row is purged so a
// retried upload is still rejected after the row (and its batch) are gone from
// the hot tables.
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
