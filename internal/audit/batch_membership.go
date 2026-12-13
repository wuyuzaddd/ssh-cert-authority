package audit

import (
	"encoding/json"
	"fmt"
	"time"
)

// BatchMembership is the signed batch evidence an offline verifier compares an
// export file against. Identities are the RFC 8785 canonical event objects after
// the server-owned chain fields are removed and the two database timestamp
// columns are normalized to the microsecond precision timestamptz can store.
type BatchMembership struct {
	BatchID    string
	DeviceUUID string
	EventIDs   []string
	Identities [][]byte
}

// ParseBatchMembership extracts the events covered by a batch signature from
// the canonical payload in an export header. It intentionally does not require
// the full batch envelope; the canonical bytes are exactly
// {batch_id, device_uuid, sent_at, events}. Every event must be a JSON object so
// a malformed signed batch cannot be mistaken for an empty one.
func ParseBatchMembership(canonical []byte) (*BatchMembership, error) {
	value, err := decodeCanonicalValue(canonical)
	if err != nil {
		return nil, fmt.Errorf("decode batch canonical bytes: %w", err)
	}
	root, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("batch canonical bytes are not a JSON object")
	}
	batchID, ok := root["batch_id"].(string)
	if !ok || batchID == "" {
		return nil, fmt.Errorf("batch canonical bytes are missing batch_id")
	}
	deviceUUID, ok := root["device_uuid"].(string)
	if !ok || deviceUUID == "" {
		return nil, fmt.Errorf("batch canonical bytes are missing device_uuid")
	}
	rawEvents, ok := root["events"].([]any)
	if !ok {
		return nil, fmt.Errorf("batch canonical bytes are missing the events array")
	}
	if len(rawEvents) == 0 {
		return nil, fmt.Errorf("batch canonical bytes contain no events")
	}
	if len(rawEvents) > MaxAuditBatchEvents {
		return nil, fmt.Errorf("batch canonical bytes contain %d events, limit is %d",
			len(rawEvents), MaxAuditBatchEvents)
	}

	membership := &BatchMembership{
		BatchID:    batchID,
		DeviceUUID: deviceUUID,
		EventIDs:   make([]string, 0, len(rawEvents)),
		Identities: make([][]byte, 0, len(rawEvents)),
	}
	for index, rawEvent := range rawEvents {
		event, ok := rawEvent.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("batch canonical event %d is not an object", index)
		}
		identity, eventID, err := eventMembershipIdentity(event, fmt.Sprintf("events[%d]", index))
		if err != nil {
			return nil, err
		}
		membership.EventIDs = append(membership.EventIDs, eventID)
		membership.Identities = append(membership.Identities, identity)
	}
	return membership, nil
}

// ExportEventIdentity normalizes one event line from an export file for batch
// membership comparison. Prev_Record_Hash/Record_Hash are removed because the
// server owns them, and EventTime/RecordedAt are truncated to microseconds
// because that is the precision of the timestamptz columns they were read from.
func ExportEventIdentity(raw json.RawMessage) ([]byte, string, error) {
	value, err := decodeCanonicalValue(raw)
	if err != nil {
		return nil, "", fmt.Errorf("decode exported event: %w", err)
	}
	event, ok := value.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("exported event is not a JSON object")
	}
	return eventMembershipIdentity(event, "event")
}

func eventMembershipIdentity(raw map[string]any, prefix string) ([]byte, string, error) {
	event := make(map[string]any, len(raw))
	for key, value := range raw {
		event[key] = value
	}
	delete(event, "Prev_Record_Hash")
	delete(event, "Record_Hash")

	normalized, err := normalizeEventTimestamps(prefix, event)
	if err != nil {
		return nil, "", err
	}
	for _, key := range []string{"EventTime", "RecordedAt"} {
		text, ok := normalized[key].(string)
		if !ok {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			return nil, "", fmt.Errorf("%s.%s is not RFC3339Nano: %w", prefix, key, err)
		}
		normalized[key] = parsed.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	}
	identity, err := CanonicalizeValue(normalized)
	if err != nil {
		return nil, "", fmt.Errorf("canonicalize %s: %w", prefix, err)
	}
	eventID, _ := normalized["EventID"].(string)
	return identity, eventID, nil
}
