package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// BatchMembership is the signed batch evidence an offline verifier compares an
// export file against. Identities are the RFC 8785 canonical event objects after
// the server-owned chain fields are removed and the two database timestamp
// columns are normalized to the microsecond precision timestamptz can store.
type BatchMembership struct {
	BatchID     string
	DeviceUUID  string
	SentAt      time.Time
	EventIDs    []string
	Identities  [][]byte
	EventTypes  []string
	EventTimes  []time.Time
	RecordedAts []time.Time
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
	return parseBatchMembershipRoot(root)
}

func parseBatchMembershipRoot(root map[string]any) (*BatchMembership, error) {
	for key := range root {
		switch key {
		case "batch_id", "device_uuid", "sent_at", "events":
		default:
			return nil, fmt.Errorf("batch canonical bytes contain unknown field %q", key)
		}
	}
	batchID, ok := root["batch_id"].(string)
	if !ok || batchID == "" {
		return nil, fmt.Errorf("batch canonical bytes are missing batch_id")
	}
	deviceUUID, ok := root["device_uuid"].(string)
	if !ok || deviceUUID == "" {
		return nil, fmt.Errorf("batch canonical bytes are missing device_uuid")
	}
	sentAtText, ok := root["sent_at"].(string)
	if !ok || sentAtText == "" {
		return nil, fmt.Errorf("batch canonical bytes are missing sent_at")
	}
	sentAt, err := canonicalUTCTimestamp(sentAtText)
	if err != nil {
		return nil, fmt.Errorf("batch canonical sent_at %q is not normalized UTC RFC3339Nano: %w", sentAtText, err)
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
		BatchID:     batchID,
		DeviceUUID:  deviceUUID,
		SentAt:      sentAt.UTC(),
		EventIDs:    make([]string, 0, len(rawEvents)),
		Identities:  make([][]byte, 0, len(rawEvents)),
		EventTypes:  make([]string, 0, len(rawEvents)),
		EventTimes:  make([]time.Time, 0, len(rawEvents)),
		RecordedAts: make([]time.Time, 0, len(rawEvents)),
	}
	seenIDs := make(map[string]struct{}, len(rawEvents))
	timestampCache := make(timestampParseCache, 4)
	for index, rawEvent := range rawEvents {
		event, ok := rawEvent.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("batch canonical event %d is not an object", index)
		}
		prefix := fmt.Sprintf("events[%d]", index)
		if err := validateEventSchemaCached(prefix, event, timestampCache); err != nil {
			return nil, fmt.Errorf("signed batch canonical event is invalid: %w", err)
		}
		eventTime, recordedAt, err := validateSignedCanonicalTimestampsCached(prefix, event, timestampCache)
		if err != nil {
			return nil, err
		}
		identity, eventID, err := eventMembershipIdentityCached(event, prefix, timestampCache)
		if err != nil {
			return nil, err
		}
		eventKey := UUIDValueKey(eventID)
		if _, duplicate := seenIDs[eventKey]; duplicate {
			return nil, fmt.Errorf("signed batch canonical bytes contain duplicate event_id %s", eventID)
		}
		seenIDs[eventKey] = struct{}{}
		eventType, _ := event["EventType"].(string)
		membership.EventIDs = append(membership.EventIDs, eventID)
		membership.Identities = append(membership.Identities, identity)
		membership.EventTypes = append(membership.EventTypes, eventType)
		membership.EventTimes = append(membership.EventTimes, eventTime)
		membership.RecordedAts = append(membership.RecordedAts, recordedAt)
	}
	return membership, nil
}

// validateSignedCanonicalTimestamps enforces the T59/T146 canonicalization
// rule on every timestamp property inside a signed batch event (including
// nested Attestation.signed_at): the canonical payload is UTC RFC3339Nano, not
// an arbitrary wire offset or precision. It also returns the parsed EventTime
// and RecordedAt so membership does not parse or normalize them a second time.
func validateSignedCanonicalTimestamps(prefix string, event map[string]any) (time.Time, time.Time, error) {
	return validateSignedCanonicalTimestampsCached(prefix, event, nil)
}

func validateSignedCanonicalTimestampsCached(prefix string, event map[string]any, cache timestampParseCache) (time.Time, time.Time, error) {
	check := func(field string, value any) (time.Time, error) {
		text, ok := value.(string)
		if !ok {
			return time.Time{}, fmt.Errorf("%s.%s must be a timestamp string", prefix, field)
		}
		parsed, err := canonicalUTCTimestampCached(text, cache)
		if err != nil {
			return time.Time{}, fmt.Errorf("%s.%s %w", prefix, field, err)
		}
		return parsed, nil
	}
	var eventTime, recordedAt time.Time
	haveEventTime, haveRecordedAt := false, false
	for _, key := range eventTimestampKeys {
		value, ok := event[key]
		if !ok {
			continue
		}
		parsed, err := check(key, value)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		switch key {
		case "EventTime":
			eventTime = parsed
			haveEventTime = true
		case "RecordedAt":
			recordedAt = parsed
			haveRecordedAt = true
		}
	}
	if attestation, ok := event["Attestation"].(map[string]any); ok {
		if value, ok := attestation["signed_at"]; ok {
			if _, err := check("Attestation.signed_at", value); err != nil {
				return time.Time{}, time.Time{}, err
			}
		}
	}
	if !haveEventTime || !haveRecordedAt {
		return time.Time{}, time.Time{}, fmt.Errorf("%s.EventTime/RecordedAt are required for membership", prefix)
	}
	return eventTime, recordedAt, nil
}

// ValidateRejectedEventIDs checks that rejectedIDs are unique signed events
// that are BREAK_GLASS_ACTIVATION events actually violating
// EventTime <= RecordedAt <= signed sent_at. It returns the signed membership
// indexes of the rejected events.
func (m *BatchMembership) ValidateRejectedEventIDs(rejectedIDs []string) (map[int]struct{}, error) {
	if m == nil {
		return nil, fmt.Errorf("signed batch membership is missing")
	}
	byID := make(map[string][]int, len(m.EventIDs))
	for index, id := range m.EventIDs {
		key := UUIDValueKey(id)
		byID[key] = append(byID[key], index)
	}
	rejectedIndexes := make(map[int]struct{}, len(rejectedIDs))
	seen := make(map[string]struct{}, len(rejectedIDs))
	for _, id := range rejectedIDs {
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("rejected_event_ids contains an empty event_id")
		}
		key := UUIDValueKey(id)
		if _, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("rejected_event_ids contains event %s more than once (duplicated)", id)
		}
		seen[key] = struct{}{}
		indexes := byID[key]
		if len(indexes) == 0 {
			return nil, fmt.Errorf("rejected_event_ids contains event %s that is not part of signed batch %s", id, m.BatchID)
		}
		if len(indexes) > 1 {
			return nil, fmt.Errorf("rejected_event_ids contains event %s that appears more than once in signed batch %s", id, m.BatchID)
		}
		index := indexes[0]
		if m.EventTypes[index] != string(EventTypeBreakGlassActivation) {
			return nil, fmt.Errorf("rejected_event_ids contains event %s that is not a BREAK_GLASS_ACTIVATION event", id)
		}
		if !(m.EventTimes[index].After(m.RecordedAts[index]) || m.RecordedAts[index].After(m.SentAt)) {
			return nil, fmt.Errorf("rejected_event_ids contains event %s that is a valid activation and does not violate EventTime <= RecordedAt <= sent_at", id)
		}
		rejectedIndexes[index] = struct{}{}
	}
	return rejectedIndexes, nil
}

// ValidateExportMembership independently enforces the full exported/signed
// partition: rejected IDs may only exclude signed BREAK_GLASS_ACTIVATION events
// that actually violate EventTime <= RecordedAt <= sent_at, rejected IDs must
// be unique, known and disjoint from exported events, and the exported
// identities plus rejected signed members must cover every signed event
// exactly once. exportedIDs must align index-for-index with
// exportedIdentities.
func (m *BatchMembership) ValidateExportMembership(rejectedIDs, exportedIDs []string, exportedIdentities [][]byte) error {
	if len(exportedIDs) != len(exportedIdentities) {
		return fmt.Errorf("exported event id/identity count mismatch")
	}
	rejectedIndexes, err := m.ValidateRejectedEventIDs(rejectedIDs)
	if err != nil {
		return err
	}
	rejectedKeys := make(map[string]struct{}, len(rejectedIDs))
	for key := range rejectedIndexes {
		rejectedKeys[UUIDValueKey(m.EventIDs[key])] = struct{}{}
	}
	for _, id := range exportedIDs {
		if _, overlap := rejectedKeys[UUIDValueKey(id)]; overlap {
			return fmt.Errorf("rejected_event_ids overlaps exported event %s", id)
		}
	}

	expected := make(map[string]int, len(m.EventIDs))
	expectedIDs := make(map[string]int, len(m.EventIDs))
	for index, identity := range m.Identities {
		if _, rejected := rejectedIndexes[index]; rejected {
			continue
		}
		expected[string(identity)]++
		expectedIDs[UUIDValueKey(m.EventIDs[index])]++
	}
	seen := make(map[string]int, len(exportedIdentities))
	for index, identity := range exportedIdentities {
		key := string(identity)
		if expected[key] > 0 {
			expected[key]--
			seen[key]++
			continue
		}
		eventID := ""
		if index < len(exportedIDs) {
			eventID = exportedIDs[index]
		}
		reason := fmt.Sprintf("event %s is not part of signed batch %s", eventID, m.BatchID)
		if seen[key] > 0 {
			reason = fmt.Sprintf("event %s appears more than once but was signed fewer times", eventID)
		} else if expectedIDs[UUIDValueKey(eventID)] > 0 {
			reason = fmt.Sprintf("event %s does not match the signed batch event with the same EventID", eventID)
		}
		return fmt.Errorf("%s", reason)
	}
	for index, identity := range m.Identities {
		if _, rejected := rejectedIndexes[index]; rejected {
			continue
		}
		if expected[string(identity)] > 0 {
			return fmt.Errorf("signed batch %s event %s is missing from the export file", m.BatchID, m.EventIDs[index])
		}
	}
	if len(exportedIdentities)+len(rejectedIDs) != len(m.EventIDs) {
		return fmt.Errorf("signed batch %s events do not partition into %d exported + %d rejected signed events",
			m.BatchID, len(exportedIdentities), len(rejectedIDs))
	}
	// Accepted events must preserve the signed batch's wire order after the
	// rejected signed events are filtered out. Membership is a partition, not
	// merely a multiset: reordering exported members would hide a reordered
	// signed partition inside an otherwise self-consistent chain.
	expectedIndex := 0
	for index, identity := range m.Identities {
		if _, rejected := rejectedIndexes[index]; rejected {
			continue
		}
		if expectedIndex >= len(exportedIdentities) {
			break
		}
		if string(exportedIdentities[expectedIndex]) != string(identity) ||
			!SameUUIDValue(exportedIDs[expectedIndex], m.EventIDs[index]) {
			return fmt.Errorf("exported event order does not match the signed batch %s event order at position %d: got event %s, want event %s",
				m.BatchID, expectedIndex, exportedIDs[expectedIndex], m.EventIDs[index])
		}
		expectedIndex++
	}
	return nil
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
	return eventMembershipIdentityCached(raw, prefix, nil)
}

func eventMembershipIdentityCached(raw map[string]any, prefix string, cache timestampParseCache) ([]byte, string, error) {
	if raw == nil {
		return nil, "", nil
	}
	if _, hasAttestation := raw["Attestation"]; hasAttestation {
		return eventMembershipIdentityLegacy(raw, prefix)
	}
	var buf bytes.Buffer
	buf.Grow(len(raw)*32 + 128)
	buf.WriteByte('{')
	written := 0
	for _, key := range sortedContractPayloadKeys {
		if key == "Prev_Record_Hash" || key == "Record_Hash" {
			continue
		}
		value, ok := raw[key]
		if !ok {
			continue
		}
		if eventSchema[key].kind == fieldTimestamp {
			_, normalized, micro, err := timestampValuesCached(prefix+"."+key, value, cache)
			if err != nil {
				return nil, "", err
			}
			if key == "EventTime" || key == "RecordedAt" {
				value = micro
			} else {
				value = normalized
			}
		}
		if written > 0 {
			buf.WriteByte(',')
		}
		writeCanonicalString(&buf, key)
		buf.WriteByte(':')
		if err := writeCanonicalValue(&buf, value); err != nil {
			return nil, "", fmt.Errorf("canonicalize %s: %w", prefix, err)
		}
		written++
	}
	expected := len(raw)
	if _, ok := raw["Prev_Record_Hash"]; ok {
		expected--
	}
	if _, ok := raw["Record_Hash"]; ok {
		expected--
	}
	if written != expected {
		return eventMembershipIdentityLegacy(raw, prefix)
	}
	buf.WriteByte('}')
	eventID, _ := raw["EventID"].(string)
	return buf.Bytes(), eventID, nil
}

func eventMembershipIdentityLegacy(raw map[string]any, prefix string) ([]byte, string, error) {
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
