package audit

import (
	"net"
	"sync"
	"time"
	"unsafe"
)

// fastRequestReceivedKeys is the canonical RFC 8785 key order emitted by the
// S13 load generator for REQUEST_RECEIVED audit events. The fast parser only
// accepts an event object whose keys are exactly this ordered set, contain no
// JSON escapes or non-ASCII bytes, and use compact JSON. Anything else falls
// back to parseBatchSlow, which preserves the full canonicalization and exact
// validation error ordering for arbitrary wire input.
var fastRequestReceivedKeys = [22]string{
	"App_Context",
	"App_Context_Source",
	"ConnectionMode",
	"EventID",
	"EventTime",
	"EventType",
	"Initiator_Hostname",
	"Initiator_IP",
	"Initiator_Platform",
	"Initiator_UUID",
	"Principals",
	"RecordedAt",
	"RequestID",
	"Request_Origin",
	"SchemaVersion",
	"Subject_Account",
	"Subject_Type",
	"Subject_UUID",
	"TTL_Seconds",
	"Target_Hostname",
	"Target_IP",
	"Target_UUID",
}

const fastPrevField = `,"Prev_Record_Hash":"` + prevHashPlaceholder + `"`

var fastEnumSets sync.Map // map[string]map[string]struct{} cached from eventSchema

func fastEnumAllowed(key, value string) bool {
	rule, ok := eventSchema[key]
	if !ok || rule.kind != fieldEnum {
		return false
	}
	// notConstV is a contract conditional constraint, not just enum membership.
	// It must reject on both the cold and cached paths before returning.
	if rule.notConstV != "" && value == rule.notConstV {
		return false
	}
	if cached, ok := fastEnumSets.Load(key); ok {
		_, allowed := cached.(map[string]struct{})[value]
		return allowed
	}
	fastEnumSets.Store(key, rule.enum)
	_, allowed := rule.enum[value]
	return allowed
}

// parseBatchFast parses the canonical compact REQUEST_RECEIVED batch shape
// without allocating a map per event. It returns ok=false for any input outside
// that shape (including invalid input) so the slow schema validator runs.
func parseBatchFast(raw []byte) (*ParsedBatch, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	// Owned copy keeps zero-copy payload/key slices immutable and lets fast
	// string views safely reference it while the batch retains the payloads.
	owned := append([]byte(nil), raw...)
	p := canonicalParser{data: owned, zeroCopy: true}
	pos := 0
	skipWS := func() {
		for pos < len(owned) {
			switch owned[pos] {
			case ' ', '\t', '\n', '\r':
				pos++
			default:
				return
			}
		}
	}
	skipWS()
	if pos >= len(owned) || owned[pos] != '{' {
		return nil, false
	}
	pos++
	var (
		batchID, deviceUUID string
		hasBatch, hasDevice bool
		sentAt              time.Time
		sentAtText          string
		hasSent             bool
		events              []ParsedEvent
		hasEvents           bool
		sigRaw              any
		hasSig              bool
	)
	skipWS()
	if pos < len(owned) && owned[pos] == '}' {
		pos++
		goto finish
	}
	for {
		skipWS()
		if pos >= len(owned) || owned[pos] != '"' {
			return nil, false
		}
		p.pos = pos
		key, err := p.parseString()
		if err != nil {
			return nil, false
		}
		pos = p.pos
		skipWS()
		if pos >= len(owned) || owned[pos] != ':' {
			return nil, false
		}
		pos++
		skipWS()
		switch key {
		case "batch_id":
			if hasBatch {
				return nil, false
			}
			if pos >= len(owned) || owned[pos] != '"' {
				return nil, false
			}
			p.pos = pos
			value, err := p.parseString()
			if err != nil || !validCanonicalUUID(value) {
				return nil, false
			}
			batchID, hasBatch = value, true
			pos = p.pos
		case "device_uuid":
			if hasDevice {
				return nil, false
			}
			if pos >= len(owned) || owned[pos] != '"' {
				return nil, false
			}
			p.pos = pos
			value, err := p.parseString()
			if err != nil || !validCanonicalUUID(value) {
				return nil, false
			}
			deviceUUID, hasDevice = value, true
			pos = p.pos
		case "sent_at":
			if hasSent {
				return nil, false
			}
			if pos >= len(owned) || owned[pos] != '"' {
				return nil, false
			}
			p.pos = pos
			value, err := p.parseString()
			if err != nil {
				return nil, false
			}
			at, normalized, err := timestampValueCached("sent_at", value, nil)
			if err != nil {
				return nil, false
			}
			sentAt, sentAtText, hasSent = at, normalized, true
			pos = p.pos
		case "events":
			if hasEvents {
				return nil, false
			}
			var ok bool
			events, pos, ok = parseFastEvents(owned, pos)
			if !ok {
				return nil, false
			}
			hasEvents = true
		case "signature":
			if hasSig {
				return nil, false
			}
			p.pos = pos
			value, err := p.parseValue()
			if err != nil {
				return nil, false
			}
			sigRaw, hasSig = value, true
			pos = p.pos
		default:
			return nil, false
		}
		skipWS()
		if pos >= len(owned) {
			return nil, false
		}
		switch owned[pos] {
		case ',':
			pos++
			continue
		case '}':
			pos++
		default:
			return nil, false
		}
		break
	}
finish:
	skipWS()
	if pos != len(owned) || !hasBatch || !hasDevice || !hasSent || !hasEvents || !hasSig || len(events) == 0 {
		return nil, false
	}
	signature, err := parseBatchSignature(sigRaw)
	if err != nil {
		return nil, false
	}
	canonical, err := canonicalizeBatchPayload(batchID, deviceUUID, sentAtText, events)
	if err != nil {
		return nil, false
	}
	return &ParsedBatch{
		BatchID:        batchID,
		DeviceUUID:     deviceUUID,
		SentAt:         sentAt,
		Events:         events,
		Signature:      signature,
		CanonicalBytes: canonical,
		BatchHash:      SHA256Hex(canonical),
	}, true
}

func parseFastEvents(data []byte, pos int) ([]ParsedEvent, int, bool) {
	if pos >= len(data) || data[pos] != '[' {
		return nil, pos, false
	}
	pos++
	events := make([]ParsedEvent, 0, 256)
	cache := make(timestampParseCache, 4)
	if pos < len(data) && data[pos] == ']' {
		return events, pos + 1, true
	}
	for {
		if pos >= len(data) || data[pos] != '{' {
			return nil, pos, false
		}
		event, next, ok := parseFastEvent(data, pos, cache)
		if !ok {
			return nil, pos, false
		}
		events = append(events, event)
		if len(events) > MaxAuditBatchEvents {
			return nil, pos, false
		}
		pos = next
		if pos >= len(data) {
			return nil, pos, false
		}
		switch data[pos] {
		case ',':
			pos++
		case ']':
			return events, pos + 1, true
		default:
			return nil, pos, false
		}
	}
}

func fastString(data []byte, pos int) (string, string, int, bool) {
	if pos >= len(data) || data[pos] != '"' {
		return "", "", pos, false
	}
	start := pos + 1
	for i := start; i < len(data); i++ {
		c := data[i]
		if c == '"' {
			if i == start {
				return "", "", i + 1, true
			}
			raw := data[start:i]
			return unsafe.String(unsafe.SliceData(raw), len(raw)), string(raw), i + 1, true
		}
		if c == '\\' || c < 0x20 || c >= 0x80 || c == '<' || c == '>' || c == '&' {
			return "", "", pos, false
		}
	}
	return "", "", pos, false
}

func fastHostname(value string) bool {
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	labelLen := 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '.' {
			if labelLen == 0 || labelLen > 63 {
				return false
			}
			if !isAlnum(value[i-1]) {
				return false
			}
			labelLen = 0
			continue
		}
		if labelLen == 0 && !isAlnum(c) {
			return false
		}
		if !isAlnum(c) && c != '-' {
			return false
		}
		labelLen++
		if labelLen > 63 {
			return false
		}
	}
	return labelLen > 0 && isAlnum(value[len(value)-1])
}

func isAlnum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func fastAppContext(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	c := value[0]
	if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		return false
	}
	for i := 1; i < len(value); i++ {
		c = value[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func fastPrincipal(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	c := value[0]
	if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
		return false
	}
	for i := 1; i < len(value); i++ {
		c = value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return !validCanonicalUUID(value)
}

func fastPrincipalArray(data []byte, pos int) ([]byte, int, bool) {
	if pos >= len(data) || data[pos] != '[' {
		return nil, pos, false
	}
	start := pos
	pos++
	if pos >= len(data) || data[pos] == ']' {
		return nil, pos, false
	}
	var smallSeen [4]string
	seen := smallSeen[:0]
	for count := 0; ; count++ {
		if count >= 16 {
			return nil, pos, false
		}
		value, _, next, ok := fastString(data, pos)
		if !ok || !fastPrincipal(value) {
			return nil, pos, false
		}
		for _, prior := range seen {
			if prior == value {
				return nil, pos, false
			}
		}
		seen = append(seen, value)
		pos = next
		if pos >= len(data) {
			return nil, pos, false
		}
		switch data[pos] {
		case ',':
			pos++
			continue
		case ']':
			pos++
			return data[start:pos], pos, true
		default:
			return nil, pos, false
		}
	}
}

// parseFastEvent decodes one compact canonical REQUEST_RECEIVED event, validates
// every present field exactly like the schema validator and builds its projected
// chain preimage in one pass. It requires the event to already be canonical
// (sorted keys, compact JSON, normalized timestamps) so the wire value itself is
// the canonical payload.
func parseFastEvent(data []byte, pos int, cache timestampParseCache) (ParsedEvent, int, bool) {
	eventStart := pos
	pos++ // {
	var (
		eventID, requestID string
		eventTime          time.Time
		recordedAt         time.Time
	)
	preimage := make([]byte, 0, 384)
	preimage = append(preimage, '{')
	preimageWritten := 0
	prevOffset := 0
	prevCellStart := 0
	prevCellEnd := 0
	prevWritten := false
	appendPreimageKey := func(key string) {
		if preimageWritten > 0 {
			preimage = append(preimage, ',')
		}
		preimage = append(preimage, '"')
		preimage = append(preimage, key...)
		preimage = append(preimage, '"', ':')
	}
	appendPrev := func() {
		if prevWritten {
			return
		}
		prevCellStart = len(preimage)
		if preimageWritten > 0 {
			preimage = append(preimage, ',')
		}
		preimage = append(preimage, `"Prev_Record_Hash":"`...)
		prevOffset = len(preimage)
		preimage = append(preimage, prevHashPlaceholder...)
		preimage = append(preimage, '"')
		prevCellEnd = len(preimage)
		preimageWritten++
		prevWritten = true
	}
	for index, key := range fastRequestReceivedKeys {
		if pos >= len(data) || data[pos] != '"' {
			return ParsedEvent{}, pos, false
		}
		gotKey, _, next, ok := fastString(data, pos)
		if !ok || gotKey != key {
			return ParsedEvent{}, pos, false
		}
		pos = next
		if pos >= len(data) || data[pos] != ':' {
			return ParsedEvent{}, pos, false
		}
		pos++
		if pos >= len(data) {
			return ParsedEvent{}, pos, false
		}
		if !prevWritten && key > "Prev_Record_Hash" {
			appendPrev()
		}
		appendPreimageKey(key)
		valStart := pos
		switch index {
		case 0: // App_Context
			value, _, next, ok := fastString(data, pos)
			if !ok || !fastAppContext(value) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 1: // App_Context_Source
			value, _, next, ok := fastString(data, pos)
			if !ok || !fastEnumAllowed(key, value) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 2: // ConnectionMode
			value, _, next, ok := fastString(data, pos)
			if !ok || value != "DIRECT" {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 3: // EventID
			value, raw, next, ok := fastString(data, pos)
			if !ok || !validCanonicalUUID(value) {
				return ParsedEvent{}, pos, false
			}
			eventID = string(raw)
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 4: // EventTime
			value, _, next, ok := fastString(data, pos)
			if !ok {
				return ParsedEvent{}, pos, false
			}
			at, normalized, micro, err := timestampValuesCached(key, value, cache)
			if err != nil || normalized != value {
				return ParsedEvent{}, pos, false
			}
			eventTime = at
			preimage = append(preimage, '"')
			preimage = append(preimage, micro...)
			preimage = append(preimage, '"')
			pos = next
		case 5: // EventType
			value, _, next, ok := fastString(data, pos)
			if !ok || value != string(EventTypeRequestReceived) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 6: // Initiator_Hostname
			value, _, next, ok := fastString(data, pos)
			if !ok || !fastHostname(value) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 7: // Initiator_IP
			value, _, next, ok := fastString(data, pos)
			if !ok || net.ParseIP(value) == nil {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 8: // Initiator_Platform
			value, _, next, ok := fastString(data, pos)
			if !ok || !fastEnumAllowed(key, value) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 9: // Initiator_UUID
			value, _, next, ok := fastString(data, pos)
			if !ok || !validCanonicalUUID(value) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 10: // Principals
			rawValue, next, ok := fastPrincipalArray(data, pos)
			if !ok {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, rawValue...)
			pos = next
		case 11: // RecordedAt
			value, _, next, ok := fastString(data, pos)
			if !ok {
				return ParsedEvent{}, pos, false
			}
			at, normalized, micro, err := timestampValuesCached(key, value, cache)
			if err != nil || normalized != value {
				return ParsedEvent{}, pos, false
			}
			recordedAt = at
			preimage = append(preimage, '"')
			preimage = append(preimage, micro...)
			preimage = append(preimage, '"')
			pos = next
		case 12: // RequestID
			value, raw, next, ok := fastString(data, pos)
			if !ok || !validCanonicalUUID(value) {
				return ParsedEvent{}, pos, false
			}
			requestID = string(raw)
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 13: // Request_Origin
			value, _, next, ok := fastString(data, pos)
			if !ok || !fastEnumAllowed(key, value) {
				return ParsedEvent{}, pos, false
			}
			// REQUEST_RECEIVED is not a BREAK_GLASS_ACTIVATION event, so the
			// frozen schema conditional requires Request_Origin != BREAK_GLASS.
			// The fixed 22-key shape already proves every activation-only field
			// is absent; this is the remaining conditional that can appear in
			// the fast shape. Reject it to the slow validator instead of storing
			// a row that the export/offline verifier rejects forever.
			if value == "BREAK_GLASS" {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 14: // SchemaVersion
			value, _, next, ok := fastString(data, pos)
			if !ok || value != SchemaVersion {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 15: // Subject_Account
			value, _, next, ok := fastString(data, pos)
			if !ok || len(value) > 256 {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 16: // Subject_Type (only HUMAN is valid without Subject_Owner_UUID)
			value, _, next, ok := fastString(data, pos)
			if !ok || value != "HUMAN" {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 17: // Subject_UUID
			value, _, next, ok := fastString(data, pos)
			if !ok || !validCanonicalUUID(value) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 18: // TTL_Seconds
			if pos >= len(data) || data[pos] < '0' || data[pos] > '9' {
				return ParsedEvent{}, pos, false
			}
			value := 0
			start := pos
			for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' {
				value = value*10 + int(data[pos]-'0')
				if value > 604800 {
					return ParsedEvent{}, pos, false
				}
				pos++
			}
			if value < 60 || pos == start || (pos-start > 1 && data[start] == '0') {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[start:pos]...)
		case 19: // Target_Hostname
			value, _, next, ok := fastString(data, pos)
			if !ok || !fastHostname(value) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 20: // Target_IP
			value, _, next, ok := fastString(data, pos)
			if !ok || net.ParseIP(value) == nil {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		case 21: // Target_UUID
			value, _, next, ok := fastString(data, pos)
			if !ok || !validCanonicalUUID(value) {
				return ParsedEvent{}, pos, false
			}
			preimage = append(preimage, data[valStart:next]...)
			pos = next
		}
		preimageWritten++
		isLast := index == len(fastRequestReceivedKeys)-1
		if isLast {
			if pos >= len(data) || data[pos] != '}' {
				return ParsedEvent{}, pos, false
			}
			pos++
			break
		}
		if pos >= len(data) || data[pos] != ',' {
			return ParsedEvent{}, pos, false
		}
		pos++
	}
	if !prevWritten {
		appendPrev()
	}
	preimage = append(preimage, '}')
	eventEnd := pos
	if eventEnd <= eventStart+2 {
		return ParsedEvent{}, pos, false
	}
	payload := data[eventStart:eventEnd]
	// Projected JSON excludes the server-owned Prev_Record_Hash and uses the
	// microsecond-truncated EventTime/RecordedAt, matching parseEvent's
	// PreparedEvent (the signed payload above keeps the full wire timestamp).
	projected := make([]byte, 0, len(preimage))
	projected = append(projected, preimage[:prevCellStart]...)
	projected = append(projected, preimage[prevCellEnd:]...)
	prepared := &PreparedEvent{preimage: preimage, prevValueOffset: prevOffset, jsonBytes: projected}
	return ParsedEvent{
		EventID:    eventID,
		RequestID:  requestID,
		EventType:  EventTypeRequestReceived,
		EventTime:  eventTime,
		RecordedAt: recordedAt,
		Payload:    payload,
		Prepared:   prepared,
	}, pos, true
}
